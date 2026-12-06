"""Approval of main (security report F18): the signed tag approved/<sha>, checked against ~/gmshield-ci/allowed_signers
before anything of a run of main executes, the `blocked` run and its retry once the tag arrives, and
deploy/approve.sh. Real git, real SSH keys and real signatures, in temporary folders; Docker is never called."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gmshield_ci import approval, config, gitops, pipeline, stages
from tests.test_contract import settings

REPO = Path(__file__).resolve().parent.parent
APPROVE = REPO / "deploy" / "approve.sh"
PASSPHRASE = "correct horse battery staple"
REAL_MAIN_FLOW = pipeline.main_flow
IDENTITY = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@localhost", "GIT_COMMITTER_NAME": "Dalton",
            "GIT_COMMITTER_EMAIL": "dalton@localhost"}


class World:
    """An origin (bare), a working clone that commits and tags, Dalton's key and a stranger's, and the askpass
    program that types the passphrase into ssh-keygen."""

    def __init__(self, base: Path, name: str = "GMshield-app"):
        self.base, self.name = base, name
        self.origins = base / "origins"
        self.origin = self.origins / f"{name}.git"
        self.work = base / "work"
        self.keys = base / "keys"
        self.keys.mkdir(parents=True)
        for who in ("dalton", "stranger"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", PASSPHRASE, "-C", who, "-f",
                            str(self.keys / who)], check=True, stdin=subprocess.DEVNULL)
        ask = base / "askpass"
        ask.write_text(f"#!/bin/sh\necho '{PASSPHRASE}'\n")
        ask.chmod(0o700)
        self.env = {**os.environ, **IDENTITY, "SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force",
                    "DISPLAY": ":0", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        self.env.pop("SSH_AUTH_SOCK", None)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.origin)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.work)], check=True)

    def git(self, *args, cwd=None, check=True):
        return subprocess.run(["git", "-C", str(cwd or self.work), *args], check=check, capture_output=True,
                              text=True, env=self.env, stdin=subprocess.DEVNULL).stdout.strip()

    def commit(self, message="change") -> str:
        self.git("commit", "-q", "--allow-empty", "-m", message)
        self.git("push", "-q", str(self.origin), "HEAD:refs/heads/main")
        return self.git("rev-parse", "HEAD")

    def tag(self, sha, key="dalton", name=None, target=None, sign=True, annotated=True, made_as=None,
            message=b"approved"):
        """Push refs/tags/<name> (default approved/<sha>) pointing at <target> (default sha)."""
        name, target = name or approval.tag_name(sha), target or sha
        made = made_as or name
        if annotated:
            signing = ["-c", "gpg.format=ssh", "-c", f"user.signingkey={self.keys / key}"] if sign else []
            msg = self.base / "tag-message"
            msg.write_bytes(message)
            self.git(*signing, "tag", "-f", "-s" if sign else "-a", "-F", str(msg), made, target)
        else:
            self.git("tag", "-f", made, target)
        self.git("push", "-q", "-f", str(self.origin), f"refs/tags/{made}:refs/tags/{name}")

    def signers(self, home: Path, *who: str) -> Path:
        home.mkdir(parents=True, exist_ok=True)
        f = approval.signers_file(home)
        f.write_text("".join(f"{w}@localhost {(self.keys / (w + '.pub')).read_text().strip()}\n" for w in who))
        return f

    def key_text(self) -> list[str]:
        """What must never be shown: every private key's lines."""
        return [l for f in self.keys.iterdir() if not f.name.endswith(".pub")
                for l in f.read_text().splitlines() if l and not l.startswith("-----")]


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.w = World(self.tmp)
        self.home = self.tmp / "home"
        self.s = settings(self.home)
        self.s.branches = ("main",)
        self.repo = config.Repo(self.w.name, f"file://{self.w.origin}")
        self.s.repos = [self.repo]

    def mirror(self) -> Path:
        return gitops.sync_mirror(self.repo, self.s.mirrors)

    def verdict(self, sha):
        return approval.check(self.home, self.mirror(), sha)


class CheckTest(Case):
    """Each row of the spec's matrix, against the runner's mirror."""

    def test_approved(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha)
        v = self.verdict(sha)
        self.assertEqual(v.state, approval.APPROVED, v.detail)
        self.assertTrue(v.passes)
        self.assertIn("dalton@localhost", v.detail)

    def test_no_tag(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        v = self.verdict(sha)
        self.assertEqual((v.state, v.detail), (approval.MISSING, f"no tag approved/{sha}"))
        self.assertFalse(v.passes)

    def test_a_key_not_in_the_file_is_refused(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, key="stranger")
        v = self.verdict(sha)
        self.assertEqual(v.state, approval.INVALID)
        self.assertIn("not accepted by allowed_signers", v.detail)

    def test_a_tag_that_points_at_another_commit_is_refused(self):
        old = self.w.commit("old")
        sha = self.w.commit("new")
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, target=old)                      # a valid signature, on a tag of the old commit
        v = self.verdict(sha)
        self.assertEqual(v.state, approval.INVALID)
        self.assertIn(f"not at commit {sha[:12]}", v.detail)

    def test_a_signed_tag_of_another_name_pushed_under_this_one_is_refused(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, made_as="release-1")              # Dalton signed "release-1", not this approval
        v = self.verdict(sha)
        self.assertEqual(v.state, approval.INVALID)
        self.assertIn("'release-1'", v.detail)

    def test_a_lightweight_tag_is_refused(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, annotated=False)
        self.assertEqual(self.verdict(sha).state, approval.INVALID)
        self.assertIn("lightweight", self.verdict(sha).detail)

    def test_an_unsigned_annotated_tag_is_refused(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, sign=False)
        v = self.verdict(sha)
        self.assertEqual((v.state, v.detail), (approval.INVALID, f"approved/{sha} has no SSH signature"))

    def test_without_the_file_it_is_not_enforced(self):
        sha = self.w.commit()
        v = self.verdict(sha)
        self.assertEqual(v.state, approval.NOT_ENFORCED)
        self.assertTrue(v.passes)
        self.assertTrue(v.detail.startswith("not enforced: no allowed_signers"))

    def test_once_the_file_exists_an_empty_or_unreadable_one_blocks(self):
        sha = self.w.commit()
        self.w.tag(sha)
        f = approval.signers_file(self.home)
        self.home.mkdir(parents=True)
        f.write_text("")
        self.assertEqual(self.verdict(sha).state, approval.INVALID)
        f.unlink()
        f.symlink_to(self.tmp / "nowhere")               # a dangling link is not "no file"
        self.assertEqual(self.verdict(sha).state, approval.INVALID)

    def test_a_git_that_does_not_end_is_a_refusal_not_a_crash(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        mirror = self.mirror()
        with mock.patch.object(approval.subprocess, "run", side_effect=subprocess.TimeoutExpired("git", 60)):
            v = approval.check(self.home, mirror, sha)
        self.assertEqual((v.state, v.detail), (approval.UNCHECKED, f"the tag approved/{sha} could not be checked: "
                                                                 "TimeoutExpired"))

    def test_a_tag_message_that_is_not_utf8_is_read_not_a_crash(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, message=b"approved \xff\xfe caf\xe9\n")
        self.assertEqual(self.verdict(sha).state, approval.APPROVED, self.verdict(sha).detail)
        self.w.tag(sha, key="stranger", message=b"\xff\xfe\n")
        v = approval.verdict(self.home, self.s.state_dir, self.w.name, self.mirror(), sha)
        self.assertEqual(v.state, approval.INVALID)

    def test_a_signers_file_others_can_write_is_refused(self):
        sha = self.w.commit()
        f = self.w.signers(self.home, "dalton")
        self.w.tag(sha)
        f.chmod(0o620)
        v = self.verdict(sha)
        self.assertEqual(v.state, approval.INVALID)
        self.assertIn("can be written by group or others", v.detail)
        f.chmod(0o600)
        self.assertEqual(self.verdict(sha).state, approval.APPROVED)

    def test_once_seen_a_missing_signers_file_is_invalid_not_unenforced(self):
        sha = self.w.commit()
        f = self.w.signers(self.home, "dalton")
        self.w.tag(sha)
        mirror = self.mirror()
        self.assertEqual(approval.verdict(self.home, self.s.state_dir, self.w.name, mirror, sha).state,
                         approval.APPROVED)
        f.rename(self.home / "allowed_signers.off")
        v = approval.verdict(self.home, self.s.state_dir, self.w.name, mirror, sha)
        self.assertEqual(v.state, approval.INVALID)
        self.assertIn("allowed_signers was here and is gone", v.detail)
        self.assertTrue(approval.load(self.s.state_dir)["signers_seen"])

    def test_no_git_configuration_is_changed(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha)
        mirror = self.mirror()
        before = (mirror / "config").read_text()
        self.assertEqual(approval.check(self.home, mirror, sha).state, approval.APPROVED)
        self.assertEqual((mirror / "config").read_text(), before)


class RunTest(Case):
    """A run of main from the poll to its record: blocked before anything of the commit runs, then retried."""

    def setUp(self):
        super().setUp()
        self.flows, self.exports = [], []
        fakes = [(pipeline, "main_flow", self.main_flow), (pipeline, "redeploy_flow", self.redeploy_flow),
                 (pipeline.gitops, "export", lambda *a: self.exports.append(a)),
                 (pipeline, "_resolve", lambda run: ("ok", {}, [], "resolved")),
                 (pipeline, "sh", lambda *a, **k: 0), (pipeline, "prune_images", lambda *a: None),
                 (pipeline, "cleanup_label", lambda *a: None), (pipeline.housekeeping, "maybe_run", lambda s: None),
                 (pipeline.Docker, "cleanup", lambda self: None)]
        for target, name, fake in fakes:
            p = mock.patch.object(target, name, fake)
            p.start()
            self.addCleanup(p.stop)

    def main_flow(self, run):
        self.flows.append(("main", run.sha))
        run.result = "passed"

    def redeploy_flow(self, run):
        self.flows.append(("redeploy", run.sha))
        run.result = "passed"

    def execute(self, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            return pipeline.execute_run(*args)

    def poll(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            pipeline.poll(self.s)
        return out.getvalue()

    def state(self):
        return json.loads((self.s.state_dir / "state.json").read_text())[self.w.name]["main"]

    def runs(self):
        hist = self.s.artifacts / self.w.name / "main" / "history.jsonl"
        return [json.loads(l) for l in hist.read_text().splitlines()]

    def summary(self, run_id):
        d = self.s.artifacts / self.w.name / "main" / run_id
        return json.loads((d / "summary.json").read_text()), (d / "summary.md").read_text()

    def test_no_tag_blocks_then_the_tag_alone_runs_it(self):
        sha = self.w.commit("feature")
        self.w.signers(self.home, "dalton")
        self.poll()
        self.assertEqual((self.flows, self.exports), ([], []))   # nothing of the commit was exported or run
        st = self.state()
        self.assertEqual((st["sha"], st["result"], st["awaiting_approval"]), (sha, "blocked", True))
        data, md = self.summary(st["run"])
        self.assertEqual([s["key"] for s in data["stages"]], ["approval"])
        self.assertIn("BLOCKED", md)
        self.assertIn(f"Awaiting approval: the tag approved/{sha} is missing", md)
        self.assertIn(f"bash ~/agentic-RPG/GMshield-pipeline/deploy/approve.sh {self.w.name}", md)
        self.assertEqual(data["commit"]["subject"], "feature")

        self.poll()                                      # still no tag: no new run
        self.assertEqual(len(self.runs()), 1)

        self.w.tag(sha)                                  # the tag arrives; no new commit
        out = self.poll()
        self.assertIn("approved since its blocked run", out)
        self.assertEqual(self.flows, [("main", sha)])
        st = self.state()
        self.assertEqual((st["result"], "awaiting_approval" in st), ("passed", False))
        self.assertEqual(self.summary(st["run"])[0]["stages"][0]["status"], "passed")
        self.poll()                                      # done: not run again
        self.assertEqual(len(self.flows), 1)

    def test_a_foreign_signature_blocks_and_says_so_and_is_not_retried(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, key="stranger")
        self.poll()
        self.poll()
        self.assertEqual(self.flows, [])
        self.assertEqual(len(self.runs()), 1)
        _, md = self.summary(self.state()["run"])
        self.assertIn(f"Awaiting approval: the tag approved/{sha} or its signature is invalid", md)
        self.assertIn("not accepted by allowed_signers", md)

    def test_a_rejected_tag_signed_again_by_dalton_runs_at_the_next_poll(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha, key="stranger")
        self.poll()
        self.assertEqual((self.flows, self.state()["awaiting_approval"]), ([], True))
        self.w.tag(sha)                                  # the same name, forced, now signed by Dalton
        self.poll()
        self.assertEqual(self.flows, [("main", sha)])
        self.assertEqual(self.state()["result"], "passed")

    def test_moving_main_back_to_an_older_approved_commit_is_blocked(self):
        self.w.signers(self.home, "dalton")
        old = self.w.commit("old")
        self.w.tag(old)
        self.poll()
        new = self.w.commit("new")
        self.w.tag(new)
        self.poll()
        self.assertEqual(self.flows, [("main", old), ("main", new)])
        self.w.git("push", "-q", "-f", str(self.w.origin), f"{old}:refs/heads/main")   # replay: main back to old
        self.poll()
        self.assertEqual(len(self.flows), 2)
        st = self.state()
        self.assertEqual((st["sha"], st["result"]), (old, "blocked"))
        _, md = self.summary(st["run"])
        self.assertIn("not a descendant of the last approved commit", md)
        self.assertEqual(approval.load(self.s.state_dir)["approved"][self.w.name], new)

    def test_deleting_the_signers_file_does_not_switch_the_check_off(self):
        sha = self.w.commit()
        f = self.w.signers(self.home, "dalton")
        self.w.tag(sha)
        self.poll()
        f.unlink()
        nxt = self.w.commit("next")                      # even with no tag at all: not "not enforced"
        self.poll()
        st = self.state()
        self.assertEqual((st["sha"], st["result"]), (nxt, "blocked"))
        self.assertIn("allowed_signers was here and is gone", self.summary(st["run"])[1])
        self.assertEqual(self.flows, [("main", sha)])

    def test_wrong_target_and_lightweight_block(self):
        for kind in ("target", "lightweight"):
            with self.subTest(kind):
                old = self.w.commit("old")
                sha = self.w.commit("new")
                self.w.signers(self.home, "dalton")
                if kind == "target":
                    self.w.tag(sha, target=old)
                else:
                    self.w.tag(sha, annotated=False)
                self.poll()
                self.assertEqual((self.state()["sha"], self.state()["result"]), (sha, "blocked"))
                self.assertEqual(self.flows, [])

    def test_not_enforced_runs_as_today_with_the_note(self):
        sha = self.w.commit()
        self.poll()
        self.assertEqual(self.flows, [("main", sha)])
        data, md = self.summary(self.state()["run"])
        self.assertIn("Approval not enforced: no allowed_signers on this server.", data["notes"])
        self.assertIn("not enforced: no allowed_signers", md)
        self.assertEqual(data["warnings"], 1)

    def test_the_self_update_without_a_tag_runs_no_test_and_leaves_the_runner(self):
        self.w.name = "GMshield-pipeline"
        self.repo = config.Repo("GMshield-pipeline", f"file://{self.w.origin}")
        self.s.repos = [self.repo]
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        calls = []
        with mock.patch.object(pipeline, "main_flow", REAL_MAIN_FLOW), \
                mock.patch.object(pipeline, "_self_update", lambda run: calls.append(run) or ("ok", {}, [], "")), \
                mock.patch.object(pipeline, "capture", lambda *a, **k: calls.append(a) or (0, "")):
            self.poll()
        self.assertEqual((calls, self.flows, self.exports), ([], [], []))
        self.assertEqual(self.state()["result"], "blocked")
        self.assertEqual(self.state()["sha"], sha)

    def test_a_redeploy_is_not_checked_again(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")             # and no tag at all
        run = self.execute(self.s, self.repo, "main", sha, self.mirror(), pipeline.REDEPLOY)
        self.assertEqual(self.flows, [("redeploy", sha)])
        self.assertNotIn("approval", [r.key for r in run.records])

    def test_a_develop_run_is_not_checked(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        with mock.patch.object(pipeline, "develop_flow", lambda run: self.flows.append(("develop", run.sha))):
            run = self.execute(self.s, self.repo, "develop", sha, self.mirror(), "full")
        self.assertEqual(self.flows, [("develop", sha)])
        self.assertNotIn("approval", [r.key for r in run.records])

    def test_the_approval_stage_comes_before_the_resolve_stage(self):
        sha = self.w.commit()
        self.w.signers(self.home, "dalton")
        self.w.tag(sha)
        order = []
        real = stages.execute
        with mock.patch.object(pipeline.stages, "execute", lambda run, key, *a: order.append(key) or real(run, key, *a)):
            self.execute(self.s, self.repo, "main", sha, self.mirror(), "full")
        self.assertEqual(order[:2], ["approval", "resolve"])
        self.assertEqual(self.flows, [("main", sha)])


class ApproveScriptTest(unittest.TestCase):
    """deploy/approve.sh, as Dalton runs it on his machine: against a local origin."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.w = World(self.tmp, "GMshield-backend")
        self.sha = self.w.commit("ready for production")

    def approve(self, *args, answer="yes\n", key="dalton", **env):
        e = {**self.w.env, "GMSHIELD_APPROVE_ORIGIN": f"file://{self.w.origins}",
             "GMSHIELD_APPROVE_DIR": str(self.tmp / "cache"), **env}
        argv = ["bash", str(APPROVE), *args] + (["--key", str(self.w.keys / key)] if key else [])
        res = subprocess.run(argv, input=answer, capture_output=True, text=True, env=e, timeout=60)
        for line in self.w.key_text():
            self.assertNotIn(line, res.stdout + res.stderr)    # the key is never shown
        return res

    def origin_tags(self):
        return self.w.git("tag", "-l", cwd=self.w.origin).split()

    def test_yes_pushes_the_signed_tag_of_the_head_and_the_runner_accepts_it(self):
        res = self.approve("backend")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(self.sha, res.stdout)
        self.assertIn("ready for production", res.stdout)
        self.assertIn("t <t@localhost>", res.stdout)
        self.assertEqual(self.origin_tags(), [f"approved/{self.sha}"])
        home = self.tmp / "home"
        self.w.signers(home, "dalton")
        mirror = gitops.sync_mirror(config.Repo("GMshield-backend", f"file://{self.w.origin}"), self.tmp / "mirrors")
        v = approval.check(home, mirror, self.sha)
        self.assertEqual(v.state, approval.APPROVED, v.detail)

    def test_it_shows_the_commits_since_the_last_approval_signed_by_this_key(self):
        self.assertEqual(self.approve("backend").returncode, 0)
        first = self.sha
        self.w.commit("second change")
        self.sha = self.w.commit("third change")
        self.w.tag(self.sha, key="stranger", name=f"approved/{self.w.git('rev-parse', 'HEAD~1')}",
                   target="HEAD~1")                       # a planted tag that would hide "second change"
        res = self.approve("backend", answer="no\n")
        self.assertIn(f"since the last approved one, {first[:12]}", res.stdout)
        self.assertIn("second change", res.stdout)
        self.assertIn("third change", res.stdout)
        self.assertNotIn("ready for production", res.stdout.split("== The commits")[1])

    def test_without_an_earlier_approval_it_shows_the_last_commits(self):
        res = self.approve("backend", answer="no\n")
        self.assertIn("the last 20 commits", res.stdout)
        self.assertIn("ready for production", res.stdout)

    def test_a_relative_key_path_works_from_the_caller_s_folder(self):
        e = {**self.w.env, "GMSHIELD_APPROVE_ORIGIN": f"file://{self.w.origins}",
             "GMSHIELD_APPROVE_DIR": str(self.tmp / "cache")}
        res = subprocess.run(["bash", str(APPROVE), "backend", "--key", "dalton"], input="yes\n", capture_output=True,
                             text=True, env=e, cwd=self.w.keys, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.origin_tags(), [f"approved/{self.sha}"])

    def test_anything_but_yes_makes_no_tag(self):
        res = self.approve("GMshield-backend", answer="y\n")
        self.assertEqual(res.returncode, 1)
        self.assertIn("Not approved", res.stdout)
        self.assertEqual(self.origin_tags(), [])

    def test_a_key_without_a_passphrase_is_refused_before_anything(self):
        plain = self.w.keys / "plain"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(plain)], check=True,
                       stdin=subprocess.DEVNULL)
        res = self.approve("backend", key="plain")
        self.assertEqual(res.returncode, 1)
        self.assertIn("has no passphrase", res.stderr)
        self.assertEqual(self.origin_tags(), [])
        self.assertFalse((self.tmp / "cache").exists())      # it fetched nothing either

    def test_the_key_comes_from_git_s_user_signingkey_and_a_file_that_is_no_key_is_refused(self):
        cfg = self.tmp / "gitconfig"
        cfg.write_text(f"[user]\n\tsigningkey = {self.w.keys / 'dalton.pub'}\n")
        res = self.approve("backend", key=None, GIT_CONFIG_GLOBAL=str(cfg))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.origin_tags(), [f"approved/{self.sha}"])
        junk = self.w.keys / "junk"
        junk.write_text("not a key\n")
        res = self.approve("backend", key="junk")
        self.assertEqual(res.returncode, 1)
        self.assertIn("not a private key", res.stderr)

    def test_no_key_and_usage(self):
        res = self.approve("backend", key=None)
        self.assertEqual(res.returncode, 1)
        self.assertIn("no signing key", res.stderr)
        self.assertEqual(self.approve(key=None).returncode, 2)
        self.assertEqual(self.approve("../x", key=None).returncode, 2)


if __name__ == "__main__":
    unittest.main()
