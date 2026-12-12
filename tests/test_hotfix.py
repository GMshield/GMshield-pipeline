"""Unit tests for the hotfix flow (a `hotfix/*` branch cut from main, reduced checks, then main) and for the sync
pull request the pipeline opens into develop after a release. Run: python3 -m unittest tests.test_hotfix -v"""
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from gmshield_ci import github, gitops, housekeeping, pipeline, stages
from gmshield_ci.config import Repo, Settings


def git(repo: Path, *args: str, check: bool = True) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false", *args],
                          check=check, capture_output=True, text=True).stdout.strip()


class HotfixCase(unittest.TestCase):
    """A small repository that stands in for the mirror: main, develop (one commit ahead), and hotfix branches."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.mirror = self.base / "mirror"
        self.mirror.mkdir()
        git(self.mirror, "init", "--quiet", "--initial-branch=main")
        self.commit("main", "first")
        git(self.mirror, "branch", "develop")
        self.s = Settings(home=self.base / "home", org="GMshield", branches=("develop", "main"),
                          registry="localhost:5000", prod_network="n", ci_slice="ci.slice",
                          repos=[Repo("GMshield-x", "https://github.com/GMshield/GMshield-x.git")],
                          images={}, semgrep_rulesets=[], limits={}, gates={})
        self.s.state_dir.mkdir(parents=True)

    def commit(self, branch: str, text: str) -> str:
        if git(self.mirror, "rev-parse", "--verify", "--quiet", "HEAD", check=False):   # not the first commit
            git(self.mirror, "checkout", "--quiet", branch)
        (self.mirror / "file.txt").write_text(text)
        git(self.mirror, "add", "file.txt")
        git(self.mirror, "commit", "--quiet", "-m", text)
        return git(self.mirror, "rev-parse", "HEAD")

    def hotfix(self, name: str, text: str, base: str = "main") -> str:
        git(self.mirror, "branch", f"hotfix/{name}", base)
        return self.commit(f"hotfix/{name}", text)

    def run_of(self, branch: str, sha: str, ref: str | None = None) -> pipeline.Run:
        run = pipeline.Run(self.s, self.s.repos[0], branch, sha, self.mirror, "full", ref=ref)
        run.tree = gitops.tree(self.mirror, sha)
        return run


class HotfixRefsTest(HotfixCase):
    def test_lists_only_branches_under_the_prefix(self):
        self.hotfix("a", "a")
        git(self.mirror, "branch", "feat/hotfix-like", "main")
        self.assertEqual(gitops.branches(self.mirror, "hotfix/"), ["hotfix/a"])

    def test_a_new_head_is_run_and_a_seen_one_is_not(self):
        sha = self.hotfix("a", "a")
        self.assertEqual(pipeline.hotfix_refs(self.s, self.mirror, {}), [("hotfix/a", sha)])
        self.assertEqual(pipeline.hotfix_refs(self.s, self.mirror, {"hotfix/a": sha}), [])
        new = self.commit("hotfix/a", "a2")
        self.assertEqual(pipeline.hotfix_refs(self.s, self.mirror, {"hotfix/a": sha}), [("hotfix/a", new)])

    def test_a_branch_main_already_holds_is_not_run(self):
        git(self.mirror, "branch", "hotfix/empty", "main")             # just created, no commit of its own
        sha = self.hotfix("merged", "m")
        git(self.mirror, "checkout", "--quiet", "main")
        git(self.mirror, "merge", "--quiet", "--no-ff", "-m", "merge", "hotfix/merged")
        self.assertEqual(pipeline.hotfix_refs(self.s, self.mirror, {}), [])
        self.assertTrue(gitops.is_ancestor(self.mirror, sha, gitops.head(self.mirror, "main")))

    def test_the_prefix_turned_off_runs_nothing_and_a_poll_is_capped(self):
        for n in "abc":
            self.hotfix(n, n)
        self.s.hotfix_prefix = ""
        self.assertEqual(pipeline.hotfix_refs(self.s, self.mirror, {}), [])
        self.s.hotfix_prefix = "hotfix/"
        self.s.limits = {"max_hotfix_branches": 2}
        self.assertEqual([r for r, _ in pipeline.hotfix_refs(self.s, self.mirror, {})], ["hotfix/a", "hotfix/b"])


class HotfixFlowTest(HotfixCase):
    def flow(self, run):
        with mock.patch.object(pipeline, "_source_checks") as checks:
            pipeline.hotfix_flow(run)
        return checks

    def test_a_branch_cut_from_main_runs_the_source_checks_and_becomes_promotable(self):
        sha = self.hotfix("a", "a")
        run = self.run_of(pipeline.HOTFIX, sha, "hotfix/a")
        checks = self.flow(run)
        checks.assert_called_once_with(run, with_tests=True)
        self.assertEqual(run.result, "passed")
        self.assertEqual(run.log_opts, f"{gitops.head(self.mirror, 'main')}..{sha}")
        rec = pipeline._read(self.s.state_dir / "promotions.json", {})["GMshield-x"][run.tree]
        self.assertEqual((rec["sha"], rec["hotfix"]), (sha, "hotfix/a"))

    def test_a_failed_check_records_no_promotion(self):
        sha = self.hotfix("a", "a")
        run = self.run_of(pipeline.HOTFIX, sha, "hotfix/a")
        with mock.patch.object(pipeline, "_source_checks",
                               side_effect=lambda r, with_tests: r.records.append(types.SimpleNamespace(status="failed"))):
            pipeline.hotfix_flow(run)
        self.assertEqual(run.result, "failed")
        self.assertFalse((self.s.state_dir / "promotions.json").exists())

    def test_a_branch_that_does_not_hold_mains_head_fails_before_any_check(self):
        sha = self.hotfix("old", "old")
        self.commit("main", "main moved on")
        run = self.run_of(pipeline.HOTFIX, sha, "hotfix/old")
        checks = self.flow(run)
        checks.assert_not_called()
        self.assertEqual(run.result, "failed")
        self.assertIn("does not hold main's head", run.records[0].reasons[0])
        self.assertFalse((self.s.state_dir / "promotions.json").exists())

    def test_the_flow_runs_none_of_the_develop_only_stages(self):
        import inspect
        src = inspect.getsource(pipeline.hotfix_flow)
        for stage in ("sonar.analyze", "dast_staging", "e2e.stage", "leak.stage", "stages.image"):
            self.assertNotIn(stage, src)

    def test_the_promotion_check_says_where_the_code_passed(self):
        run = types.SimpleNamespace(repo=types.SimpleNamespace(name="GMshield-x"), tree="t",
                                    promotions={"GMshield-x": {"t": {"sha": "s", "run": "r1", "hotfix": "hotfix/a"}}})
        outcome, metrics, _, detail = stages.promotion(run)
        self.assertEqual((outcome, metrics["promoted"]), ("ok", True))
        self.assertEqual(detail, "same code passed the hotfix checks (hotfix/a) in run r1")
        run.promotions["GMshield-x"]["t"].pop("hotfix")
        self.assertEqual(stages.promotion(run)[3], "same code passed develop in run r1")

    def test_the_hotfix_reports_under_the_context_main_requires(self):
        sha = self.hotfix("a", "a")
        sent = []
        with mock.patch.object(pipeline.github, "status", side_effect=lambda *a: sent.append(a)), \
                mock.patch.object(pipeline, "hotfix_flow",
                                  side_effect=lambda r: setattr(r, "result", "passed")) as flow, \
                mock.patch.object(pipeline.stages, "execute",
                                  return_value=[types.SimpleNamespace(status="passed")]), \
                mock.patch.object(pipeline.report, "write_run"), \
                mock.patch.object(pipeline.stages, "prune_secret_folders"), \
                mock.patch.object(pipeline, "sh"), mock.patch.object(pipeline, "prune_images"):
            run = pipeline.execute_run(self.s, self.s.repos[0], pipeline.HOTFIX, sha, self.mirror, ref="hotfix/a")
        flow.assert_called_once()
        self.assertEqual(run.dir.parent.name, "hotfix")                # one artifacts folder, whatever the branch
        self.assertEqual([(a[3], a[4]) for a in sent], [("pending", "gmshield-ci/develop"),
                                                        ("success", "gmshield-ci/develop")])
        self.assertTrue(sent[-1][5].startswith("HOTFIX checks (reduced) PASSED"))

    def test_the_state_entry_keeps_live_branches_and_suits_housekeeping(self):
        a, b = self.hotfix("a", "a"), self.hotfix("b", "b")
        state, file = {"GMshield-x": {"hotfix": {"refs": {"hotfix/gone": "1" * 40, "hotfix/a": a}}}}, \
            self.s.state_dir / "state.json"
        run = self.run_of(pipeline.HOTFIX, b, "hotfix/b")
        run.result = "passed"
        pipeline._record_hotfix(state, file, run, ["hotfix/a", "hotfix/b"])
        entry = pipeline._read(file, {})["GMshield-x"]["hotfix"]
        self.assertEqual(entry["refs"], {"hotfix/a": a, "hotfix/b": b})
        self.assertEqual((entry["ref"], entry["result"]), ("hotfix/b", "passed"))
        self.assertIn(run.id, housekeeping.protected_runs(self.s.artifacts, pipeline._read(file, {})))


class SyncTest(HotfixCase):
    def release(self):
        """main gets a merge commit develop lacks, as after any release."""
        self.commit("develop", f"work {len(git(self.mirror, 'rev-list', '--all').splitlines())}")
        git(self.mirror, "checkout", "--quiet", "main")
        git(self.mirror, "merge", "--quiet", "--no-ff", "-m", "merge develop", "develop")
        run = self.run_of("main", gitops.head(self.mirror, "main"))
        run.release_tag = "r2026.12.12-1500-abcdef12"
        return run

    def test_a_release_develop_lacks_opens_the_sync(self):
        run = self.release()
        with mock.patch.object(pipeline.github, "open_sync", return_value=(True, "pull request URL opened")) as o:
            pipeline._sync_develop(run)
        o.assert_called_once_with("GMshield", "GMshield-x", run.sha, "r2026.12.12-1500-abcdef12")
        self.assertEqual(run.notes, ["Sync into develop: pull request URL opened."])

    def test_no_sync_when_develop_already_holds_main_or_it_is_turned_off(self):
        run = self.release()
        git(self.mirror, "checkout", "--quiet", "develop")
        git(self.mirror, "merge", "--quiet", "--ff-only", "main")
        with mock.patch.object(pipeline.github, "open_sync") as o:
            pipeline._sync_develop(run)
            run2 = self.release()
            self.s.sync_after_release = False
            pipeline._sync_develop(run2)
        o.assert_not_called()

    def test_a_sync_that_fails_is_a_note_and_never_an_error(self):
        run = self.release()
        with mock.patch.object(pipeline.github, "open_sync", side_effect=RuntimeError("x")):
            pipeline._sync_develop(run)
        self.assertEqual(run.notes, ["Sync into develop: failed (RuntimeError). develop does not have this "
                                     "release's commit yet."])

    def test_main_flow_opens_the_sync_only_after_the_release(self):
        import inspect
        src = inspect.getsource(pipeline.main_flow)
        self.assertLess(src.index("_release"), src.index("_sync_develop(run)"))


class OpenSyncTest(unittest.TestCase):
    SHA = "0123456789abcdef0123456789abcdef01234567"

    def call(self, answers):
        calls = []

        def api(method, path, body):
            calls.append((method, path, body))
            return answers[len(calls) - 1]
        with mock.patch.object(github, "_token", return_value="t"), mock.patch.object(github, "_api", side_effect=api):
            return github.open_sync("GMshield", "GMshield-x", self.SHA, "r1"), calls

    def test_branch_then_pull_request_into_develop(self):
        (opened, what), calls = self.call([(201, {}), (201, {"html_url": "https://example.invalid/pull/9"})])
        self.assertTrue(opened)
        self.assertEqual(what, "pull request https://example.invalid/pull/9 opened")
        self.assertEqual(calls[0][1:], ("/repos/GMshield/GMshield-x/git/refs",
                                        {"ref": "refs/heads/sync/main-01234567", "sha": self.SHA}))
        self.assertEqual((calls[1][2]["head"], calls[1][2]["base"]), ("sync/main-01234567", "develop"))

    def test_a_token_without_the_permission_leaves_the_branch_and_says_what_to_do(self):
        (opened, what), _ = self.call([(201, {}), (403, {})])
        self.assertFalse(opened)
        self.assertIn("Pull requests (read and write)", what)

    def test_a_branch_that_cannot_be_made_opens_nothing(self):
        (opened, what), calls = self.call([(403, {})])
        self.assertEqual((opened, len(calls)), (False, 1))
        self.assertIn("not created (HTTP 403)", what)

    def test_an_existing_branch_still_gets_its_pull_request(self):
        (opened, _), calls = self.call([(422, {}), (201, {"html_url": "u"})])
        self.assertEqual((opened, len(calls)), (True, 2))

    def test_no_token_does_nothing(self):
        with mock.patch.object(github, "_token", return_value=None), mock.patch.object(github, "_api") as api:
            self.assertEqual(github.open_sync("GMshield", "GMshield-x", self.SHA, "r1"), (False, "skipped (no token)"))
        api.assert_not_called()


if __name__ == "__main__":
    unittest.main()
