"""The backup and the restore test (Story 10.6 part B) against fakes of docker, restic and SMTP.

`FakeShell` plays the docker CLI: production's containers and volumes, restic's two repositories (local and off-site)
in memory, the throwaway's containers, networks and volumes, and the backend's restore check. Every command is
recorded, so the tests also check what never happens: a secret on a command line, a production network or the ledger
volume in a backup, a throwaway left behind. Run: python3 -m unittest tests.test_backups -v
"""
import contextlib
import io
import json
import smtplib
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

from gmshield_ci import backups, pipeline
from gmshield_ci.config import Settings

RESTIC = "restic/restic:0.20.0@sha256:test"
POSTGRES = "postgres:18.6-alpine@sha256:test"
REDIS = "redis:8.10.3-alpine@sha256:test"
BACKEND_IMAGE = "localhost:5000/gmshield-backend:abc123"
BACKEND_IMAGE_ID = "sha256:img"
OWNER = "0f000000-0000-4000-8000-000000000001"
SYSTEM = "0f000000-0000-4000-8000-000000000002"
SECRETS = {"GMSHIELD_BACKUP_PASSWORD": "repo-pass-SECRET",
           "GMSHIELD_BACKUP_OFFSITE_REPOSITORY": "s3:https://acct.r2.cloudflarestorage.com/gm-bucket/gmshield",
           "GMSHIELD_BACKUP_OFFSITE_ACCESS_KEY_ID": "keyid-SECRET",
           "GMSHIELD_BACKUP_OFFSITE_SECRET_ACCESS_KEY": "secretkey-SECRET",
           "GMSHIELD_BACKUP_ALERT_TO": "dalton@example.test"}
BACKEND_SECRETS = {"GMSHIELD_VAULT_MASTER_KEY": "master-SECRET", "GMSHIELD_VAULT_INDEX_KEY": "index-SECRET",
                   "GMSHIELD_MAIL_APP_PASSWORD": "abcd efgh ijkl mnop", "GMSHIELD_DB_PASSWORD": "db-SECRET"}
PIPELINE_SAMPLE_SQL = (
    "select s.owner_id, s.system_id,"
    " (select count(*) from passage p where p.owner_id = s.owner_id),"
    " (select coalesce(sum(f.piece_count), 0) from version_file f where f.owner_id = s.owner_id)"
    " + (select coalesce(sum(u.piece_count), 0) from upload u where u.owner_id = s.owner_id and u.state = 'complete')"
    " from sample_library s")
DUMP = b"--\n-- PostgreSQL database dump\n--\nCOPY passage ...\n--\n-- PostgreSQL database dump complete\n--\n\n" \
       b"\\unrestrict abcdef\n\n"


def option(cmd: list[str], flag: str) -> list[str]:
    return [cmd[i + 1] for i, a in enumerate(cmd[:-1]) if a == flag]


class FakeShell(backups.Shell):
    def __init__(self):
        self.calls: list[tuple[list[str], dict]] = []
        self.repos = {"local": None, "offsite": None}       # None: not initialised; else a list of snapshots
        self.offsite_up = True
        self.postgres_up = True
        self.dump = DUMP
        self.dump_rc = 0
        self.files_rc = 0
        self.sample = f"{OWNER}|{SYSTEM}|1200|64"
        self.backend_rc = 0
        self.backend_line = {"event": "restore_check.passed", "ownerId": OWNER, "passages": 1200, "filePieces": 64,
                             "ledgerConfirmed": 2, "replayMissing": 0}
        self.scratch: dict[str, set] = {"ps": set(), "network": set(), "volume": set()}
        self.counter = 0
        self.forget_rc = {"local": 0, "offsite": 0}    # forget --prune's exit, per repository
        self.copy_rc = 0
        self.missing_images: set[str] = set()
        self.explode_on: str | None = None             # a docker verb that raises (an unexpected error)
        self.keys: dict[str, dict] = {"local": {}, "offsite": {}}   # restic's keys per repository: id -> password
        self.key_counter = 0
        self.kill_after: str | None = None             # "key add": the run is killed right after it
        self.kill_in = "local"

    def _key_id(self) -> str:
        self.key_counter += 1
        return f"{self.key_counter:02d}" + "ab" * 31

    @staticmethod
    def assertion(ok: bool, what: str) -> None:
        if not ok:
            raise AssertionError(what)

    # --- helpers
    def _record(self, cmd, env):
        self.calls.append((list(cmd), dict(env or {})))

    def restic_calls(self):
        out = []
        for cmd, env in self.calls:
            if RESTIC in cmd and "--entrypoint" not in cmd:
                out.append((cmd[cmd.index(RESTIC) + 1:], env, cmd))
        return out

    def _repo(self, env) -> str:
        return "local" if env.get("RESTIC_REPOSITORY") == "/repo" else "offsite"

    def _restic(self, args, env, cmd, stdin: bytes | None = None) -> backups.Result:
        which = self._repo(env)
        if which == "offsite" and not self.offsite_up:
            return backups.Result(1, b"", "Fatal: unable to open repository")
        repo = self.repos[which]
        verb = args[0]
        if verb == "init":
            self.repos[which] = []
            self.keys[which] = {self._key_id(): env.get("RESTIC_PASSWORD")}
            return backups.Result(0)
        if repo is None:
            return backups.Result(10)
        keys = self.keys[which]
        current = next((k for k, pw in keys.items() if pw == env.get("RESTIC_PASSWORD")), None)
        if keys and current is None:                    # a repository a test made by hand has no key: any opens it
            return backups.Result(12, b"", "Fatal: wrong password or no key found")
        if verb == "cat":
            return backups.Result(0)
        if verb == "key":
            sub = args[1]
            if sub == "list":
                return backups.Result(0, json.dumps([{"current": k == current, "id": k, "userName": "root",
                                                      "hostName": "gmshield"} for k in keys]).encode())
            if sub == "add":
                self.assertion(args[2:] == ["--new-password-file", "/dev/stdin"] and "-i" in cmd, "key add")
                password = (stdin or b"").decode().rstrip("\n")
                self.assertion(bool(password), "a new password on standard input")
                key = self._key_id()
                keys[key] = password
                if self.kill_after == "key add" and which == self.kill_in:
                    raise Killed()
                return backups.Result(0, f"saved new key with ID {key}".encode())
            if sub == "remove":
                if args[2] == current:
                    return backups.Result(1, b"", "Fatal: refusing to remove key currently used")
                if args[2] not in keys:
                    return backups.Result(1, b"", "no matching ID found")
                del keys[args[2]]
                return backups.Result(0)
        if verb == "unlock":
            return backups.Result(0)
        if verb == "backup":
            tags = option(args, "--tag")
            self.counter += 1
            sid = f"{self.counter:08x}" + "0" * 56
            if "--stdin" in args:
                snap = {"id": sid, "time": f"2026-12-04T05:30:{self.counter:02d}Z", "tags": tags,
                        "paths": ["/gmshield.sql"], "data": stdin}
            else:
                if self.files_rc:
                    return backups.Result(self.files_rc)
                manifest = next(m.split(":")[0] for m in option(cmd, "-v") if m.endswith(":/backup/manifest.json:ro"))
                snap = {"id": sid, "time": f"2026-12-04T05:30:{self.counter:02d}Z", "tags": tags,
                        "paths": ["/backup"], "manifest": Path(manifest).read_bytes()}
            repo.append(snap)
            summary = {"message_type": "summary", "snapshot_id": sid, "total_bytes_processed": 4096, "data_added": 10}
            return backups.Result(0, (json.dumps({"message_type": "status"}) + "\n" + json.dumps(summary)).encode())
        if verb == "forget":
            if "--keep-within" in args and self.forget_rc[which]:
                return backups.Result(self.forget_rc[which])
            if "--keep-within" not in args:
                self.repos[which] = [s for s in repo if s["id"] not in args[1:]]
            return backups.Result(0)
        if verb == "copy":
            if self.copy_rc:
                return backups.Result(self.copy_rc)
            local = self.repos["local"] or []
            have = {s["id"] for s in repo}
            repo.extend(dict(s) for s in local if s["id"] not in have)
            return backups.Result(0)
        if verb == "snapshots":
            return backups.Result(0, json.dumps([{k: v for k, v in s.items() if k in ("id", "time", "tags", "paths")}
                                                 for s in repo]).encode())
        if verb == "dump":
            snap = next(s for s in repo if s["id"] == args[1])
            return backups.Result(0, snap["manifest"] if args[2] == "/backup/manifest.json" else snap["data"])
        if verb == "restore":
            return backups.Result(0)
        raise AssertionError(f"unexpected restic {args}")

    def _label_kind(self, cmd):
        labels = option(cmd, "--label")
        return any(l.startswith("gmshield.restore-test=") for l in labels)

    # --- the docker CLI
    def run(self, cmd, *, env=None, input=None, timeout=600):
        self._record(cmd, env)
        if self.explode_on and cmd[1:1 + len(self.explode_on.split())] == self.explode_on.split():
            raise RuntimeError("boom with a detail that must not reach a line")
        if cmd[:2] == ["docker", "inspect"]:
            return backups.Result(0, f"{BACKEND_IMAGE}|{BACKEND_IMAGE_ID}".encode())
        if cmd[:3] == ["docker", "image", "inspect"]:
            return backups.Result(1 if cmd[3] in self.missing_images else 0)
        if cmd[:2] == ["docker", "logs"]:
            return backups.Result(0, (json.dumps({"event": "restore_check.started"}) + "\n").encode())
        if cmd[:2] == ["docker", "exec"] and "psql" in cmd and "-c" in cmd:
            if not self.postgres_up:
                return backups.Result(2)
            sql = cmd[cmd.index("-c") + 1]
            return backups.Result(0, b"t\n" if sql == backups.SAMPLE_TABLE_SQL else (self.sample + "\n").encode())
        if cmd[:2] == ["docker", "run"] and RESTIC in cmd and "--entrypoint" not in cmd:
            if self._label_kind(cmd):
                self.scratch["ps"].add(cmd[cmd.index("--name") + 1])
                self.scratch["ps"].discard(cmd[cmd.index("--name") + 1])     # --rm
            return self._restic(cmd[cmd.index(RESTIC) + 1:], env or {}, cmd, stdin=input)
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return backups.Result(0)
        if cmd[:3] == ["docker", "network", "create"]:
            self.scratch["network"].add(cmd[-1])
            return backups.Result(0)
        if cmd[:3] == ["docker", "volume", "create"]:
            self.scratch["volume"].add(cmd[-1])
            return backups.Result(0)
        if cmd[:2] == ["docker", "run"]:
            name = cmd[cmd.index("--name") + 1] if "--name" in cmd else None
            if "-d" in cmd:
                self.scratch["ps"].add(name)
                return backups.Result(0, b"cid\n")
            if "--rm" in cmd:
                return backups.Result(0)
            self.scratch["ps"].add(name)                    # the backend: kept until the cleanup
            return backups.Result(self.backend_rc, (json.dumps({"event": "application.other"}) + "\n"
                                                    + json.dumps(self.backend_line) + "\n").encode())
        if cmd[:2] == ["docker", "exec"]:
            if "redis-cli ping" in " ".join(cmd):
                return backups.Result(0, b"PONG\n")
            return backups.Result(0)
        if cmd[:3] == ["docker", "ps", "-aq"]:
            return backups.Result(0, "\n".join(sorted(self.scratch["ps"])).encode())
        if cmd[:3] == ["docker", "network", "ls"]:
            return backups.Result(0, "\n".join(sorted(self.scratch["network"])).encode())
        if cmd[:3] == ["docker", "volume", "ls"]:
            return backups.Result(0, "\n".join(sorted(self.scratch["volume"])).encode())
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.scratch["ps"] -= set(cmd[4:])
            return backups.Result(0)
        if cmd[:3] == ["docker", "network", "rm"]:
            self.scratch["network"] -= set(cmd[3:])
            return backups.Result(0)
        if cmd[:3] == ["docker", "volume", "rm"]:
            self.scratch["volume"] -= set(cmd[4:])
            return backups.Result(0)
        if cmd[:2] == ["docker", "kill"]:
            return backups.Result(0)
        raise AssertionError(f"unexpected command {cmd}")

    def relay(self, producer, consumer, *, env=None, timeout=3600, tail=None, kill=None):
        self._record(producer, env)
        self._record(consumer, env)
        if "pg_dump" in producer:
            if not self.postgres_up:
                return backups.Relayed(1, 137, b"", 0, False)
            data = self.dump
            complete = self.dump_rc == 0 and (tail is None or tail in data[-2048:])
            if not complete:
                if kill:
                    self._record(kill, None)
                return backups.Relayed(self.dump_rc, 137, b"", len(data), False)
            r = self._restic(consumer[consumer.index(RESTIC) + 1:], env or {}, consumer, stdin=data)
            return backups.Relayed(0, r.rc, r.out, len(data), True)
        # restic dump -> psql
        r = self._restic(producer[producer.index(RESTIC) + 1:], env or {}, producer)
        return backups.Relayed(r.rc, 0, b"", len(r.out), r.rc == 0)


class Killed(BaseException):
    """A kill -9 of the command at that point: nothing after it runs, no handler catches it."""


class FakeSMTP:
    sent: list = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port = host, port
        self.log = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.log.append("starttls")

    def login(self, user, password):
        self.log.append(("login", user, password))

    def send_message(self, msg):
        FakeSMTP.sent.append((self.log[:], msg))


class BackupsTest(unittest.TestCase):

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        secrets_dir = self.home / "secrets"
        secrets_dir.mkdir()
        (secrets_dir / "backup.env").write_text("".join(f"{k}={v}\n" for k, v in SECRETS.items()))
        (secrets_dir / "backend.env").write_text("".join(f"{k}={v}\n" for k, v in BACKEND_SECRETS.items()))
        self.s = Settings(home=self.home, org="GMshield", branches=("develop", "main"), registry="localhost:5000",
                          prod_network="gmshield-app", ci_slice="ci.slice", repos=[],
                          images={"restic": RESTIC, "postgres": POSTGRES, "redis": REDIS}, semgrep_rulesets=[],
                          limits={"startup": 5}, gates={})
        self.shell = FakeShell()
        FakeSMTP.sent = []
        self.out = io.StringIO()
        journal = backups.Journal(self.s.state_dir, self.out)
        self.ctx = backups.Context(self.s, shell=self.shell, journal=journal, out=self.out,
                                   alerts=backups.Alerts(self.s.secrets_dir, journal, smtp_factory=FakeSMTP),
                                   source_wait=0)

    def lines(self) -> list[dict]:
        return [json.loads(l) for l in self.out.getvalue().splitlines()]

    def events(self) -> list[str]:
        return [l["event"] for l in self.lines()]

    def assert_no_secret_anywhere(self):
        printed = self.out.getvalue() + (self.home / "state" / "backups" / "history.jsonl").read_text()
        mails = "".join(str(m) for _, m in FakeSMTP.sent)
        for value in [*SECRETS.values(), *BACKEND_SECRETS.values()]:
            if "@" in value or value.startswith("s3:"):
                continue                        # the alert address and the repository URL are not secrets
            for cmd, _ in self.shell.calls:
                self.assertNotIn(value, " ".join(cmd))
            self.assertNotIn(value, printed)
            self.assertNotIn(value, mails)

    # ---------------------------------------------------------------- backup

    def test_a_nightly_backup_makes_two_snapshots_copies_them_off_site_and_prunes_both(self):
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)

        local = self.shell.repos["local"]
        self.assertEqual(len(local), 2)
        db, files = local
        self.assertIn("db", db["tags"])
        self.assertIn("files", files["tags"])
        self.assertEqual(backups.run_tag(db), backups.run_tag(files))
        self.assertEqual(db["data"], DUMP)
        manifest = json.loads(files["manifest"])
        self.assertEqual(manifest["version"], 1)
        self.assertEqual(manifest["backendImage"], BACKEND_IMAGE)
        self.assertEqual(manifest["sample"], {"ownerId": OWNER, "systemId": SYSTEM, "passages": 1200,
                                              "filePieces": 64})
        # Off-site: created from the local repository's chunker parameters, then filled with copy.
        self.assertEqual([s["id"] for s in self.shell.repos["offsite"]], [db["id"], files["id"]])
        verbs = [(args[0], self.shell._repo(env)) for args, env, _ in self.shell.restic_calls()]
        self.assertIn(("init", "offsite"), verbs)
        init = next(args for args, env, _ in self.shell.restic_calls() if args[0] == "init"
                    and self.shell._repo(env) == "offsite")
        self.assertEqual(init, ["init", "--from-repo", "/repo", "--copy-chunker-params"])
        prunes = [(self.shell._repo(env), args) for args, env, _ in self.shell.restic_calls() if args[0] == "forget"]
        self.assertEqual(prunes, [("local", ["forget", "--tag", "gmshield-backup", "--keep-within", "30d", "--prune"]),
                                  ("offsite", ["forget", "--tag", "gmshield-backup", "--keep-within", "30d",
                                               "--prune"])])
        self.assertEqual(self.events(), ["backup.done", "backup.offsite_done"])
        done = self.lines()[0]
        self.assertEqual(done["passages"], 1200)
        self.assertEqual(done["filePieces"], 64)
        self.assertEqual(FakeSMTP.sent, [])
        self.assert_no_secret_anywhere()

    def test_a_backup_holds_the_database_files_and_manifest_only_read_only_and_on_no_network(self):
        backups.backup(self.ctx)

        mounts = [m for cmd, _ in self.shell.calls for m in option(cmd, "-v")]
        self.assertIn("gmshield-backend-files:/backup/files:ro", mounts)
        self.assertFalse([m for m in mounts if m.startswith(("gmshield-backend-ledger", "redis", "qdrant",
                                                             "gmshield-worker"))])
        for args, env, cmd in self.shell.restic_calls():
            self.assertIn("--cap-drop", cmd)
            self.assertEqual(option(cmd, "--network"), ["bridge" if self.shell._repo(env) == "offsite" else "none"])
            self.assertEqual(option(cmd, "--cgroup-parent"), ["ci.slice"])
        dump = next(cmd for cmd, _ in self.shell.calls if "pg_dump" in cmd)
        self.assertEqual(dump[:5], ["docker", "exec", "-u", "postgres", "postgres"])
        # Bounded inside the container: a killed docker exec client must not leave pg_dump running in production.
        self.assertEqual(dump[5:8], ["timeout", str(backups.DUMP_TIMEOUT), "pg_dump"])
        self.assertIn("gmshield", dump)
        # No dump file: the manifest is the only file written, and it is gone afterwards.
        self.assertEqual(list((self.home / "state" / "backups").glob("manifest-*")), [])

    def test_a_failed_dump_records_no_backup_prunes_nothing_and_alerts(self):
        for failure in ("exit", "truncated"):
            with self.subTest(failure):
                self.setUp()
                if failure == "exit":
                    self.shell.dump_rc = 1
                else:
                    self.shell.dump = DUMP[:40]
                self.assertEqual(backups.backup(self.ctx), backups.EXIT_FAILED)
                self.assertEqual(self.shell.repos["local"], [])
                self.assertFalse([a for a, _, _ in self.shell.restic_calls() if a[0] in ("forget", "copy")])
                self.assertTrue(any(cmd[:2] == ["docker", "kill"] for cmd, _ in self.shell.calls))
                self.assertEqual(self.events(), ["backup.failed"])
                self.assertEqual(self.lines()[0]["code"], "dump_failed")
                self.assertEqual(len(FakeSMTP.sent), 1)
                self.assertEqual(FakeSMTP.sent[0][1]["Subject"], "GMshield backup.failed: dump_failed")

    def test_postgres_down_fails_before_any_snapshot(self):
        self.shell.postgres_up = False

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_FAILED)

        self.assertEqual(self.shell.repos["local"], [])
        self.assertEqual(self.lines()[0]["code"], "postgres_unavailable")
        self.assertEqual(len(FakeSMTP.sent), 1)

    def test_a_failed_files_snapshot_forgets_the_runs_database_snapshot(self):
        self.shell.files_rc = 3

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_FAILED)

        self.assertEqual(self.shell.repos["local"], [])
        self.assertEqual(self.lines()[0]["code"], "files_failed")
        self.assertFalse([a for a, _, _ in self.shell.restic_calls() if a[:2] == ["forget", "--tag"]])

    def test_off_site_down_keeps_the_local_backup_alerts_and_the_next_run_copies_again(self):
        self.shell.offsite_up = False
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OFFSITE)
        self.assertEqual(len(self.shell.repos["local"]), 2)
        self.assertIsNone(self.shell.repos["offsite"])
        self.assertEqual(self.events(), ["backup.done", "backup.offsite_failed"])
        self.assertEqual(FakeSMTP.sent[0][1]["Subject"], "GMshield backup.offsite_failed: repository_unreadable")

        self.shell.offsite_up = True
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)
        self.assertEqual(len(self.shell.repos["offsite"]), 4)

    def test_a_failed_local_prune_keeps_the_backup_copies_off_site_alerts_and_exits_3(self):
        self.shell.forget_rc["local"] = 1

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OFFSITE)

        self.assertEqual(self.events(), ["backup.done", "backup.prune_failed", "backup.offsite_done"])
        self.assertEqual(self.lines()[1]["code"], "prune_failed")
        self.assertEqual([m["Subject"] for _, m in FakeSMTP.sent], ["GMshield backup.failed: prune_failed"])
        self.assertEqual(len(self.shell.repos["offsite"]), 2)

    def test_a_failed_off_site_copy_or_prune_alerts_offsite_failed_and_exits_3(self):
        for switch, code in (("copy", "copy_failed"), ("prune", "prune_failed")):
            with self.subTest(switch):
                self.setUp()
                if switch == "copy":
                    self.shell.copy_rc = 1
                else:
                    self.shell.forget_rc["offsite"] = 1
                self.assertEqual(backups.backup(self.ctx), backups.EXIT_OFFSITE)
                self.assertEqual(self.events(), ["backup.done", "backup.offsite_failed"])
                self.assertEqual(self.lines()[1]["code"], code)
                self.assertEqual([m["Subject"] for _, m in FakeSMTP.sent],
                                 [f"GMshield backup.offsite_failed: {code}"])
                self.assertEqual(len(self.shell.repos["local"]), 2)

    def write_backup_env(self, **values):
        (self.home / "secrets" / "backup.env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))

    def test_without_the_off_site_values_the_backup_stays_local_says_so_and_alerts_no_one(self):
        self.write_backup_env(**{k: v for k, v in SECRETS.items() if k not in backups.OFFSITE})

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)

        self.assertEqual(len(self.shell.repos["local"]), 2)
        self.assertIsNone(self.shell.repos["offsite"])
        self.assertFalse([a for a, env, _ in self.shell.restic_calls() if self.shell._repo(env) == "offsite"])
        self.assertFalse([cmd for cmd, _ in self.shell.calls if option(cmd, "--network") == ["bridge"]])
        self.assertEqual(self.events(), ["backup.done", "backup.offsite_skipped"])
        self.assertEqual(self.lines()[1]["reason"], "not_configured")
        self.assertEqual(self.lines()[1]["run"], self.lines()[0]["run"])
        self.assertEqual(FakeSMTP.sent, [])
        self.assert_no_secret_anywhere()

    def test_a_partial_off_site_set_fails_by_name_before_any_snapshot(self):
        self.write_backup_env(**{k: v for k, v in SECRETS.items() if k != backups.OFFSITE_SECRET})

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_FAILED)

        self.assertIsNone(self.shell.repos["local"])
        self.assertEqual(self.events(), ["backup.failed"])
        self.assertEqual(self.lines()[0]["code"], "secrets_missing")
        self.assertIn(backups.OFFSITE_SECRET, self.lines()[0]["settings"])
        self.assertNotIn(backups.OFFSITE_REPOSITORY, self.lines()[0]["settings"])
        self.assertEqual(FakeSMTP.sent[0][1]["Subject"], "GMshield backup.failed: secrets_missing")
        self.assert_no_secret_anywhere()

    def test_the_restore_test_needs_no_off_site_values(self):
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)
        self.write_backup_env(**{k: v for k, v in SECRETS.items() if k not in backups.OFFSITE})
        self.out.truncate(0)
        self.out.seek(0)

        self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_OK)

        self.assertEqual(self.events()[-1], "restore_test.passed")

    def test_an_unexpected_error_in_the_backup_is_a_line_and_an_alert(self):
        self.shell.explode_on = "exec"

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_FAILED)

        self.assertEqual(self.events(), ["backup.failed"])
        self.assertEqual((self.lines()[0]["code"], self.lines()[0]["errorType"]), ("unexpected", "RuntimeError"))
        self.assertEqual(FakeSMTP.sent[0][1]["Subject"], "GMshield backup.failed: unexpected")
        self.assertNotIn("boom", self.out.getvalue())

    def test_missing_secrets_fail_by_name_and_alert_mail_is_skipped_without_an_address(self):
        (self.home / "secrets" / "backup.env").write_text("GMSHIELD_BACKUP_PASSWORD=only-SECRET\n")

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_FAILED)

        self.assertEqual(self.events(), ["backup.failed", "alert.not_sent"])
        self.assertEqual(self.lines()[0]["code"], "secrets_missing")
        self.assertIn("GMSHIELD_BACKUP_ALERT_TO", self.lines()[0]["settings"])
        self.assertNotIn("only-SECRET", self.out.getvalue())

    def test_a_second_backup_waits_for_no_one_it_says_busy(self):
        with backups.file_lock(self.s.state_dir / "backup.lock") as ok:
            self.assertTrue(ok)
            self.assertEqual(backups.backup(self.ctx), backups.EXIT_BUSY)
        self.assertEqual(self.events(), ["backup.busy"])
        self.assertEqual(self.shell.calls, [])

    # ---------------------------------------------------------------- restore test

    def backed_up(self):
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)
        self.out.truncate(0)
        self.out.seek(0)
        FakeSMTP.sent = []

    def test_the_newest_backup_is_restored_checked_and_every_throwaway_removed(self):
        self.backed_up()
        newest = self.shell.repos["local"]
        calls_before = len(self.shell.calls)

        self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_OK)

        self.assertEqual(self.events(), ["restore_test.passed"])
        line = self.lines()[0]
        self.assertEqual(line["backup"], backups.run_tag(newest[0]))
        self.assertEqual(line["passages"], 1200)
        self.assertEqual(self.shell.scratch, {"ps": set(), "network": set(), "volume": set()})
        calls = self.shell.calls[calls_before:]
        net = next(cmd for cmd, _ in calls if cmd[:3] == ["docker", "network", "create"])
        self.assertIn("--internal", net)
        self.assertIn("gmshield.scratch=1", option(net, "--label"))
        backend, env = next((cmd, env) for cmd, env in calls if cmd[:2] == ["docker", "run"]
                            and cmd[-1] == BACKEND_IMAGE_ID)
        self.assertEqual(option(backend, "--network"), [net[-1]])
        self.assertIn("gmshield.scratch=1", option(backend, "--label"))
        self.assertEqual(env["GMSHIELD_VAULT_MASTER_KEY"], "master-SECRET")
        self.assertIn("GMSHIELD_RESTORE_CHECK=/var/lib/gmshield/restore/backup/manifest.json", backend)
        self.assertIn("GMSHIELD_GOOGLE_CLIENT_ID=restore-check.invalid", backend)
        self.assertNotIn("GMSHIELD_MAIL_APP_PASSWORD", " ".join(backend) + " ".join(env))
        for cmd, _ in calls:
            for n in option(cmd, "--network"):
                self.assertFalse(n.startswith("gmshield-") and not n.startswith("gmshield-restore-"), cmd)
            self.assertNotIn("gmshield-backend-files", " ".join(cmd))
        # The production ledger is read only, by the copy; the database comes through psql, never a file.
        ledger = [m for cmd, _ in calls for m in option(cmd, "-v") if m.startswith("gmshield-backend-ledger")]
        self.assertEqual(ledger, ["gmshield-backend-ledger:/from:ro"])
        psql = next(cmd for cmd, _ in calls if "psql" in cmd and "-d" in cmd and cmd[-1] == "gmshield")
        self.assertIn("ON_ERROR_STOP=1", psql)
        self.assert_no_secret_anywhere()

    def test_the_previous_master_key_reaches_the_restore_test_only_while_a_rotation_holds_one(self):
        """F6 part B: while backend.env holds GMSHIELD_VAULT_PREVIOUS_MASTER_KEY, older data keys open under it."""
        backend_env = self.home / "secrets" / "backend.env"
        key = "GMSHIELD_VAULT_PREVIOUS_MASTER_KEY"
        for previous, passed in ((None, False), ("", False), ("previous-SECRET", True)):
            with self.subTest(previous=previous):
                text = "".join(f"{k}={v}\n" for k, v in BACKEND_SECRETS.items())
                if previous is not None:
                    text += f"{key}={previous}\n"
                backend_env.write_text(text)
                self.backed_up()
                calls_before = len(self.shell.calls)
                self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_OK)
                backend, env = next((cmd, env) for cmd, env in self.shell.calls[calls_before:]
                                    if cmd[:2] == ["docker", "run"] and cmd[-1] == BACKEND_IMAGE_ID)
                self.assertEqual(env["GMSHIELD_VAULT_MASTER_KEY"], "master-SECRET")
                self.assertEqual(env.get(key), previous if passed else None)
                self.assertEqual(key in option(backend, "-e"), passed)      # its name only, never its value
                for cmd, _ in self.shell.calls:
                    self.assertNotIn("previous-SECRET", " ".join(cmd))
                self.assertNotIn("previous-SECRET", self.out.getvalue())
                self.assert_no_secret_anywhere()

    def test_a_failed_check_alerts_with_its_code_and_still_removes_everything(self):
        self.backed_up()
        cases = {74: ({"event": "restore_check.failed", "code": "count_mismatch", "codes": "count_mismatch",
                       "passages": 1199, "expectedPassages": 1200}, "count_mismatch"),
                 75: ({"event": "restore_check.failed", "code": "replay_missing", "replayMissing": 1,
                       "replayMissingIds": OWNER}, "replay_missing"),
                 72: ({}, "sample_missing"),
                 70: ({}, "start_failed"),
                 124: ({}, "timed_out")}
        for rc, (line, code) in cases.items():
            with self.subTest(rc):
                self.out.truncate(0)
                self.out.seek(0)
                FakeSMTP.sent = []
                self.shell.backend_rc = rc
                self.shell.backend_line = line
                self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_FAILED)
                failed = self.lines()[0]
                self.assertEqual((failed["event"], failed["code"], failed["backendExit"]),
                                 ("restore_test.failed", code, rc))
                self.assertEqual(FakeSMTP.sent[0][1]["Subject"], f"GMshield restore_test.failed: {code}")
                self.assertEqual(self.shell.scratch, {"ps": set(), "network": set(), "volume": set()})
                self.assertTrue((self.home / "artifacts" / "backups" / "restore-tests" / failed["test"]
                                 / "backend.log").is_file())
                if rc == 124:                   # the log comes from the container, read before the kill
                    calls = [cmd[:2] for cmd, _ in self.shell.calls]
                    self.assertLess(len(calls) - calls[::-1].index(["docker", "logs"]),
                                    len(calls) - calls[::-1].index(["docker", "kill"]) + 1)

    def test_an_unexpected_error_in_the_restore_test_still_removes_every_throwaway(self):
        self.backed_up()
        self.shell.explode_on = "exec"           # the first docker exec: pg_isready in the throwaway

        self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_FAILED)

        line = self.lines()[0]
        self.assertEqual((line["event"], line["code"], line["errorType"]),
                         ("restore_test.failed", "unexpected", "RuntimeError"))
        self.assertEqual(FakeSMTP.sent[0][1]["Subject"], "GMshield restore_test.failed: unexpected")
        self.assertEqual(self.shell.scratch, {"ps": set(), "network": set(), "volume": set()})
        self.assertTrue([cmd for cmd, _ in self.shell.calls if cmd[:3] == ["docker", "network", "create"]])

    def test_the_backup_image_id_is_started_and_its_tag_only_when_the_id_is_gone(self):
        self.backed_up()
        self.shell.missing_images = {BACKEND_IMAGE_ID}

        self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_OK)

        started = [cmd[-1] for cmd, _ in self.shell.calls if cmd[:2] == ["docker", "run"]
                   and cmd[-1] in (BACKEND_IMAGE, BACKEND_IMAGE_ID)]
        self.assertEqual(started, [BACKEND_IMAGE])

    def test_without_a_sample_library_the_backup_is_kept_and_the_restore_test_fails_sample_missing(self):
        self.shell.sample = ""
        self.backed_up()
        snapshots = list(self.shell.repos["local"])
        self.assertIsNone(json.loads(snapshots[1]["manifest"])["sample"])
        self.shell.backend_rc = 72
        self.shell.backend_line = {"event": "restore_check.failed", "code": "sample_missing", "codes": "sample_missing"}

        self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_FAILED)

        self.assertEqual(self.lines()[0]["code"], "sample_missing")
        self.assertEqual(self.shell.repos["local"], snapshots)
        self.assertEqual(self.shell.scratch, {"ps": set(), "network": set(), "volume": set()})

    def test_without_a_complete_backup_the_restore_test_fails_no_backup(self):
        self.shell.repos["local"] = []

        self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_FAILED)

        self.assertEqual(self.lines()[0]["code"], "no_backup")

    def test_a_pipeline_run_holding_the_poll_lock_fails_the_restore_test_busy(self):
        self.backed_up()
        with pipeline.single_instance(self.s) as ok:
            self.assertTrue(ok)
            self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_FAILED)
        self.assertEqual(self.lines()[0]["code"], "busy")
        self.assertFalse([cmd for cmd, _ in self.shell.calls if cmd[:3] == ["docker", "network", "create"]])

    def test_complete_backups_are_the_runs_with_both_snapshots_newest_first(self):
        snaps = [{"id": "a", "time": "2026-12-01T05:30:00Z", "tags": ["gmshield-backup", "run-1", "db"]},
                 {"id": "b", "time": "2026-12-01T05:31:00Z", "tags": ["gmshield-backup", "run-1", "files"]},
                 {"id": "c", "time": "2026-12-02T05:30:00Z", "tags": ["gmshield-backup", "run-2", "db"]},
                 {"id": "d", "time": "2026-11-30T05:30:00Z", "tags": ["gmshield-backup", "run-0", "db"]},
                 {"id": "e", "time": "2026-11-30T05:31:00Z", "tags": ["gmshield-backup", "run-0", "files"]}]

        self.assertEqual([(r["run"], r["db"], r["files"]) for r in backups.complete_backups(snaps)],
                         [("run-1", "a", "b"), ("run-0", "d", "e")])

    # ---------------------------------------------------------------- alerts

    def test_an_alert_goes_through_gmail_with_starttls_and_carries_codes_and_counts_only(self):
        sent = self.ctx.alerts.send("restore_test.failed", "decrypt_failed", test="t1", passageFailures=3)

        self.assertTrue(sent)
        log, msg = FakeSMTP.sent[0]
        self.assertEqual(log, ["starttls", ("login", "resenhasecretarpg@gmail.com", "abcdefghijklmnop")])
        self.assertEqual(msg["To"], "dalton@example.test")
        self.assertIn("resenhasecretarpg@gmail.com", msg["From"])
        body = msg.get_content()
        self.assertIn("code: decrypt_failed", body)
        self.assertIn("passageFailures: 3", body)
        self.assertNotIn("abcd", body)

    def test_an_alert_that_cannot_be_sent_is_a_line_not_a_crash(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise smtplib.SMTPAuthenticationError(535, b"no")

        alerts = backups.Alerts(self.s.secrets_dir, self.ctx.journal, smtp_factory=Refusing)
        self.assertFalse(alerts.send("backup.failed", "dump_failed"))
        self.assertEqual(self.lines()[-1]["event"], "alert.not_sent")
        self.assertEqual(self.lines()[-1]["reason"], "SMTPAuthenticationError")

    def test_the_sample_count_query_is_the_one_the_backend_test_runs(self):
        # GMshield-backend RestoreCheckIntegrationTest.PIPELINE_SAMPLE_SQL holds this exact string and runs it on its
        # test data against readBack()'s counts. Change both together.
        self.assertEqual(backups.SAMPLE_SQL, PIPELINE_SAMPLE_SQL)

    def test_the_cli_names_both_commands(self):
        from gmshield_ci import __main__ as cli
        for cmd in ("backup", "restore-test"):
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
                cli.main([cmd, "--help"])
            self.assertEqual(e.exception.code, 0)


class BackupPasswordTest(unittest.TestCase):
    """`backup-password begin` and `finish` (security report F5 part B) against the fake restic and its keys."""

    setUp = BackupsTest.setUp
    events = BackupsTest.events

    def lines(self) -> list[dict]:                  # the journal's lines; the others are the messages for Dalton
        return [json.loads(l) for l in self.out.getvalue().splitlines() if l.startswith("{")]
    write_backup_env = BackupsTest.write_backup_env

    OLD = SECRETS["GMSHIELD_BACKUP_PASSWORD"]

    def backed_up(self):
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)     # both repositories, one key each
        self.assertEqual([len(self.shell.keys[r]) for r in ("local", "offsite")], [1, 1])
        self.old_keys = {r: next(iter(self.shell.keys[r])) for r in ("local", "offsite")}
        self.shell.calls.clear()
        self.reset_out()

    def reset_out(self):
        self.out.truncate(0)
        self.out.seek(0)

    def password(self) -> str:
        return backups.read_env(self.s.secrets_dir / "backup.env")["GMSHIELD_BACKUP_PASSWORD"]

    @property
    def staged(self) -> Path:
        return self.s.secrets_dir / backups.STAGED_PASSWORD

    @property
    def state(self) -> Path:
        return self.s.state_dir / "backups" / backups.PASSWORD_STATE

    def opens(self, repo: str, password: str) -> bool:
        return password in self.shell.keys[repo].values()

    def key_adds(self) -> list[str]:
        return [self.shell._repo(env) for a, env, _ in self.shell.restic_calls() if a[:2] == ["key", "add"]]

    def assert_no_value_anywhere(self, *values: str):
        history = self.s.state_dir / "backups" / "history.jsonl"
        printed = self.out.getvalue() + (history.read_text() if history.exists() else "")
        printed += self.state.read_text() if self.state.exists() else ""
        for value in [*values, *(v for k, v in SECRETS.items() if "SECRET" in v)]:
            for cmd, _ in self.shell.calls:
                self.assertNotIn(value, " ".join(cmd))
            self.assertNotIn(value, printed)

    def begin(self) -> int:
        with mock.patch.object(backups.os, "geteuid", return_value=1000):
            return backups.password_begin(self.ctx)

    def finish(self) -> int:
        with mock.patch.object(backups.os, "geteuid", return_value=1000):
            return backups.password_finish(self.ctx)

    # ---------------------------------------------------------------- begin

    def test_begin_adds_and_proves_a_key_on_both_repositories_before_backup_env_changes(self):
        self.backed_up()
        env_before = (self.s.secrets_dir / "backup.env").read_text()
        swapped_after: list[str] = []
        real_write = backups.write_whole

        def watch(path, text):                  # when backup.env changes, both repositories open with the new one
            if path.name == "backup.env":
                new = self.staged.read_text().strip()
                swapped_after.extend(r for r in ("local", "offsite") if self.opens(r, new) and self.opens(r, self.OLD))
            real_write(path, text)

        with mock.patch.object(backups, "write_whole", side_effect=watch):
            self.assertEqual(self.begin(), backups.EXIT_OK)

        new = self.password()
        self.assertRegex(new, r"^[0-9a-f]{64}$")
        self.assertNotEqual(new, self.OLD)
        self.assertEqual(swapped_after, ["local", "offsite"])
        for repo in ("local", "offsite"):
            self.assertEqual(len(self.shell.keys[repo]), 2)
            self.assertTrue(self.opens(repo, new) and self.opens(repo, self.OLD))
        # backup.env: the password line alone changed, mode 600; the staged copy is gone; the old ids recorded.
        self.assertEqual(env_before.replace(self.OLD, new), (self.s.secrets_dir / "backup.env").read_text())
        self.assertEqual((self.s.secrets_dir / "backup.env").stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.staged.exists())
        self.assertEqual(json.loads(self.state.read_text())["oldKeys"],
                         {"local": [self.old_keys["local"]], "offsite": [self.old_keys["offsite"]]})
        self.assertIn("backup_password.begun", self.events())
        self.assertIn("python3 -m gmshield_ci backup-password finish)", self.out.getvalue())
        self.assertIn("Then clear the terminal.", self.out.getvalue())
        self.assertIn("Store it in the password manager", self.out.getvalue())
        self.assert_no_value_anywhere(new, self.OLD)
        # The new password reached restic on standard input only.
        add = [c for c, _ in self.shell.calls if "add" in c and "key" in c]
        self.assertEqual(len(add), 2)
        self.assertTrue(all("-i" in c for c in add))

    def test_after_begin_the_nightly_backup_and_restore_test_use_the_new_password_and_pass(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        self.assertEqual(self.finish(), backups.EXIT_OK)
        self.reset_out()
        self.shell.calls.clear()

        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)
        self.assertEqual(backups.restore_test(self.ctx, poll_lock_wait=0), backups.EXIT_OK)

        self.assertEqual(self.events(), ["backup.done", "backup.offsite_done", "restore_test.passed"])
        self.assertEqual({env["RESTIC_PASSWORD"] for _, env, _ in self.shell.restic_calls()}, {self.password()})

    def test_off_site_down_leaves_backup_env_unchanged_names_it_and_a_rerun_continues(self):
        self.backed_up()
        self.shell.offsite_up = False

        self.assertEqual(self.begin(), backups.EXIT_FAILED)

        self.assertEqual(self.password(), self.OLD)
        self.assertEqual(self.lines()[-1]["code"], "repository_unreadable")
        self.assertEqual(self.lines()[-1]["repository"], "offsite")
        self.assertIn("repository: offsite", self.out.getvalue())
        self.assertEqual(len(self.shell.keys["local"]), 2)          # the local key stays: harmless
        self.assertFalse(self.state.exists())
        staged = self.staged.read_text().strip()

        self.shell.offsite_up = True
        self.assertEqual(self.begin(), backups.EXIT_OK)

        self.assertEqual(self.password(), staged)
        self.assertEqual([len(self.shell.keys[r]) for r in ("local", "offsite")], [2, 2])
        self.assertEqual(self.key_adds(), ["local", "offsite"])     # the local key once, across both runs
        self.assertIn("local: the new password opens it already", self.out.getvalue())

    def test_a_begin_killed_after_a_key_add_or_before_the_swap_is_completed_by_running_it_again(self):
        for where in ("key add", "swap"):
            with self.subTest(where=where):
                self.doCleanups()               # the previous subtest's folders, then fresh ones
                self.setUp()
                self.backed_up()
                if where == "key add":
                    self.shell.kill_after, self.shell.kill_in = "key add", "offsite"
                    with self.assertRaises(Killed):
                        self.begin()
                    self.shell.kill_after = None
                else:
                    real_write = backups.write_whole

                    def killed_at_swap(path, text):
                        if path.name == "backup.env":
                            raise Killed()
                        real_write(path, text)

                    with mock.patch.object(backups, "write_whole", side_effect=killed_at_swap), \
                            self.assertRaises(Killed):
                        self.begin()
                self.assertEqual(self.password(), self.OLD)            # every repository still opens with it
                self.assertTrue(all(self.opens(r, self.OLD) for r in ("local", "offsite")))
                staged = self.staged.read_text().strip()
                self.assertEqual(self.staged.stat().st_mode & 0o777, 0o600)

                self.assertEqual(self.begin(), backups.EXIT_OK)

                self.assertEqual(self.password(), staged)
                self.assertEqual([len(self.shell.keys[r]) for r in ("local", "offsite")], [2, 2])
                self.assertEqual(json.loads(self.state.read_text())["oldKeys"],
                                 {"local": [self.old_keys["local"]], "offsite": [self.old_keys["offsite"]]})
                self.assertEqual(self.finish(), backups.EXIT_OK)
                self.assertEqual(list(self.shell.keys["local"].values()), [staged])
                self.assertEqual(list(self.shell.keys["offsite"].values()), [staged])

    def test_a_begin_stopped_after_the_swap_only_removes_the_staged_copy_when_run_again(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        backups.write_whole(self.staged, self.password() + "\n")      # as if stopped before the unlink
        self.shell.calls.clear()

        self.assertEqual(self.begin(), backups.EXIT_OK)

        self.assertFalse(self.staged.exists())
        self.assertEqual(self.shell.calls, [])
        self.assertEqual(json.loads(self.state.read_text())["oldKeys"]["local"], [self.old_keys["local"]])

    def test_a_second_begin_after_a_finished_one_changes_nothing_and_points_to_finish(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        new = self.password()
        self.shell.calls.clear()
        self.reset_out()

        self.assertEqual(self.begin(), backups.EXIT_OK)

        self.assertEqual(self.password(), new)
        self.assertEqual(self.shell.calls, [])
        self.assertIn("Already begun", self.out.getvalue())

    def test_without_the_off_site_values_only_the_local_repository_is_handled_and_it_says_so(self):
        self.write_backup_env(**{k: v for k, v in SECRETS.items() if k not in backups.OFFSITE})
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)
        self.reset_out()

        self.assertEqual(self.begin(), backups.EXIT_OK)
        self.assertIn("off-site: not configured in backup.env, skipped", self.out.getvalue())
        self.assertEqual(self.finish(), backups.EXIT_OK)

        self.assertEqual(list(self.shell.keys["local"].values()), [self.password()])
        self.assertFalse([a for a, env, _ in self.shell.restic_calls() if self.shell._repo(env) == "offsite"])

    def test_a_repository_that_does_not_exist_yet_is_left_to_the_next_backup(self):
        self.assertEqual(self.begin(), backups.EXIT_OK)

        self.assertEqual(json.loads(self.state.read_text())["oldKeys"], {"local": [], "offsite": []})
        self.assertIn("local: no repository yet", self.out.getvalue())
        self.assertEqual(self.finish(), backups.EXIT_OK)
        self.assertEqual(backups.backup(self.ctx), backups.EXIT_OK)
        self.assertEqual(list(self.shell.keys["local"].values()), [self.password()])

    # ---------------------------------------------------------------- finish

    def test_finish_leaves_exactly_one_key_per_repository_and_it_opens_it(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        new = self.password()

        self.assertEqual(self.finish(), backups.EXIT_OK)

        for repo in ("local", "offsite"):
            self.assertEqual(list(self.shell.keys[repo].values()), [new])
            self.assertNotIn(self.old_keys[repo], self.shell.keys[repo])
        removed = [a[2] for a, _, _ in self.shell.restic_calls() if a[:2] == ["key", "remove"]]
        self.assertEqual(removed, [self.old_keys["local"], self.old_keys["offsite"]])
        self.assertFalse(self.state.exists())
        self.assertEqual(self.lines()[-1]["event"], "backup_password.finished")
        self.assertEqual(self.lines()[-1]["keysLeft"], {"local": 1, "offsite": 1})
        self.assert_no_value_anywhere(new, self.OLD)

    def test_finish_refuses_without_a_finished_begin(self):
        self.backed_up()
        self.assertEqual(self.finish(), backups.EXIT_FAILED)
        self.assertEqual(self.lines()[-1]["code"], "not_begun")

        self.shell.offsite_up = False
        self.assertEqual(self.begin(), backups.EXIT_FAILED)          # stopped: the staged copy is still there
        self.shell.offsite_up = True
        self.shell.calls.clear()
        self.assertEqual(self.finish(), backups.EXIT_FAILED)
        self.assertEqual(self.lines()[-1]["code"], "begin_unfinished")
        self.assertEqual(self.shell.calls, [])
        self.assertEqual([len(self.shell.keys[r]) for r in ("local", "offsite")], [2, 1])

    def test_finish_refuses_while_off_site_old_keys_are_recorded_but_off_site_is_no_longer_configured(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        new = self.password()
        self.write_backup_env(**{**{k: v for k, v in SECRETS.items() if k not in backups.OFFSITE},
                                 "GMSHIELD_BACKUP_PASSWORD": new})
        self.shell.calls.clear()

        self.assertEqual(self.finish(), backups.EXIT_FAILED)

        self.assertEqual(self.lines()[-1]["code"], "offsite_not_configured")
        self.assertIn("put the off-site settings back in backup.env", self.out.getvalue())
        self.assertFalse([a for a, env, _ in self.shell.restic_calls() if self.shell._repo(env) == "offsite"])
        self.assertFalse([a for a, _, _ in self.shell.restic_calls() if a[:2] == ["key", "remove"]])
        self.assertEqual([len(self.shell.keys[r]) for r in ("local", "offsite")], [2, 2])
        self.assertTrue(self.state.exists())

    def test_finish_names_another_key_it_did_not_record(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        orphan = self.shell._key_id()
        self.shell.keys["local"][orphan] = "lost-staged-SECRET"

        self.assertEqual(self.finish(), backups.EXIT_OK)

        self.assertEqual(len(self.shell.keys["local"]), 2)
        out = self.out.getvalue()
        self.assertIn(f"local: 1 other key(s) besides the current one: {orphan[:8]}", out)
        self.assertIn("Remove it by hand if you do not know it", out)
        self.assertIn("other keys remain", out)
        self.assertEqual(self.lines()[-1]["otherKeys"], {"local": [orphan[:8]]})
        self.assertEqual(self.lines()[-1]["keysLeft"], {"local": 2, "offsite": 1})

    def test_finish_never_removes_the_current_key(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        current = next(k for k, pw in self.shell.keys["local"].items() if pw == self.password())
        backups.write_whole(self.state, json.dumps({"oldKeys": {"local": [current]}}))

        self.assertEqual(self.finish(), backups.EXIT_FAILED)

        self.assertEqual(self.lines()[-1]["code"], "current_key_recorded")
        self.assertEqual(len(self.shell.keys["local"]), 2)
        self.assertFalse([a for a, _, _ in self.shell.restic_calls() if a[:2] == ["key", "remove"]])

    def test_a_finish_stopped_by_the_off_site_repository_is_completed_by_running_it_again(self):
        self.backed_up()
        self.assertEqual(self.begin(), backups.EXIT_OK)
        self.shell.offsite_up = False

        self.assertEqual(self.finish(), backups.EXIT_FAILED)

        self.assertEqual(self.lines()[-1]["repository"], "offsite")
        self.assertEqual([len(self.shell.keys[r]) for r in ("local", "offsite")], [1, 2])
        self.shell.offsite_up = True
        self.assertEqual(self.finish(), backups.EXIT_OK)
        self.assertEqual([len(self.shell.keys[r]) for r in ("local", "offsite")], [1, 1])

    # ---------------------------------------------------------------- both

    def test_both_refuse_at_once_while_a_backup_holds_the_lock(self):
        self.backed_up()
        with backups.file_lock(self.s.state_dir / "backup.lock") as ok:
            self.assertTrue(ok)
            self.assertEqual(self.begin(), backups.EXIT_BUSY)
            self.assertEqual(self.finish(), backups.EXIT_BUSY)
        self.assertIn("a backup or restore test is running, try later", self.out.getvalue())
        self.assertEqual(self.shell.calls, [])
        self.assertEqual(self.password(), self.OLD)
        self.assertFalse(self.staged.exists())

    def test_both_refuse_root(self):
        self.backed_up()
        with mock.patch.object(backups.os, "geteuid", return_value=0):
            self.assertEqual(backups.password_begin(self.ctx), backups.EXIT_FAILED)
            self.assertEqual(backups.password_finish(self.ctx), backups.EXIT_FAILED)
        self.assertEqual(self.out.getvalue().count("not as root"), 2)
        self.assertEqual(self.shell.calls, [])
        self.assertFalse(self.staged.exists())

    def test_the_cli_runs_each_step_and_returns_its_exit(self):
        from gmshield_ci import __main__ as cli
        with mock.patch.object(cli, "load_settings", return_value=self.s), \
                mock.patch.object(backups, "password_begin", return_value=7) as begin, \
                mock.patch.object(backups, "password_finish", return_value=9) as finish:
            self.assertEqual(cli.main(["backup-password", "begin"]), 7)
            self.assertEqual((begin.call_count, finish.call_count), (1, 0))
            self.assertEqual(cli.main(["backup-password", "finish"]), 9)
            self.assertEqual((begin.call_count, finish.call_count), (1, 1))
        self.assertIs(begin.call_args.args[0].s, self.s)

    def test_the_cli_names_both_steps(self):
        from gmshield_ci import __main__ as cli
        for step in ("begin", "finish"):
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
                cli.main(["backup-password", step, "--help"])
            self.assertEqual(e.exception.code, 0)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as e:
            cli.main(["backup-password", "rotate"])
        self.assertEqual(e.exception.code, 2)


class RelayTest(unittest.TestCase):
    """The real Shell.relay, with local processes: a producer in sh, a consumer in Python that counts what it read."""

    CONSUMER = [sys.executable, "-c", "import sys; data = sys.stdin.buffer.read(); print(len(data))"]

    def relay(self, script: str, **kw) -> backups.Relayed:
        return backups.Shell().relay(["sh", "-c", script], self.CONSUMER, timeout=kw.pop("timeout", 30),
                                     tail=b"-- the end", **kw)

    def test_a_complete_producer_delivers_every_byte_and_ends_the_consumer_normally(self):
        r = self.relay("head -c 3000000 /dev/zero; printf -- '-- the end\\n'")

        self.assertTrue(r.complete)
        self.assertEqual((r.producer_rc, r.consumer_rc), (0, 0))
        self.assertEqual(r.bytes, 3000000 + 11)
        self.assertEqual(int(r.consumer_out), r.bytes)

    def test_a_failed_or_truncated_producer_kills_the_consumer_before_its_input_ends(self):
        for script in ("printf 'part'; printf -- '-- the end\\n'; exit 1", "printf 'part, no closing line'"):
            with self.subTest(script):
                r = self.relay(script)
                self.assertFalse(r.complete)
                self.assertLess(r.consumer_rc, 0)       # killed: it never printed a count of a "complete" input
                self.assertEqual(r.consumer_out, b"")

    def test_a_stalled_producer_is_stopped_at_the_deadline(self):
        started = time.monotonic()
        r = self.relay("printf 'x'; sleep 30", timeout=1)

        self.assertLess(time.monotonic() - started, 10)
        self.assertFalse(r.complete)
        self.assertEqual(r.consumer_rc, 124)


if __name__ == "__main__":
    unittest.main()
