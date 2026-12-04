"""The backup and the restore test (Story 10.6 part B) against fakes of docker, restic and SMTP.

`FakeShell` plays the docker CLI: production's containers and volumes, restic's two repositories (local and off-site)
in memory, the throwaway's containers, networks and volumes, and the backend's restore check. Every command is
recorded, so the tests also check what never happens: a secret on a command line, a production network or the ledger
volume in a backup, a throwaway left behind. Run: python3 -m unittest tests.test_backups -v
"""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from gmshield_ci import backups, pipeline
from gmshield_ci.config import Settings

RESTIC = "restic/restic:0.20.0@sha256:test"
POSTGRES = "postgres:18.6-alpine@sha256:test"
REDIS = "redis:8.10.3-alpine@sha256:test"
BACKEND_IMAGE = "localhost:5000/gmshield-backend:abc123"
OWNER = "0f000000-0000-4000-8000-000000000001"
SYSTEM = "0f000000-0000-4000-8000-000000000002"
SECRETS = {"GMSHIELD_BACKUP_PASSWORD": "repo-pass-SECRET",
           "GMSHIELD_BACKUP_OFFSITE_REPOSITORY": "s3:https://acct.r2.cloudflarestorage.com/gm-bucket/gmshield",
           "GMSHIELD_BACKUP_OFFSITE_ACCESS_KEY_ID": "keyid-SECRET",
           "GMSHIELD_BACKUP_OFFSITE_SECRET_ACCESS_KEY": "secretkey-SECRET",
           "GMSHIELD_BACKUP_ALERT_TO": "dalton@example.test"}
BACKEND_SECRETS = {"GMSHIELD_VAULT_MASTER_KEY": "master-SECRET", "GMSHIELD_VAULT_INDEX_KEY": "index-SECRET",
                   "GMSHIELD_MAIL_APP_PASSWORD": "abcd efgh ijkl mnop", "GMSHIELD_DB_PASSWORD": "db-SECRET"}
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
        if verb == "cat":
            return backups.Result(0 if repo is not None else 10)
        if verb == "init":
            self.repos[which] = []
            return backups.Result(0)
        if repo is None:
            return backups.Result(10)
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
            if "--keep-within" not in args:
                self.repos[which] = [s for s in repo if s["id"] not in args[1:]]
            return backups.Result(0)
        if verb == "copy":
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
        if cmd[:2] == ["docker", "inspect"]:
            return backups.Result(0, f"{BACKEND_IMAGE}|sha256:img".encode())
        if cmd[:2] == ["docker", "exec"] and "psql" in cmd and "-c" in cmd:
            if not self.postgres_up:
                return backups.Result(2)
            sql = cmd[cmd.index("-c") + 1]
            return backups.Result(0, b"t\n" if sql == backups.SAMPLE_TABLE_SQL else (self.sample + "\n").encode())
        if cmd[:2] == ["docker", "run"] and RESTIC in cmd and "--entrypoint" not in cmd:
            if self._label_kind(cmd):
                self.scratch["ps"].add(cmd[cmd.index("--name") + 1])
                self.scratch["ps"].discard(cmd[cmd.index("--name") + 1])     # --rm
            return self._restic(cmd[cmd.index(RESTIC) + 1:], env or {}, cmd)
        if cmd[:3] in (["docker", "image", "inspect"], ["docker", "volume", "inspect"]):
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
        self.ctx = backups.Context(self.s, shell=self.shell, journal=journal,
                                   alerts=backups.Alerts(self.s.secrets_dir, journal, smtp_factory=FakeSMTP))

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
                            and cmd[-1] == BACKEND_IMAGE)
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

    def test_a_failed_check_alerts_with_its_code_and_still_removes_everything(self):
        self.backed_up()
        cases = {74: ({"event": "restore_check.failed", "code": "count_mismatch", "codes": "count_mismatch",
                       "passages": 1199, "expectedPassages": 1200}, "count_mismatch"),
                 75: ({"event": "restore_check.failed", "code": "replay_missing", "replayMissing": 1,
                       "replayMissingIds": OWNER}, "replay_missing"),
                 72: ({}, "sample_missing"),
                 70: ({}, "start_failed")}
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
                raise backups.smtplib.SMTPAuthenticationError(535, b"no")

        alerts = backups.Alerts(self.s.secrets_dir, self.ctx.journal, smtp_factory=Refusing)
        self.assertFalse(alerts.send("backup.failed", "dump_failed"))
        self.assertEqual(self.lines()[-1]["event"], "alert.not_sent")
        self.assertEqual(self.lines()[-1]["reason"], "SMTPAuthenticationError")

    def test_the_cli_names_both_commands(self):
        from gmshield_ci import __main__ as cli
        for cmd in ("backup", "restore-test"):
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
                cli.main([cmd, "--help"])
            self.assertEqual(e.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
