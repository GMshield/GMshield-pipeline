"""The monitor (Story 10.7) against fakes of docker, systemctl, findmnt, df, openssl, psql and SMTP.

`FakeHost` plays every command the monitor runs and records them, so the tests also check what never happens: a
restart, a secret on a command line, an address or a home folder in a line. The clock is the test's; /proc and
/etc/systemd/system are temporary folders. Run: python3 -m unittest tests.test_monitor -v
"""
import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from gmshield_ci import alerts, backups, monitor
from gmshield_ci.config import Settings

from tests.test_backups import FakeSMTP

ZAP = "ghcr.io/zaproxy/zaproxy:2.17.0@sha256:test"
T0 = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc).timestamp()
ALERT_TO = "dalton@example.test"
APP_PASSWORD = "abcd efgh ijkl mnop"
PIPELINE_JOBS_SQL = (
    "select kind, count(*), string_agg(id::text, ',' order by updated_at desc, id)"
    " from job where state = 'failed' and updated_at > now() - interval '60 minutes'"
    " group by kind order by kind")
JOB_IDS = [f"0f000000-0000-4000-8000-00000000000{i}" for i in range(1, 5)]


class FakeHost(backups.Shell):
    """roberto-server as the monitor sees it: everything up and well until a test changes it."""

    def __init__(self, clock):
        self.clock = clock
        self.calls: list[list[str]] = []
        self.containers = {n: {"Status": "running", "Running": True, "Restarting": False,
                               "Health": {"Status": "healthy"}} for n in monitor.CONTAINERS}
        self.health_rc = {"gmshield-backend": 0, "gmshield-frontend": 0}
        self.units = {u: "active" for u in (*monitor.UNITS, monitor.BACKUP_TIMER)}
        self.mounted = True
        self.disks = {"/": 40, "/srv/gmshield": 55}
        self.certs: dict[str, object] = {}         # file path -> days left, or "unreadable"
        self.psql_rc = 0
        self.failed_jobs: list[tuple[str, str]] = []   # (kind, id), newest first

    def run(self, cmd, *, env=None, input=None, timeout=600):
        self.calls.append(list(cmd))
        if cmd[:2] == ["docker", "inspect"]:
            lines = [f"/{n}|{json.dumps(self.containers[n])}" for n in cmd[4:] if n in self.containers]
            return backups.Result(0 if len(lines) == len(cmd[4:]) else 1, "\n".join(lines).encode())
        if cmd[:2] == ["docker", "run"]:
            url = cmd[-1]
            name = next(n for n in self.health_rc if f"//{n}:" in url)
            return backups.Result(self.health_rc[name])
        if cmd[:2] == ["docker", "rm"]:
            return backups.Result(0)
        if cmd[:2] == ["systemctl", "is-active"]:
            states = [self.units.get(u, "inactive") for u in cmd[2:]]
            return backups.Result(0 if all(s == "active" for s in states) else 3, "\n".join(states).encode())
        if cmd[0] == "findmnt":
            return backups.Result(0, b"/srv/gmshield") if self.mounted else backups.Result(1)
        if cmd[0] == "df":
            rows = ["Use% Mounted on"]
            for m in cmd[2:]:
                target = m if (m == "/" or self.mounted) else "/"
                rows.append(f" {self.disks[target]}% {target}")
            return backups.Result(0, "\n".join(rows).encode())
        if cmd[0] == "openssl":
            left = self.certs.get(cmd[cmd.index("-in") + 1], 365)
            if left == "unreadable":
                return backups.Result(1, b"", "Could not read certificate")
            end = datetime.fromtimestamp(self.clock.now + left * 86400 + 60, timezone.utc)
            return backups.Result(0, ("notAfter=" + end.strftime("%b %e %H:%M:%S %Y GMT")).encode())
        if cmd[:2] == ["docker", "exec"] and "psql" in cmd:
            if self.psql_rc:
                return backups.Result(self.psql_rc)
            assert cmd[-1] == monitor.JOBS_SQL
            kinds: dict[str, list[str]] = {}
            for kind, job in self.failed_jobs:
                kinds.setdefault(kind, []).append(job)
            return backups.Result(0, "\n".join(f"{k}|{len(v)}|{','.join(v)}" for k, v in sorted(kinds.items()))
                                  .encode())
        raise AssertionError(f"unexpected command {cmd}")


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now


class MonitorTest(unittest.TestCase):

    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = base / "gmshield-ci"
        secrets_dir = self.home / "secrets"
        secrets_dir.mkdir(parents=True)
        (secrets_dir / "backup.env").write_text(f"GMSHIELD_BACKUP_PASSWORD=repo-pass-SECRET\n"
                                                f"GMSHIELD_BACKUP_ALERT_TO={ALERT_TO}\n")
        (secrets_dir / "backend.env").write_text(f"GMSHIELD_MAIL_APP_PASSWORD={APP_PASSWORD}\n"
                                                 "GMSHIELD_VAULT_MASTER_KEY=master-SECRET\n")
        (self.home / "ca").mkdir()
        (self.home / "ca" / "ca.crt").write_text("cert")
        for svc in ("postgres", "redis", "qdrant"):
            (self.home / "certs" / svc).mkdir(parents=True)
            (self.home / "certs" / svc / "tls.crt").write_text("cert")
        (self.home / "certs" / "backend").mkdir()         # a client's folder: the authority's copy, no leaf
        self.s = Settings(home=self.home, org="GMshield", branches=("develop", "main"), registry="localhost:5000",
                          prod_network="gmshield-app", ci_slice="ci.slice", repos=[], images={"zap": ZAP},
                          semgrep_rulesets=[], limits={}, gates={})
        self.units_dir = base / "systemd"
        self.units_dir.mkdir()
        self.proc = base / "proc"
        (self.proc / "sys" / "kernel" / "random").mkdir(parents=True)
        self.boot("boot-1", uptime=86400)
        self.clock = Clock()
        self.host = FakeHost(self.clock)
        FakeSMTP.sent = []
        self.out = io.StringIO()
        self.smtp = FakeSMTP
        self.state_written = False

    # ---------------------------------------------------------------- helpers

    def boot(self, boot_id: str, uptime: float):
        (self.proc / "sys" / "kernel" / "random" / "boot_id").write_text(boot_id + "\n")
        (self.proc / "uptime").write_text(f"{uptime:.2f} 1000.00\n")

    def ctx(self, dry_run=False, smtp=None) -> monitor.Context:
        journal = alerts.Journal(self.s.state_dir, self.out, folder="monitor", history=not dry_run)
        mails = alerts.Alerts(self.s.secrets_dir, journal, smtp_factory=smtp or self.smtp, unit="gmshield-monitor",
                              doc="Monitoring and alerts", label="part")
        return monitor.Context(self.s, shell=self.host, journal=journal, alerts=mails, dry_run=dry_run,
                               units_dir=self.units_dir, proc=self.proc, clock=self.clock)

    def once(self, **kw) -> list[dict]:
        """One run; answers its lines."""
        start = len(self.out.getvalue().splitlines())
        self.assertEqual(monitor.check_once(self.ctx(**kw)), 0)
        return [json.loads(l) for l in self.out.getvalue().splitlines()[start:]]

    def settled(self):
        """The install's first run is behind us: the boot id is recorded."""
        self.once()
        FakeSMTP.sent = []

    def later(self, minutes: float):
        self.clock.now += minutes * 60

    def subjects(self) -> list[str]:
        return [m["Subject"] for _, m in FakeSMTP.sent]

    def install_backup_timer(self, age_hours: float = 72):
        f = self.units_dir / monitor.BACKUP_TIMER
        f.write_text("[Timer]\n")
        os.utime(f, (self.clock.now - age_hours * 3600,) * 2)

    def backup_history(self, *events: tuple[str, float]):
        d = self.home / "state" / "backups"
        d.mkdir(parents=True, exist_ok=True)
        (d / "history.jsonl").write_text("".join(
            json.dumps({"time": datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "event": e, "run": "20261204-063000"}) + "\n" for e, t in events))

    def tearDown(self):
        # Nothing secret, no address and no home folder in a line, the history or a mail; nothing restarted.
        printed = self.out.getvalue()
        history = self.home / "state" / "monitor" / "history.jsonl"
        if history.exists():
            printed += history.read_text()
        mails = "".join(m.get_content() for _, m in FakeSMTP.sent)
        for value in ("SECRET", APP_PASSWORD, APP_PASSWORD.replace(" ", ""), ALERT_TO, str(self.home)):
            self.assertNotIn(value, printed)
            self.assertNotIn(value, mails)
        for cmd in self.host.calls:
            self.assertNotIn(" ".join(cmd[:2]), ("docker restart", "docker start", "docker stop", "docker kill",
                                                 "systemctl restart", "systemctl start", "systemctl stop"))
            for value in ("SECRET", APP_PASSWORD):
                self.assertNotIn(value, " ".join(cmd))

    # ---------------------------------------------------------------- matrix

    def test_all_well_is_one_monitor_ok_line_and_no_mail(self):
        self.settled()

        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])
        self.assertEqual(lines[0]["parts"], 12)
        self.assertEqual(FakeSMTP.sent, [])
        history = (self.home / "state" / "monitor" / "history.jsonl").read_text()
        self.assertIn('"monitor.ok"', history)

    def test_a_hung_app_mails_once_on_its_second_failing_run_and_once_when_it_answers_again(self):
        self.settled()
        self.host.health_rc["gmshield-backend"] = 22

        first = self.once()
        self.assertIn({"event": "app.down", "part": "gmshield-backend", "reason": "health_failed", "probeExit": 22},
                      [{k: v for k, v in l.items() if k != "time"} for l in first])
        self.assertEqual(FakeSMTP.sent, [])                  # a single miss: a line only

        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield app.down: gmshield-backend"])
        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("part: gmshield-backend", body)
        self.assertIn("reason: health_failed", body)
        self.assertIn("journalctl -u gmshield-monitor", body)

        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)              # still open: no new mail

        self.host.health_rc["gmshield-backend"] = 0
        self.later(5)
        lines = self.once()
        self.assertEqual(self.subjects(), ["GMshield app.down: gmshield-backend",
                                           "GMshield app.down.cleared: gmshield-backend"])
        self.assertIn("app.down.cleared", [l["event"] for l in lines])

        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 2)

    def test_a_single_miss_is_a_line_only_never_a_mail(self):
        self.settled()
        self.host.health_rc["gmshield-frontend"] = 7
        self.once()
        self.host.health_rc["gmshield-frontend"] = 0
        self.later(5)
        lines = self.once()

        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])

    def test_a_stopped_container_is_app_down_and_its_probe_is_not_run(self):
        self.settled()
        self.host.containers["gmshield-frontend"].update(Running=False, Status="exited")
        self.host.calls.clear()

        self.once()
        self.later(5)
        self.once()

        self.assertEqual(self.subjects(), ["GMshield app.down: gmshield-frontend"])
        self.assertIn("reason: stopped", FakeSMTP.sent[0][1].get_content())
        probes = [c for c in self.host.calls if c[:2] == ["docker", "run"]]
        self.assertTrue(probes)
        self.assertFalse([c for c in probes if "gmshield-frontend" in c[-1]])

    def test_missing_restarting_and_unhealthy_containers_are_app_down_with_their_reason(self):
        self.settled()
        del self.host.containers["qdrant"]
        self.host.containers["redis"]["Restarting"] = True
        self.host.containers["gmshield-worker"]["Health"] = {"Status": "unhealthy"}

        lines = self.once()

        reasons = {l["part"]: l["reason"] for l in lines if l["event"] == "app.down"}
        self.assertEqual(reasons, {"qdrant": "missing", "redis": "restarting", "gmshield-worker": "unhealthy"})

    def test_a_docker_that_does_not_answer_in_time_leaves_app_down_unjudged(self):
        self.settled()
        self.host.containers["gmshield-worker"].update(Running=False)
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield app.down: gmshield-worker"])
        run = self.host.run
        self.host.run = lambda cmd, **kw: backups.Result(124) if cmd[:2] == ["docker", "inspect"] else run(cmd, **kw)
        self.host.containers["gmshield-worker"].update(Running=True)

        self.later(5)
        lines = self.once()

        self.assertIn("app.unknown", [l["event"] for l in lines])
        self.assertEqual(len(FakeSMTP.sent), 1)              # neither failing nor cleared

    def test_the_probe_is_the_deploys_curl_once_from_inside_the_apps_network_in_ci_slice(self):
        self.settled()
        self.host.calls.clear()
        self.once()

        probes = [c for c in self.host.calls if c[:2] == ["docker", "run"]]
        self.assertEqual(len(probes), 2)
        for cmd, network, url in ((probes[0], "gmshield-app", "http://gmshield-backend:8080/actuator/health"),
                                  (probes[1], "gmshield-edge", "http://gmshield-frontend:3000/api/health")):
            self.assertEqual(backups_option(cmd, "--network"), [network])
            self.assertEqual(backups_option(cmd, "--cgroup-parent"), ["ci.slice"])
            self.assertIn("--no-healthcheck", cmd)
            self.assertIn("--rm", cmd)
            self.assertEqual(cmd[cmd.index(ZAP) + 1:], ["-fsS", "-m", "10", "-o", "/dev/null", url])

    def test_an_open_problem_is_mailed_again_each_day_it_lasts(self):
        self.settled()
        self.host.units["gmshield-dashboard"] = "failed"
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield unit.down: gmshield-dashboard"])

        self.later(23 * 60)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)
        self.later(60)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield unit.down: gmshield-dashboard"] * 2)
        self.assertIn("note: still open", FakeSMTP.sent[1][1].get_content())
        self.later(60)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 2)

    def test_an_unmounted_volume_is_unit_down_and_its_disk_figure_is_not_judged(self):
        self.settled()
        self.host.mounted = False
        self.host.disks["/"] = 50

        lines = self.once()

        self.assertIn(("unit.down", "/srv/gmshield", "not_mounted"),
                      [(l["event"], l.get("part"), l.get("state")) for l in lines])
        self.assertFalse([l for l in lines if l["event"] == "disk.full"])

    def test_a_disk_above_85_percent_is_disk_full_with_its_mount_and_percent(self):
        self.settled()
        self.host.disks["/srv/gmshield"] = 86
        self.host.disks["/"] = 85

        lines = self.once()
        self.later(5)
        self.once()

        full = [l for l in lines if l["event"] == "disk.full"]
        self.assertEqual([(l["part"], l["usedPercent"]) for l in full], [("/srv/gmshield", 86)])
        self.assertEqual(self.subjects(), ["GMshield disk.full: /srv/gmshield"])
        self.assertIn("usedPercent: 86", FakeSMTP.sent[0][1].get_content())

    def test_a_certificate_within_30_days_or_unreadable_is_cert_expiring_with_its_service(self):
        self.settled()
        self.host.certs[str(self.home / "certs" / "postgres" / "tls.crt")] = 20
        self.host.certs[str(self.home / "certs" / "redis" / "tls.crt")] = 31
        self.host.certs[str(self.home / "ca" / "ca.crt")] = "unreadable"

        lines = self.once()

        found = {l["part"]: l for l in lines if l["event"] == "cert.expiring"}
        self.assertEqual(set(found), {"postgres", "authority"})
        self.assertEqual(found["postgres"]["daysLeft"], 20)
        self.assertEqual(found["authority"]["reason"], "unreadable")
        openssl = [c for c in self.host.calls if c[0] == "openssl"]
        self.assertEqual(len(openssl), 4 + 4)               # the authority and three leaves, twice (two runs)

    def test_no_backup_in_26_hours_is_backup_missing_when_the_timer_is_installed(self):
        self.install_backup_timer()
        self.backup_history(("backup.done", self.clock.now - 27 * 3600),
                            ("restore_test.passed", self.clock.now - 3600))
        self.settled()

        lines = self.once()

        missing = [l for l in lines if l["event"] == "backup.missing"]
        self.assertEqual([(l["part"], l["hoursSince"]) for l in missing], [("backup.done", 27)])
        self.assertEqual([l for l in lines if l["event"] == "monitor.problems"][0]["codes"],
                         ["backup.missing:backup.done"])

    def test_recent_backups_pass_and_the_backup_timer_is_a_unit_checked(self):
        self.install_backup_timer()
        self.backup_history(("backup.done", self.clock.now - 3600), ("restore_test.passed", self.clock.now - 3000))
        self.settled()
        self.host.units[monitor.BACKUP_TIMER] = "inactive"

        lines = self.once()

        self.assertFalse([l for l in lines if l["event"] == "backup.missing"])
        self.assertEqual([l["part"] for l in lines if l["event"] == "unit.down"], [monitor.BACKUP_TIMER])

    def test_without_the_backup_timer_the_backup_check_is_skipped_and_the_line_says_so(self):
        self.settled()
        self.host.calls.clear()

        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])
        self.assertEqual(lines[0]["skipped"], {"backup.missing": "timer not installed"})
        self.assertNotIn(monitor.BACKUP_TIMER, sum(self.host.calls, []))

    def test_a_timer_installed_today_with_no_backup_yet_is_not_late(self):
        self.install_backup_timer(age_hours=3)
        self.settled()

        self.assertFalse([l for l in self.once() if l["event"] == "backup.missing"])
        self.later(24 * 60)
        self.assertEqual({l["part"] for l in self.once() if l["event"] == "backup.missing"},
                         {"backup.done", "restore_test.passed"})

    def test_three_failed_jobs_in_the_hour_are_jobs_failing_with_ids_kinds_and_counts(self):
        self.settled()
        self.host.failed_jobs = [("ingestion", JOB_IDS[0]), ("index.change", JOB_IDS[1])]
        self.assertFalse([l for l in self.once() if l["event"] == "jobs.failing"])

        self.host.failed_jobs.append(("ingestion", JOB_IDS[2]))
        self.later(5)
        self.once()
        self.later(5)
        lines = self.once()

        job = [l for l in lines if l["event"] == "jobs.failing"][0]
        self.assertEqual(job["failed"], 3)
        self.assertEqual(job["kinds"], "index.change=1,ingestion=2")
        self.assertEqual(set(job["jobIds"].split(",")), set(JOB_IDS[:3]))
        self.assertEqual(self.subjects(), ["GMshield jobs.failing: jobs"])
        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("kinds: index.change=1,ingestion=2", body)
        self.assertIn(JOB_IDS[2], body)

    def test_postgres_down_leaves_jobs_unjudged_and_app_down_covers_it(self):
        self.settled()
        self.host.failed_jobs = [("ingestion", j) for j in JOB_IDS[:3]]
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield jobs.failing: jobs"])

        self.host.psql_rc = 2
        self.host.containers["postgres"].update(Running=False, Status="exited")
        self.later(5)
        lines = self.once()
        self.later(5)
        self.once()

        events = [l["event"] for l in lines]
        self.assertIn("jobs.unknown", events)
        self.assertNotIn("jobs.failing.cleared", events)     # not judged: neither failing nor cleared
        self.assertEqual(self.subjects(), ["GMshield jobs.failing: jobs", "GMshield app.down: postgres"])
        state = json.loads((self.home / "state" / "monitor" / "state.json").read_text())
        self.assertTrue(state["problems"]["jobs.failing:jobs"]["open"])

    def test_a_mail_that_fails_is_a_line_never_a_crash_and_is_sent_on_the_next_run(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.containers["gmshield-worker"].update(Running=False)
        self.once()
        self.later(5)
        lines = self.once(smtp=Refusing)
        self.assertEqual([l["reason"] for l in lines if l["event"] == "alert.not_sent"], ["SMTPAuthenticationError"])
        self.assertEqual(FakeSMTP.sent, [])

        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield app.down: gmshield-worker"])

    def test_no_app_password_is_alert_not_sent_by_name(self):
        (self.home / "secrets" / "backend.env").write_text("GMSHIELD_VAULT_MASTER_KEY=master-SECRET\n")
        self.settled()
        self.host.units["ollama"] = "failed"
        self.once()
        self.later(5)

        lines = self.once()

        self.assertEqual([l["reason"] for l in lines if l["event"] == "alert.not_sent"], ["no mail app password"])

    def test_past_20_mails_a_day_one_mail_cap_line_and_no_more_mails_until_the_next_day(self):
        self.settled()
        state_file = self.home / "state" / "monitor" / "state.json"
        state = json.loads(state_file.read_text())
        state["mails"] = {"day": "2026-12-04", "count": 20, "capped": False}
        state_file.write_text(json.dumps(state))
        self.host.units["ollama"] = "failed"
        self.once()
        self.later(5)

        lines = self.once()
        self.later(5)
        again = self.once()

        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual([l["event"] for l in lines].count("monitor.mail_cap"), 1)
        self.assertNotIn("monitor.mail_cap", [l["event"] for l in again])
        self.clock.now = datetime(2026, 12, 5, 0, 1, tzinfo=timezone.utc).timestamp()
        self.once()
        self.assertEqual(self.subjects(), ["GMshield unit.down: ollama"])

    def test_a_reboot_waits_for_every_part_then_mails_server_started_n_of_n(self):
        self.settled()
        self.boot("boot-2", uptime=125)
        self.host.containers["gmshield-backend"].update(Running=False)

        lines = self.once()
        self.assertIn("server.starting", [l["event"] for l in lines])
        self.assertEqual(FakeSMTP.sent, [])

        self.boot("boot-2", uptime=425)
        self.host.containers["gmshield-backend"].update(Running=True)
        self.later(5)
        lines = self.once()

        self.assertEqual(self.subjects(), ["GMshield server.started: roberto-server"])
        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("parts: 12 of 12 parts up", body)
        self.assertIn("bootTime: 2026-12-04T11:57:55Z", body)
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)              # once per boot

    def test_a_reboot_still_failing_after_10_minutes_mails_server_started_degraded_with_its_codes(self):
        self.settled()
        self.boot("boot-2", uptime=125)
        self.host.containers["gmshield-frontend"].update(Running=False)
        self.once()
        self.boot("boot-2", uptime=425)
        self.later(5)
        self.once()
        self.assertEqual(FakeSMTP.sent, [])                  # waiting: no problem mail meanwhile

        self.boot("boot-2", uptime=725)
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield server.started_degraded: roberto-server"])
        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("parts: 11 of 12 parts up", body)
        self.assertIn("codes: app.down:gmshield-frontend", body)

        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)              # the report was app.down's opening mail
        self.host.containers["gmshield-frontend"].update(Running=True)
        self.later(5)
        self.once()
        self.assertEqual(self.subjects()[-1], "GMshield app.down.cleared: gmshield-frontend")

    def test_the_first_run_after_the_install_records_the_boot_and_mails_nothing(self):
        lines = self.once()

        self.assertIn("server.boot_recorded", [l["event"] for l in lines])
        self.assertEqual(FakeSMTP.sent, [])

    def test_a_dry_run_lists_every_check_mails_nothing_and_writes_no_state(self):
        self.host.units["ollama"] = "failed"
        for _ in range(3):
            lines = self.once(dry_run=True)

        checks = {l["check"]: l["status"] for l in lines if l["event"] == "check"}
        self.assertEqual(checks, {"app.down": "ok", "unit.down": "failing", "disk.full": "ok",
                                  "cert.expiring": "ok", "backup.missing": "skipped", "jobs.failing": "ok"})
        self.assertEqual(FakeSMTP.sent, [])
        self.assertFalse((self.home / "state" / "monitor").exists())

    def test_one_run_at_a_time(self):
        with backups.file_lock(self.s.state_dir / "monitor.lock") as ok:
            self.assertTrue(ok)
            self.assertEqual(monitor.run(self.ctx()), 0)
        self.assertEqual(json.loads(self.out.getvalue().splitlines()[-1])["event"], "monitor.busy")
        self.assertEqual(self.host.calls, [])

    def test_a_run_past_its_check_budget_leaves_the_rest_unjudged(self):
        self.settled()
        ctx = self.ctx()
        ctx.started = time.monotonic() - monitor.CHECKS_BUDGET - 1
        self.host.units["ollama"] = "failed"

        monitor.check_once(ctx)

        lines = [json.loads(l) for l in self.out.getvalue().splitlines()]
        self.assertEqual(len([l for l in lines if l["event"] == "monitor.out_of_time"]), len(monitor.CODES))
        self.assertFalse([l for l in lines if l["event"] == "unit.down"])

    def test_an_unreadable_state_starts_again_with_a_line(self):
        self.settled()
        (self.home / "state" / "monitor" / "state.json").write_text("{not json")

        lines = self.once()

        self.assertEqual(lines[0]["event"], "monitor.state_reset")

    # ---------------------------------------------------------------- shared pieces

    def test_the_jobs_query_is_the_one_the_backend_test_runs(self):
        # GMshield-backend MonitorJobsSqlIntegrationTest.PIPELINE_JOBS_SQL holds this exact string and runs it against
        # the schema. Change both together.
        self.assertEqual(monitor.JOBS_SQL, PIPELINE_JOBS_SQL)

    def test_backups_and_the_monitor_share_one_sender_and_one_address(self):
        self.assertIs(backups.Alerts, alerts.Alerts)
        self.assertIs(backups.Journal, alerts.Journal)
        self.assertIs(backups.read_env, alerts.read_env)
        self.assertEqual(alerts.MAIL_FROM, "resenhasecretarpg@gmail.com")
        self.settled()
        self.host.units["ollama"] = "failed"
        self.once()
        self.later(5)
        self.once()
        log, msg = FakeSMTP.sent[0]
        self.assertEqual(log, ["starttls", ("login", "resenhasecretarpg@gmail.com", "abcdefghijklmnop")])
        self.assertEqual(msg["To"], ALERT_TO)

    def test_the_cli_names_the_monitor(self):
        from gmshield_ci import __main__ as cli
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as e:
            cli.main(["monitor", "--help"])
        self.assertEqual(e.exception.code, 0)
        self.assertIn("--dry-run", out.getvalue())


def backups_option(cmd: list[str], flag: str) -> list[str]:
    return [cmd[i + 1] for i, a in enumerate(cmd[:-1]) if a == flag]


if __name__ == "__main__":
    unittest.main()
