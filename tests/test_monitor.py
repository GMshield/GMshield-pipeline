"""The monitor (Story 10.7; security report F12) against fakes of docker, systemctl, findmnt, df, openssl, psql and
SMTP.

`FakeHost` plays every command the monitor runs and records them, so the tests also check what never happens: a
restart, a secret on a command line, an address or a home folder in a line. The clock is the test's; /proc and
/etc/systemd/system are temporary folders. Run: python3 -m unittest tests.test_monitor -v
"""
import contextlib
import io
import json
import os
import signal
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock
from datetime import datetime, timezone
from pathlib import Path

from gmshield_ci import alerts, backups, monitor
from gmshield_ci.config import Settings

from tests.test_backups import FakeSMTP

ZAP = "ghcr.io/zaproxy/zaproxy:2.17.0@sha256:test"
TRIVY = "ghcr.io/aquasecurity/trivy:0.76.1@sha256:test"
BOOT_WAIT_PAST = 1200                      # seconds of uptime: the boot report waits no longer
IMAGE_FORMAT = "{{.Name}}|{{.Image}}|{{.Config.Image}}"
NO_TRIVY = {"images.vulnerable": "no Trivy image pinned in tools.toml"}   # these tests pin none: no rescan


def image_id(n: int) -> str:
    return "sha256:" + f"{n:064x}"


def vuln(cve: str, pkg: str, installed: str, fixed: str, severity: str = "HIGH") -> dict:
    """One vulnerability as Trivy's JSON report gives it."""
    return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": installed, "FixedVersion": fixed,
            "Severity": severity, "Title": f"{MARK} title", "Description": f"{MARK} text"}
T0 = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc).timestamp()   # a Monday, after the rescan hour
ALERT_TO = "dalton@example.test"
APP_PASSWORD = "abcd efgh ijkl mnop"
PIPELINE_JOBS_SQL = (
    "select kind, count(*), string_agg(id::text, ',' order by updated_at desc, id)"
    " from job where state = 'failed' and updated_at > now() - interval '60 minutes'"
    " group by kind order by kind")
JOB_IDS = [f"0f000000-0000-4000-8000-00000000000{i}" for i in range(1, 5)]

# The watched events as GMshield-backend logs them (develop 6ef6f74, JsonLineLogFormatter): level, unit, then the
# call's key-values. Every value that is not the event or its watched reason holds MARK, so tearDown proves that none
# reaches a line or a mail.
MARK = "logvalue"
OWNER, ROW, SESSION = f"{MARK}-owner", f"{MARK}-row", f"{MARK}-session"
BACKEND_EVENTS = {
    "vault.seal_failed": ("WARN", "vault.service", {"entity": f"{MARK}-account", "rowId": ROW}),
    "vault.integrity_failed": ("WARN", "vault.service", {"entity": f"{MARK}-passage", "field": f"{MARK}-text",
                                                         "rowId": ROW, "ownerId": OWNER}),
    "vault.data_key_failed": ("WARN", "vault.service", {"ownerId": OWNER, "keyVersion": 1}),
    "vault.master_key_mismatch": ("WARN", "vault.service", {"unreadable": 3, "previousKey": False}),
    "vault.master_rewrap_failed": ("WARN", "vault.service", {"errorType": f"org.springframework.dao.{MARK}Exception"}),
    "session.ended": ("WARN", "accounts.service", {"accountId": OWNER, "sessionId": SESSION,
                                                   "reason": "token_reused"}),
    "audit.append_failed": ("ERROR", "accounts.service", {
        "accountId": OWNER, "action": "session.token_reused", "sessionId": SESSION, "reusedToken": "previous",
        "errorType": f"org.springframework.dao.{MARK}Exception", "errorAt": f"io.github.gmshield.{MARK}.append:88",
        "errorCauses": [f"org.postgresql.util.{MARK}Exception"]}),
    "request.refused": ("INFO", "shared.web", {"reason": "service.unauthenticated"}),
    "guard.refused": ("INFO", "accounts.service", {"kind": f"{MARK}-sign_in", "retryAfterSeconds": 37}),
}
AT_ONCE = ("vault.seal_failed", "vault.integrity_failed", "vault.data_key_failed", "vault.master_key_mismatch",
           "vault.master_rewrap_failed", "session.ended", "audit.append_failed")
SECURITY_KEYS = {"time", "event", "part", "count", "windowMinutes", "newest"}


class FakeHost(backups.Shell):
    """roberto-server as the monitor sees it: everything up and well until a test changes it."""

    def __init__(self, clock):
        self.clock = clock
        self.calls: list[list[str]] = []
        self.containers = {n: {"Status": "running", "Running": True, "Restarting": False,
                               "Health": {"Status": "healthy"}} for n in monitor.CONTAINERS}
        self.health_rc = {"gmshield-backend": 0, "gmshield-frontend": 0}
        self.units = {u: "active" for u in (*monitor.UNITS, monitor.BACKUP_TIMER, monitor.EGRESS_UNIT)}
        self.mounted = True
        self.findmnt_out = b"/srv/gmshield"
        self.disks = {"/": 40, "/srv/gmshield": 55}
        self.certs: dict[str, object] = {}         # file path -> days left, or "unreadable"
        self.psql_rc = 0
        self.failed_jobs: list[tuple[str, str]] = []   # (kind, id), newest first
        self.log: list[bytes] = []                 # the backend's log of the last 60 minutes, as docker logs gives it
        self.logs_rc = 0
        # The images the rescan's containers run: name -> (image id, the reference it was created from).
        self.images = {n: (image_id(i + 1), f"localhost:5000/{n}:prod" if n.startswith("gmshield-") else f"{n}:1@sha256:"
                           + "a" * 64) for i, n in enumerate(monitor.RESCAN)}
        self.vulns: dict[str, list[dict]] = {}     # image id -> the vulnerabilities Trivy reports in it
        self.save_rc = 0
        self.trivy_rc = 0
        self.inspect_rc = 0                        # the rescan's docker inspect: 124 timed out
        self.saved: list[Path] = []                # the archives docker save wrote

    def read(self, cmd, each, timeout):
        """The monitor's bounded reader: `docker logs --since 60m gmshield-backend`, line by line."""
        self.calls.append(list(cmd))
        assert cmd == ["docker", "logs", "--since", "60m", "gmshield-backend"], cmd
        assert timeout == monitor.LOGS_TIMEOUT
        for line in self.log:
            each(line)
        return self.logs_rc

    def run(self, cmd, *, env=None, input=None, timeout=600):
        self.calls.append(list(cmd))
        if cmd[:2] == ["docker", "inspect"] and IMAGE_FORMAT in cmd:
            assert cmd[2:4] == ["--type", "container"], cmd    # never an image of the same name
            if self.inspect_rc:
                return backups.Result(self.inspect_rc)
            names = cmd[cmd.index(IMAGE_FORMAT) + 1:]
            lines = [f"/{n}|{self.images[n][0]}|{self.images[n][1]}" for n in names if n in self.images]
            return backups.Result(0 if len(lines) == len(names) else 1, "\n".join(lines).encode())
        if cmd[:2] == ["docker", "save"]:
            tar = Path(cmd[cmd.index("-o") + 1])
            if self.save_rc == 0:
                tar.write_bytes(b"image")
                self.saved.append(tar)
            return backups.Result(self.save_rc)
        if cmd[:2] == ["docker", "run"] and TRIVY in cmd:
            if self.trivy_rc:
                return backups.Result(self.trivy_rc)
            tar = next(t for t in reversed(self.saved))
            assert tar.exists()
            scanned = self.calls[-2][-1]                  # the image id of the docker save just before
            report = {"SchemaVersion": 2, "Results": [
                {"Target": "image (alpine 3.22)", "Class": "os-pkgs", "Vulnerabilities": self.vulns.get(scanned, [])},
                {"Target": "app", "Class": "lang-pkgs"}]}
            return backups.Result(0, json.dumps(report).encode())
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
            return backups.Result(0, self.findmnt_out) if self.mounted else backups.Result(1)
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
        self.reboot = base / "run" / "reboot-required"
        self.reboot.parent.mkdir()
        self.enterContext(mock.patch.object(monitor, "REBOOT_FLAG", self.reboot))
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
        (self.home / "certs" / "backend").mkdir()
        (self.home / "certs" / "backend" / "ca.crt").write_text("authority")   # what the backend's probe verifies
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
        return monitor.Context(self.s, shell=self.host, read=self.host.read, journal=journal, alerts=mails,
                               dry_run=dry_run, units_dir=self.units_dir, proc=self.proc, clock=self.clock)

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

    def logged(self, name: str, /, minutes_ago: float = 2, **changed) -> bytes:
        """One line of the backend's log, in its real format, written `minutes_ago`; `changed` replaces fields."""
        level, unit, fields = BACKEND_EVENTS.get(name, ("INFO", "shared.web", {}))
        at = datetime.fromtimestamp(self.clock.now - minutes_ago * 60, timezone.utc)
        line = {"timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.024681916Z"), "level": level,
                "traceId": f"{MARK}-trace", "unit": unit, "event": name, **fields, **changed}
        return json.dumps(line, separators=(",", ":")).encode()

    def security_lines(self, lines: list[dict]) -> list[dict]:
        return [{k: v for k, v in l.items() if k != "time"} for l in lines if l["event"] == "security.events"]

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
        for value in ("SECRET", MARK, APP_PASSWORD, APP_PASSWORD.replace(" ", ""), ALERT_TO, str(self.home)):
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
        self.assertEqual(lines[0]["parts"], 13)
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
        backend, frontend = probes
        self.assertEqual(backups_option(backend, "--network"), ["gmshield-app"])
        self.assertEqual(backend[backend.index(ZAP) + 1:],             # L9 part B: verified HTTPS, by name
                         ["-fsS", "-m", "10", "--cacert", "/certs/ca.crt", "-o", "/dev/null",
                          "https://gmshield-backend:8443/actuator/health"])
        self.assertEqual(backups_option(backend, "--mount"),
                         [f"type=bind,src={self.home / 'certs' / 'backend' / 'ca.crt'},dst=/certs/ca.crt,readonly"])
        self.assertNotIn("-k", backend)
        self.assertNotIn("--insecure", backend)
        self.assertEqual(backups_option(frontend, "--network"), ["gmshield-edge"])
        self.assertEqual(frontend[frontend.index(ZAP) + 1:],
                         ["-fsS", "-m", "10", "-o", "/dev/null", "http://gmshield-frontend:3000/api/health"])
        self.assertEqual(backups_option(frontend, "--mount"), [])
        for cmd in probes:
            self.assertEqual(backups_option(cmd, "--cgroup-parent"), ["ci.slice"])
            self.assertIn("--no-healthcheck", cmd)
            self.assertIn("--rm", cmd)

    def test_the_backends_probe_without_its_authority_is_app_down_and_not_run(self):
        self.settled()
        (self.home / "certs" / "backend" / "ca.crt").unlink()
        self.host.calls.clear()
        lines = self.once()
        probes = [c for c in self.host.calls if c[:2] == ["docker", "run"]]
        self.assertEqual([c[-1] for c in probes], ["http://gmshield-frontend:3000/api/health"])
        self.assertIn({"event": "app.down", "part": "gmshield-backend", "reason": "ca_missing"},
                      [{k: v for k, v in l.items() if k != "time"} for l in lines])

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

    def test_the_outbound_filter_unit_is_checked_once_installed(self):
        (self.units_dir / monitor.EGRESS_UNIT).write_text("[Unit]\n")
        self.settled()
        self.host.units[monitor.EGRESS_UNIT] = "failed"      # its rule script failed at boot: Docker started anyway

        lines = self.once()

        self.assertEqual([(l["part"], l["state"]) for l in lines if l["event"] == "unit.down"],
                         [(monitor.EGRESS_UNIT, "failed")])

    def test_the_outbound_filter_unit_is_not_asked_about_before_it_is_installed(self):
        self.settled()
        self.host.units[monitor.EGRESS_UNIT] = "inactive"
        self.host.calls.clear()

        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])
        self.assertNotIn(monitor.EGRESS_UNIT, sum(self.host.calls, []))

    def test_without_the_backup_timer_the_backup_check_is_skipped_and_the_line_says_so(self):
        self.settled()
        self.host.calls.clear()

        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])
        self.assertEqual(lines[0]["skipped"], {"backup.missing": "timer not installed", **NO_TRIVY})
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
        state["mails"] = {"day": "2026-12-07", "count": 20, "capped": False}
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
        self.assertIn("parts: 13 of 13 parts up", body)
        self.assertIn("bootTime: 2026-12-07T11:57:55Z", body)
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
        self.assertIn("parts: 12 of 13 parts up", body)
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
                                  "cert.expiring": "ok", "backup.missing": "skipped", "jobs.failing": "ok",
                                  "security.events": "ok", "reboot.required": "ok", "images.vulnerable": "skipped"})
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

    # ---------------------------------------------------------------- review fixes

    def state(self) -> dict:
        return json.loads((self.home / "state" / "monitor" / "state.json").read_text())

    def test_refused_mails_do_not_use_up_the_days_cap(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.units["ollama"] = "failed"
        self.once()
        for _ in range(25):
            self.later(5)
            self.once(smtp=Refusing)
        self.assertEqual(self.state()["mails"]["count"], 0)

        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield unit.down: ollama"])
        self.assertEqual(self.state()["mails"]["count"], 1)

    def test_a_probe_docker_cannot_start_leaves_the_app_unjudged(self):
        self.settled()
        self.host.health_rc["gmshield-frontend"] = 22
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield app.down: gmshield-frontend"])

        for rc in (125, 126, 127):
            self.host.health_rc["gmshield-frontend"] = rc
            self.later(5)
            lines = self.once()
            self.assertIn({"event": "app.unknown", "part": "gmshield-frontend", "exit": rc,
                           "reason": "the probe could not start"},
                          [{k: v for k, v in l.items() if k != "time"} for l in lines])
            self.assertFalse([l for l in lines if l["event"] in ("app.down", "app.down.cleared")])
        self.assertEqual(len(FakeSMTP.sent), 1)              # neither failing nor cleared

    def test_a_probe_that_times_out_is_removed_and_is_app_down_with_its_exit(self):
        self.settled()
        self.host.health_rc["gmshield-backend"] = 124

        lines = self.once()

        self.assertIn(["docker", "rm", "-f", f"gmshield-monitor-probe-gmshield-backend-{os.getpid()}"],
                      self.host.calls)
        down = [l for l in lines if l["event"] == "app.down"]
        self.assertEqual([(l["part"], l["probeExit"]) for l in down], [("gmshield-backend", 124)])

    def test_a_docker_that_answers_nothing_is_one_problem_not_one_per_container(self):
        self.settled()
        self.host.containers.clear()
        self.host.calls.clear()

        lines = self.once()

        down = [l for l in lines if l["event"] == "app.down"]
        self.assertEqual(down, [{"time": down[0]["time"], "event": "app.down", "part": "docker",
                                 "reason": "docker_unanswered", "containers": 8}])
        self.assertFalse([c for c in self.host.calls if c[:2] == ["docker", "run"]])

    def test_a_docker_that_answers_nothing_never_clears_the_containers_already_down(self):
        self.settled()
        self.host.containers["gmshield-frontend"].update(Running=False, Status="exited")
        self.once()
        self.later(5)
        self.once()
        self.host.containers.clear()
        self.later(5)

        lines = self.once()

        self.assertFalse([l for l in lines if l["event"] == "app.down.cleared"])
        self.assertNotIn("GMshield app.down.cleared: gmshield-frontend", self.subjects())
        self.assertTrue(self.state()["problems"]["app.down:gmshield-frontend"]["open"])

    def test_a_dry_run_does_not_touch_the_open_problems(self):
        self.settled()
        self.host.units["ollama"] = "failed"
        self.once()
        self.later(5)
        self.once()
        self.host.units["ollama"] = "active"
        before = self.state()

        lines = self.once(dry_run=True)

        self.assertFalse([l for l in lines if l["event"].endswith(".cleared") or l["event"] == "alert.dry_run"])
        self.assertEqual(self.state(), before)

    def test_the_boot_report_names_failing_and_unjudged_checks_apart(self):
        self.settled()
        self.boot("boot-2", uptime=700)
        self.host.psql_rc = 2
        self.host.units["ollama"] = "failed"

        self.once()

        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("parts: 12 of 13 parts up, 0 not judged", body)
        self.assertIn("codes: unit.down:ollama\n", body)
        self.assertIn("unjudged: jobs.failing\n", body)

    def test_the_boot_report_does_not_count_unjudged_parts_as_up(self):
        self.settled()
        self.boot("boot-2", uptime=700)
        run = self.host.run
        self.host.run = lambda cmd, **kw: backups.Result(124) if cmd[:2] == ["docker", "inspect"] else run(cmd, **kw)

        self.once()

        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("parts: 5 of 13 parts up, 8 not judged", body)
        self.assertIn("unjudged: app.down", body)

    def test_a_degraded_boot_report_keeps_a_problem_open_since_before_the_reboot(self):
        self.settled()
        self.host.units["ollama"] = "failed"
        self.once()
        self.later(5)
        self.once()
        opened = self.state()["problems"]["unit.down:ollama"]
        self.boot("boot-2", uptime=700)
        self.later(60)

        self.once()

        self.assertEqual(self.subjects()[-1], "GMshield server.started_degraded: roberto-server")
        after = self.state()["problems"]["unit.down:ollama"]
        self.assertEqual((after["since"], after["opened"]), (opened["since"], opened["opened"]))
        self.assertEqual(after["mailed"], self.clock.now)

    def test_a_check_not_judged_for_an_hour_becomes_a_problem_and_clears_when_judged_again(self):
        self.settled()
        self.host.psql_rc = 3
        for _ in range(monitor.UNJUDGED_RUNS - 1):
            lines = self.once()
            self.later(5)
        self.assertEqual([l["reason"] for l in lines if l["event"] == "jobs.unknown"], ["query failed"])
        self.assertEqual(FakeSMTP.sent, [])

        self.once()                                          # the 12th: the problem's first failing run
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield jobs.failing: unjudged"])
        self.assertIn("runs: 13", FakeSMTP.sent[0][1].get_content())

        self.host.psql_rc = 0
        self.later(5)
        self.once()
        self.assertEqual(self.subjects()[-1], "GMshield jobs.failing.cleared: unjudged")
        self.assertNotIn("jobs.failing", self.state()["unjudged"])

    def test_postgres_unreachable_is_named_apart_from_a_failed_query(self):
        self.settled()
        self.host.psql_rc = 2
        self.assertEqual([l["reason"] for l in self.once() if l["event"] == "jobs.unknown"], ["postgres unreachable"])

    def test_a_backup_line_without_a_time_is_skipped(self):
        self.install_backup_timer()
        d = self.home / "state" / "backups"
        d.mkdir(parents=True)
        (d / "history.jsonl").write_text('{"event": "backup.done"}\n')
        self.settled()

        lines = self.once()

        self.assertEqual({l["part"] for l in lines if l["event"] == "backup.missing"},
                         {"backup.done", "restore_test.passed"})

    def test_an_unmounted_volume_does_not_clear_its_disk_full(self):
        self.settled()
        self.host.disks["/srv/gmshield"] = 90
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield disk.full: /srv/gmshield"])

        self.host.mounted = False
        self.later(5)
        self.once()

        self.assertNotIn("GMshield disk.full.cleared: /srv/gmshield", self.subjects())
        self.assertIn("disk.full:/srv/gmshield", self.state()["problems"])

    def test_a_stacked_mount_is_mounted(self):
        self.settled()
        self.host.findmnt_out = b"/srv/gmshield\n/srv/gmshield"

        self.assertFalse([l for l in self.once() if l["event"] == "unit.down"])

    def test_a_cleared_mail_refused_is_sent_on_the_next_run_once(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.units["ollama"] = "failed"
        self.once()
        self.later(5)
        self.once()
        self.host.units["ollama"] = "active"
        self.later(5)
        self.once(smtp=Refusing)
        self.assertEqual(self.subjects(), ["GMshield unit.down: ollama"])

        for _ in range(3):
            self.later(5)
            self.once()
        self.assertEqual(self.subjects(), ["GMshield unit.down: ollama", "GMshield unit.down.cleared: ollama"])

    # ---------------------------------------------------------------- security.events (security report F12)

    def test_the_watched_events_and_their_thresholds_are_the_ones_of_f12(self):
        self.assertEqual(monitor.SECURITY_AT_ONCE, (
            ("vault.seal_failed", None), ("vault.integrity_failed", None), ("vault.data_key_failed", None),
            ("vault.master_key_mismatch", None), ("vault.master_rewrap_failed", None),
            ("session.ended", "token_reused"), ("audit.append_failed", None)))
        self.assertEqual(monitor.SECURITY_LIMITS, (("request.refused", "service.unauthenticated", 3),
                                                   ("guard.refused", None, 20)))
        self.assertEqual((monitor.SECURITY_WINDOW, monitor.SECURITY_CONTAINER), (60, "gmshield-backend"))
        self.assertEqual(monitor.CODES[-3:], ("security.events", "reboot.required", "images.vulnerable"))
        names = [w[0] for w in (*monitor.SECURITY_AT_ONCE, *monitor.SECURITY_LIMITS)]
        self.assertEqual(len(set(names)), len(names))        # the name is the problem's part: one watch per name
        self.assertEqual(set(names), set(BACKEND_EVENTS))

    def test_a_quiet_log_passes_and_is_only_read(self):
        self.settled()
        self.host.log = [
            b'{"timestamp":"2026-12-08T06:15:01.024681916Z","level":"INFO","traceId":"4bf92f3577b34da6a3ce929d0e0e4736"'
            b',"unit":"shared.web","event":"request.completed","method":"PUT","route":"/internal/v1/index-recipe",'
            b'"status":204,"durationMs":1}',
            self.logged("session.ended", reason="sign_out"),             # the same events, another reason
            self.logged("session.ended", reason="idle_timeout"),
            self.logged("request.refused", reason="origin.mismatch"),
            self.logged("request.refused", reason=None)]
        self.host.calls.clear()

        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])
        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual([c for c in self.host.calls if c[:2] == ["docker", "logs"]],
                         [["docker", "logs", "--since", "60m", "gmshield-backend"]])
        self.assertEqual(self.host.calls[-1], ["docker", "logs", "--since", "60m", "gmshield-backend"])   # run last

    def test_one_integrity_failure_is_mailed_by_the_run_that_sees_it(self):
        self.settled()
        self.host.log = [self.logged("request.completed"), self.logged("vault.integrity_failed", minutes_ago=3)]

        lines = self.once()

        self.assertEqual(self.security_lines(lines), [
            {"event": "security.events", "part": "vault.integrity_failed", "count": 1, "windowMinutes": 60,
             "newest": "2026-12-07T11:57:00Z"}])
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed"])   # no second run
        body = FakeSMTP.sent[0][1].get_content()
        for row in ("part: vault.integrity_failed", "count: 1", "windowMinutes: 60", "newest: 2026-12-07T11:57:00Z",
                    "since: 2026-12-07T12:00:00Z"):
            self.assertIn(row + "\n", body)
        problem = self.state()["problems"]["security.events:vault.integrity_failed"]
        self.assertEqual((problem["open"], problem["opened"], problem["mailed"]), (True, T0, T0))

        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)              # still in the window: open, not mailed again

    def test_each_at_once_event_in_its_real_format_opens_on_the_first_run_and_clears_a_day_after_it_was_last_seen(self):
        self.settled()
        for event in AT_ONCE:
            with self.subTest(event=event):
                FakeSMTP.sent = []
                self.host.log = [self.logged(event), self.logged(event, minutes_ago=30)]
                self.later(5)
                lines = self.once()
                self.assertEqual([(l["part"], l["count"]) for l in self.security_lines(lines)], [(event, 2)])
                self.assertEqual(self.subjects(), [f"GMshield security.events: {event}"])

                self.host.log = [self.logged("request.completed")]       # its last one is older than 60 minutes
                self.later(61)
                self.assertEqual([l["event"] for l in self.once()], ["monitor.ok"])
                self.assertEqual(len(FakeSMTP.sent), 1)                  # held: still open, no line, no mail

                self.later(24 * 60 - 61)                                 # 24 hours after the run that last saw it
                lines = self.once()
                self.assertEqual(self.subjects(), [f"GMshield security.events: {event}",
                                                   f"GMshield security.events.cleared: {event}"])
                self.assertIn(("security.events.cleared", event), [(l["event"], l.get("part")) for l in lines])
                self.assertEqual(self.state()["problems"], {})

    def test_an_at_once_mail_refused_is_tried_again_on_the_next_run(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("vault.seal_failed")]
        lines = self.once(smtp=Refusing)
        self.assertEqual([l["alert"] for l in lines if l["event"] == "alert.not_sent"], ["security.events"])
        self.assertEqual(FakeSMTP.sent, [])

        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.seal_failed"])
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)

    def test_two_refused_service_credentials_are_a_line_only(self):
        self.settled()
        self.host.log = [self.logged("request.refused", minutes_ago=m) for m in (40, 7)]

        for _ in range(3):
            self.later(5)
            lines = self.once()

        self.assertEqual([{k: v for k, v in l.items() if k != "time"} for l in lines], [
            {"event": "security.seen", "part": "request.refused", "count": 2, "windowMinutes": 60,
             "newest": "2026-12-07T11:53:00Z"},
            {"event": "monitor.ok", "parts": 13, "skipped": {"backup.missing": "timer not installed", **NO_TRIVY}}])
        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual(self.state()["problems"], {})

    def test_three_refused_service_credentials_open_on_the_second_run_and_clear_a_day_after_the_last_three(self):
        self.settled()
        self.host.log = [self.logged("request.refused", minutes_ago=m) for m in (9, 6, 3)]

        lines = self.once()
        self.assertEqual([(l["part"], l["count"]) for l in self.security_lines(lines)], [("request.refused", 3)])
        self.assertEqual(FakeSMTP.sent, [])                  # the usual rule: a first run is a line only

        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: request.refused"])
        self.assertIn("count: 3\n", FakeSMTP.sent[0][1].get_content())
        seen = self.clock.now

        self.host.log = self.host.log[:2]                    # one left the window: below the threshold
        self.later(5)
        lines = self.once()
        self.assertEqual([l["event"] for l in lines], ["security.seen", "monitor.ok"])     # held: no .cleared line
        self.assertEqual(self.state()["problems"]["security.events:request.refused"]["seen"], seen)

        self.host.log = []
        self.clock.now = seen + monitor.SECURITY_HOLD - 300
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)
        self.later(5)                                        # 24 hours after a run last saw three
        self.once()
        self.assertEqual(self.subjects()[1:], ["GMshield security.events.cleared: request.refused"])
        self.assertEqual(self.state()["problems"], {})

    def test_three_refusals_in_one_run_only_are_a_single_miss(self):
        self.settled()
        self.host.log = [self.logged("request.refused")] * 3
        self.once()
        self.host.log = []
        self.later(5)
        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])
        self.assertEqual(FakeSMTP.sent, [])

    def test_callers_made_to_wait_count_from_twenty(self):
        self.settled()
        self.host.log = [self.logged("guard.refused", kind=f"{MARK}-mail_day", level="WARN")] * 19
        for _ in range(2):
            self.later(5)
            lines = self.once()
        self.assertEqual([(l["event"], l["part"], l["count"]) for l in lines[:-1]],
                         [("security.seen", "guard.refused", 19)])
        self.assertEqual(FakeSMTP.sent, [])

        self.host.log.append(self.logged("guard.refused"))
        for _ in range(2):
            self.later(5)
            self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: guard.refused"])
        self.assertIn("count: 20\n", FakeSMTP.sent[0][1].get_content())

    def test_at_once_and_threshold_events_in_one_log_each_follow_their_rule_as_one_problem_per_event(self):
        self.settled()
        self.host.log = [self.logged("request.refused")] * 4 + [self.logged("session.ended"),
                                                               self.logged("vault.data_key_failed")]

        lines = self.once()
        self.assertEqual([l["part"] for l in self.security_lines(lines)],
                         ["vault.data_key_failed", "session.ended", "request.refused"])
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.data_key_failed",
                                           "GMshield security.events: session.ended"])
        self.assertEqual([l for l in lines if l["event"] == "monitor.problems"][0]["codes"], [
            "security.events:request.refused", "security.events:session.ended",
            "security.events:vault.data_key_failed"])

        self.later(5)
        self.once()
        self.assertEqual(self.subjects()[2:], ["GMshield security.events: request.refused"])

    def test_an_open_security_problem_is_reminded_each_day_while_events_keep_coming(self):
        self.settled()
        self.host.log = [self.logged("vault.seal_failed")]
        self.once()
        self.later(24 * 60 - 5)
        self.host.log = [self.logged("vault.seal_failed")] * 3
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)

        self.later(5)
        self.host.log = [self.logged("vault.seal_failed")] * 3
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.seal_failed"] * 2)
        body = FakeSMTP.sent[1][1].get_content()
        self.assertIn("note: still open\n", body)
        self.assertIn("count: 3\n", body)

    def test_security_mails_count_towards_the_days_cap(self):
        self.settled()
        state_file = self.home / "state" / "monitor" / "state.json"
        state = json.loads(state_file.read_text())
        state["mails"] = {"day": "2026-12-07", "count": 20, "capped": False}
        state_file.write_text(json.dumps(state))
        self.host.log = [self.logged("vault.integrity_failed")]

        lines = self.once()

        self.assertEqual(FakeSMTP.sent, [])
        self.assertIn("monitor.mail_cap", [l["event"] for l in lines])
        self.clock.now = datetime(2026, 12, 5, 0, 1, tzinfo=timezone.utc).timestamp()
        self.host.log = [self.logged("vault.integrity_failed")]
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed"])

    def cap_reached(self):
        state_file = self.home / "state" / "monitor" / "state.json"
        state = json.loads(state_file.read_text())
        state["mails"] = {"day": "2026-12-07", "count": monitor.MAIL_CAP, "capped": False}
        state_file.write_text(json.dumps(state))

    def test_an_opening_mail_that_never_went_is_tried_again_after_the_event_left_the_window(self):
        self.settled()
        self.cap_reached()
        self.host.log = [self.logged("vault.integrity_failed", minutes_ago=3)]
        self.once()
        self.assertEqual(FakeSMTP.sent, [])                  # the day's cap: seen, open, not mailed
        self.later(20)                                       # a second run under the cap sees two more
        self.host.log += [self.logged("vault.integrity_failed", minutes_ago=m) for m in (9, 4)]
        self.once()
        seen = self.clock.now

        self.host.log = []                                   # the events left the window, the cap still holds
        self.later(61)
        self.once()
        self.assertEqual(FakeSMTP.sent, [])
        owed = self.state()["problems"]["security.events:vault.integrity_failed"]
        self.assertEqual((owed["open"], owed["mailed"], owed["seen"]), (True, None, seen))
        self.assertEqual(owed["fields"], {"count": 3, "windowMinutes": 60, "newest": "2026-12-07T12:16:00Z"})

        self.clock.now = datetime(2026, 12, 5, 0, 1, tzinfo=timezone.utc).timestamp()    # a new day: the cap is back
        lines = self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed"])
        body = FakeSMTP.sent[0][1].get_content()
        for row in ("count: 3", "windowMinutes: 60", "newest: 2026-12-07T12:16:00Z", "since: 2026-12-07T12:00:00Z",
                    "note: no longer found at or above its threshold: the last count is shown"):
            self.assertIn(row + "\n", body)                  # the last run's count and time, not the first's
        self.assertEqual([l["event"] for l in lines], ["alert.sent", "monitor.ok"])
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)              # told once; open until its 24 hours end

        self.clock.now = seen + monitor.SECURITY_HOLD
        self.once()
        self.assertEqual(self.subjects()[1:], ["GMshield security.events.cleared: vault.integrity_failed"])
        self.assertEqual(self.state()["problems"], {})

    def test_a_late_opening_mail_of_a_threshold_event_says_what_is_true_while_some_are_still_in_the_window(self):
        self.settled()
        self.cap_reached()
        self.host.log = [self.logged("request.refused", minutes_ago=m) for m in (50, 6, 3)]
        self.once()
        self.later(5)
        self.once()                                          # open, the opening mail held back by the cap
        self.host.log = self.host.log[1:]                    # two are still in the window: below the threshold
        self.clock.now = datetime(2026, 12, 5, 0, 1, tzinfo=timezone.utc).timestamp()

        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["security.seen", "alert.sent", "monitor.ok"])
        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("count: 3\n", body)
        self.assertIn("note: no longer found at or above its threshold: the last count is shown\n", body)
        self.assertNotIn("left the window", body)

    def test_an_opening_mail_still_owed_goes_while_the_log_cannot_be_read(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("vault.integrity_failed")]
        self.once(smtp=Refusing)
        self.host.log, self.host.logs_rc = [], 1             # the backend's container is gone: not judged

        self.later(5)
        lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["security.unknown", "alert.sent", "monitor.ok"])
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed"])
        self.assertIn("count: 1\n", FakeSMTP.sent[0][1].get_content())
        self.clock.now = T0 + monitor.SECURITY_HOLD + 300    # nothing clears while the check is not judged
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)
        self.assertTrue(self.state()["problems"]["security.events:vault.integrity_failed"]["open"])

    def test_an_opening_mail_still_owed_goes_while_the_boot_report_waits(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("session.ended")]
        self.once(smtp=Refusing)
        self.host.log = []
        self.boot("boot-2", uptime=125)
        self.host.units["ollama"] = "failed"                 # a part still down: the report waits

        self.later(65)
        lines = self.once()

        self.assertEqual([l["event"] for l in lines],
                         ["unit.down", "server.starting", "alert.sent", "monitor.problems"])
        self.assertEqual(self.subjects(), ["GMshield security.events: session.ended"])
        self.clock.now = T0 + monitor.SECURITY_HOLD          # its 24 hours end during a boot wait: nothing clears
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)
        self.assertTrue(self.state()["problems"]["security.events:session.ended"]["open"])

    def test_a_security_problem_never_clears_before_its_opening_mail_went(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("vault.seal_failed")]
        self.once(smtp=Refusing)
        self.host.log = []
        self.later(25 * 60)                                  # past its 24 hours, the mail still refused
        lines = self.once(smtp=Refusing)
        self.assertEqual([l["event"] for l in lines], ["alert.not_sent", "monitor.ok"])
        self.assertTrue(self.state()["problems"]["security.events:vault.seal_failed"]["open"])

        self.later(5)
        self.once()                                          # the opening mail goes: the fact is told
        self.later(5)
        self.once()                                          # then, its 24 hours long past, it clears
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.seal_failed",
                                           "GMshield security.events.cleared: vault.seal_failed"])
        self.assertEqual(self.state()["problems"], {})

    def test_an_ordinary_problem_never_mailed_is_dropped_without_a_mail_when_it_clears(self):
        self.settled()
        self.cap_reached()
        self.host.units["ollama"] = "failed"
        self.host.logs_rc = 1
        self.once()
        self.later(5)
        self.once()
        state = self.state()
        self.assertEqual({k: (p["open"], p["mailed"]) for k, p in state["problems"].items()},
                         {"unit.down:ollama": (True, None)})
        self.assertNotIn("seen", state["problems"]["unit.down:ollama"])
        # `unjudged` is the check's own state, not an event: never held.
        state["problems"]["security.events:unjudged"] = {
            "code": "security.events", "part": "unjudged", "since": T0, "streak": 2, "open": True, "opened": T0,
            "mailed": None}
        (self.home / "state" / "monitor" / "state.json").write_text(json.dumps(state))

        self.host.units["ollama"] = "active"                 # states that repaired themselves: nothing to tell
        self.host.logs_rc = 0
        self.later(5)
        lines = self.once()
        self.assertEqual(self.state()["problems"], {})
        self.assertEqual(sorted(l["event"] for l in lines if l["event"].endswith(".cleared")),
                         ["security.events.cleared", "unit.down.cleared"])

        self.clock.now = datetime(2026, 12, 5, 0, 1, tzinfo=timezone.utc).timestamp()
        self.once()
        self.assertEqual(FakeSMTP.sent, [])

    def test_a_security_problem_with_no_time_last_seen_is_held_from_when_it_began(self):
        """Defensive only: every path that makes such an entry sets `seen` in the same run."""
        self.settled()
        state = self.state()
        state["problems"]["security.events:session.ended"] = {      # no `seen`: no code writes one like this
            "code": "security.events", "part": "session.ended", "since": T0 - 23 * 3600, "streak": 1, "open": True,
            "opened": T0 - 23 * 3600, "mailed": T0 - 23 * 3600}
        (self.home / "state" / "monitor" / "state.json").write_text(json.dumps(state))

        self.assertEqual([l["event"] for l in self.once()], ["monitor.ok"])     # 23 hours after it began: held
        self.assertEqual(FakeSMTP.sent, [])
        self.later(55)
        self.once()
        self.assertEqual(FakeSMTP.sent, [])
        self.later(5)                                        # 24 hours after it began
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events.cleared: session.ended"])
        self.assertEqual(self.state()["problems"], {})

    def test_an_at_once_event_after_one_that_cleared_unmailed_is_a_new_incident(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("vault.seal_failed")]
        self.once()
        self.host.log = []
        self.later(24 * 60)
        self.once(smtp=Refusing)                             # its 24 hours ended: cleared, the .cleared mail refused
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.seal_failed"])
        self.assertIn("cleared", self.state()["problems"]["security.events:vault.seal_failed"])

        self.later(5)
        self.host.log = [self.logged("vault.seal_failed")] * 2
        self.once()

        self.assertEqual(self.subjects(), ["GMshield security.events: vault.seal_failed"] * 2)
        body = FakeSMTP.sent[1][1].get_content()
        self.assertIn("since: 2026-12-08T12:05:00Z\n", body)
        self.assertIn("count: 2\n", body)
        self.assertNotIn("still open", body)                 # an opening mail, not the old problem's reminder
        new = self.state()["problems"]["security.events:vault.seal_failed"]
        self.assertEqual((new["since"], new["opened"], new["mailed"], new["seen"], new["streak"]),
                         (self.clock.now,) * 4 + (1,))
        self.assertNotIn("cleared", new)

    def test_another_problem_back_before_its_cleared_mail_went_is_open_as_before(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("request.refused")] * 3
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: request.refused"])
        self.host.log = []
        self.later(24 * 60 - 10)
        self.host.units["ollama"] = "failed"
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects()[1:], ["GMshield unit.down: ollama"])
        before = self.state()["problems"]
        self.host.units["ollama"] = "active"
        self.later(5)                                        # 24 hours after three were last seen
        self.once(smtp=Refusing)                             # both cleared, neither .cleared mail went
        self.assertEqual([p.get("cleared") for p in self.state()["problems"].values()], [self.clock.now] * 2)

        self.host.log, self.host.units["ollama"] = [self.logged("request.refused")] * 3, "failed"
        self.later(5)
        self.once()

        after = self.state()["problems"]
        for key in ("security.events:request.refused", "unit.down:ollama"):
            self.assertEqual((after[key]["since"], after[key]["open"]), (before[key]["since"], True))
            self.assertNotIn("cleared", after[key])
        self.assertEqual(after["unit.down:ollama"]["mailed"], before["unit.down:ollama"]["mailed"])
        # The threshold problem is the old one too: no opening mail, but its daily reminder, due since 24 hours.
        self.assertEqual(self.subjects()[2:], ["GMshield security.events: request.refused"])
        body = FakeSMTP.sent[2][1].get_content()
        self.assertIn("note: still open\n", body)
        self.assertIn("since: 2026-12-07T12:00:00Z\n", body)

    def test_an_event_out_of_the_window_for_two_hours_is_still_open_with_no_mail_and_no_line(self):
        self.settled()
        self.host.log = [self.logged("session.ended"), *[self.logged("guard.refused")] * 20]
        self.once()
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: session.ended",
                                           "GMshield security.events: guard.refused"])
        seen = self.clock.now

        self.host.log = [self.logged("request.completed")]
        for _ in range(3 * 12):                              # the window passed, then two hours more
            self.later(5)
            self.assertEqual([l["event"] for l in self.once()], ["monitor.ok"])

        self.assertEqual(len(FakeSMTP.sent), 2)
        problems = self.state()["problems"]
        self.assertEqual({k: (p["open"], p["seen"]) for k, p in problems.items()},
                         {"security.events:session.ended": (True, seen), "security.events:guard.refused": (True, seen)})

    def test_a_day_after_the_event_was_last_seen_the_cleared_mail_goes_once(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("session.ended")]
        self.once()
        self.later(30)
        self.once()                                          # still in the window: seen again, 30 minutes later
        self.host.log = []
        self.later(24 * 60 - 5)
        self.assertEqual([l["event"] for l in self.once()], ["monitor.ok"])     # 5 minutes short of 24 hours
        self.assertEqual(len(FakeSMTP.sent), 1)

        self.later(5)
        lines = self.once(smtp=Refusing)                     # 24 hours since a run last saw it; the mail refused
        self.assertEqual([l["event"] for l in lines], ["security.events.cleared", "alert.not_sent", "monitor.ok"])
        self.assertEqual(lines[0]["openHours"], 24)
        self.later(5)
        lines = self.once()                                  # tried again: sent, with no second .cleared line
        self.assertEqual([l["event"] for l in lines], ["alert.sent", "monitor.ok"])
        self.assertEqual(self.subjects(), ["GMshield security.events: session.ended",
                                           "GMshield security.events.cleared: session.ended"])
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 2)
        self.assertEqual(self.state()["problems"], {})

    def test_an_event_an_outsider_repeats_every_65_minutes_for_a_day_costs_an_opening_mail_and_a_reminder_at_most(self):
        """A replayed session token (at once) and 20 failed sign-ins (threshold), again every 65 minutes: with a
        clear after 60 quiet minutes each cycle was two mails each, and the day's 20 were gone in about 5 hours."""
        self.settled()
        start, events = self.clock.now, []
        for run in range(24 * 12 + 1):                       # 24 hours of 5-minute runs
            self.clock.now = start + run * 300
            minutes = run * 5
            if minutes % 65 == 0:                            # the outsider is back: the newest ones, just logged
                self.host.log = [self.logged("session.ended", minutes_ago=0),
                                 *[self.logged("guard.refused", minutes_ago=0)] * 20]
            elif minutes % 65 == 60:                         # an hour later they left the window
                self.host.log = []
            events += [l["event"] for l in self.once()]

        subjects = self.subjects()
        for event in ("session.ended", "guard.refused"):
            mails = [m for _, m in FakeSMTP.sent if m["Subject"] == f"GMshield security.events: {event}"]
            self.assertIn(len(mails), (1, 2), event)
            self.assertNotIn("still open", mails[0].get_content())
            for reminder in mails[1:]:
                self.assertIn("note: still open\n", reminder.get_content())
        self.assertLessEqual(len(subjects), 4)
        self.assertFalse([s for s in subjects if ".cleared" in s])
        self.assertNotIn("security.events.cleared", events)
        self.assertNotIn("monitor.mail_cap", events)

    def test_incidents_after_the_opening_mail_give_one_reminder_and_the_cleared_mail_both_with_the_last_count(self):
        """One reused token, then four more incidents 3, 9, 15 and 21 hours later (the last one of four events)."""
        self.settled()
        start = self.clock.now
        incidents = {0: 1, 3 * 60: 1, 9 * 60: 2, 15 * 60: 1, 21 * 60: 4}        # minute -> events
        for run in range(47 * 12 + 1):                       # 47 hours of 5-minute runs
            self.clock.now, minutes = start + run * 300, run * 5
            if minutes in incidents:
                self.host.log = [self.logged("session.ended", minutes_ago=0)] * incidents[minutes]
            elif minutes - 60 in incidents:
                self.host.log = []
            self.once()

        self.assertEqual(self.subjects(), ["GMshield security.events: session.ended"] * 2
                         + ["GMshield security.events.cleared: session.ended"])
        opening, reminder, cleared = (m.get_content() for _, m in FakeSMTP.sent)
        self.assertIn("count: 1\n", opening)
        self.assertNotIn("note:", opening)
        for row in ("count: 4", "newest: 2026-12-08T09:00:00Z", "since: 2026-12-07T12:00:00Z",
                    "openHours: 24",                         # 24 hours after the opening mail, the event not found
                    "note: seen again since the last mail; no longer found at or above its threshold: the last "
                    "count is shown"):
            self.assertIn(row + "\n", reminder)
        for row in ("count: 4", "newest: 2026-12-08T09:00:00Z", "since: 2026-12-07T12:00:00Z",
                    "cleared: 2026-12-09T09:55:00Z"):        # 24 hours after the run that last saw it
            self.assertIn(row + "\n", cleared)
        self.assertEqual(self.state()["problems"], {})

    def test_the_runs_last_line_names_the_open_problems_it_did_not_find(self):
        self.settled()
        self.host.log = [self.logged("session.ended")]
        lines = self.once()
        self.assertNotIn("held", lines[-1])                  # found by this run: among the codes
        self.host.log = []
        self.host.units["ollama"] = "failed"
        self.later(65)

        lines = self.once()
        self.assertEqual((lines[-1]["event"], lines[-1]["held"], lines[-1]["codes"]),
                         ("monitor.problems", ["security.events:session.ended"], ["unit.down:ollama"]))
        self.host.units["ollama"] = "active"
        self.later(5)
        lines = self.once()
        self.assertEqual({k: v for k, v in lines[-1].items() if k != "time"}, {
            "event": "monitor.ok", "parts": 13, "held": ["security.events:session.ended"],
            "skipped": {"backup.missing": "timer not installed", **NO_TRIVY}})
        before = self.state()
        self.assertEqual(self.once(dry_run=True)[-1]["held"], ["security.events:session.ended"])
        self.assertEqual(self.state(), before)               # a dry run reads the state and changes nothing

        self.clock.now = T0 + monitor.SECURITY_HOLD
        self.assertNotIn("held", self.once()[-1])            # cleared

    def test_a_log_that_cannot_be_read_is_not_judged_never_no_event(self):
        self.settled()
        self.host.log = [self.logged("vault.integrity_failed")]
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed"])

        self.host.log = []
        for rc, reason in ((1, "docker logs failed"), (124, "the log read ran out of time"),
                           (127, "docker logs failed")):
            self.host.logs_rc = rc
            self.later(5)
            lines = self.once()
            self.assertIn({"event": "security.unknown", "exit": rc, "reason": reason},
                          [{k: v for k, v in l.items() if k != "time"} for l in lines])
            self.assertEqual(lines[-1]["unknown"], ["security.events"])
            self.assertFalse([l for l in lines if l["event"] == "security.events.cleared"])
        self.assertEqual(len(FakeSMTP.sent), 1)              # neither failing again nor cleared
        self.assertTrue(self.state()["problems"]["security.events:vault.integrity_failed"]["open"])

        self.host.logs_rc = 0                                # read again, and the window is empty: held, as ever
        self.later(5)
        self.assertEqual([l["event"] for l in self.once()], ["monitor.ok"])
        self.host.logs_rc = 1
        self.clock.now = T0 + monitor.SECURITY_HOLD          # its 24 hours end on a run that cannot read the log
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)              # not judged: nothing clears
        self.host.logs_rc = 0
        self.later(5)
        self.once()
        self.assertEqual(self.subjects()[-1], "GMshield security.events.cleared: vault.integrity_failed")

    def test_a_log_unread_for_an_hour_is_the_problem_unjudged(self):
        self.settled()
        self.host.logs_rc = 1                                # the container is missing
        for _ in range(monitor.UNJUDGED_RUNS - 1):
            self.once()
            self.later(5)
        self.assertEqual(FakeSMTP.sent, [])

        self.once()                                          # the 12th: the problem's first failing run
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: unjudged"])

        self.host.logs_rc = 0
        self.later(5)
        self.once()
        self.assertEqual(self.subjects()[-1], "GMshield security.events.cleared: unjudged")

    def test_what_a_read_cut_short_did_see_still_counts(self):
        self.settled()
        self.host.log = [self.logged("vault.seal_failed"), self.logged("request.refused")]
        self.host.logs_rc = 124

        lines = self.once()

        self.assertEqual([l["event"] for l in lines],
                         ["security.unknown", "security.seen", "security.events", "alert.sent", "monitor.problems"])
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.seal_failed"])
        self.assertEqual(lines[-1]["unknown"], ["security.events"])

    def test_a_watched_name_outside_the_event_field_or_in_a_line_that_is_not_json_counts_for_nothing(self):
        self.settled()
        seal = self.logged("vault.seal_failed").decode()
        forged = [
            # the name inside another field of a real line: a library's message, a route, a reason, a nested object
            self.logged("framework.log", unit="framework", logger=f"org.{MARK}.Logger",
                        message='{"event":"vault.seal_failed"} "event":"vault.integrity_failed"'),
            self.logged("request.completed", route='/x","event":"vault.seal_failed'),
            self.logged("request.completed", reason="token_reused", kind="session.ended"),
            self.logged("request.completed", detail={"event": "vault.seal_failed"}),
            self.logged("request.refused", reason="service.unauthenticated vault.integrity_failed"),
            self.logged("request.refused", detail={"reason": "service.unauthenticated"}, reason=f"{MARK}-other"),
            # an event field that is not a name
            self.logged("vault.seal_failed", event=["vault.seal_failed"]),
            self.logged("vault.seal_failed", event={"vault.seal_failed": 1}),
            self.logged("vault.seal_failed", event=None),
            self.logged("vault.seal_failed", event="VAULT.SEAL_FAILED"),
            self.logged("vault.seal_failed", event="vault.seal_failed "),
            self.logged("session.ended", reason=["token_reused"]),
            # lines that are not one JSON object
            b"vault.seal_failed",
            b'"event":"vault.integrity_failed"',
            f"2026-12-07T11:58:00Z {seal}".encode(),             # text before the object
            f"{seal} trailing".encode(),
            f"[{seal}]".encode(),
            json.dumps(seal).encode(),                           # the line as a JSON string
            seal[:-1].encode(),                                  # cut before its closing brace
            b'{"event":"vault.seal_failed"',
            b'{"event":"vault.seal_failed"}{"event":"vault.seal_failed"}',
            b'{"event":"vault.seal_failed",\xff\xfe}',           # not UTF-8
            '{"event":"vault.seal_failed"}'.encode("utf-16-le"),  # nor is this (it starts with a brace)
            b"{" * 5000 + b'"event":"vault.seal_failed"' + b"}" * 5000,
            b'{"a":' * 30000 + b'{"event":"vault.seal_failed"}' + b"}" * 30000,
            b"", b"   ", b"{}", b"null", b"[]", b"17",
            b"Exception in thread \"main\" java.lang.OutOfMemoryError: vault.data_key_failed audit.append_failed"]
        self.host.log = forged * 20                          # more than any threshold

        for _ in range(2):
            self.later(5)
            lines = self.once()

        self.assertEqual([l["event"] for l in lines], ["monitor.ok"])
        self.assertEqual(FakeSMTP.sent, [])

    def test_a_real_line_counts_with_fields_in_any_order_and_spaces_around_it(self):
        self.settled()
        self.host.log = [b'  {"reason": "token_reused", "event": "session.ended", "sessionId": "logvalue-s"}\r',
                         b'{"event":"vault.seal_failed","event":"request.completed"}',     # the last one is the field
                         b'{"event":"request.completed","event":"session.ended","reason":"token_reused"}']

        lines = self.once()

        self.assertEqual(self.security_lines(lines), [
            {"event": "security.events", "part": "session.ended", "count": 2, "windowMinutes": 60,
             "newest": "unknown"}])

    def test_newest_is_the_latest_timestamp_read_and_nothing_else_of_it(self):
        self.settled()
        stamps = ["2026-12-07T11:10:00Z", "2026-12-07T11:40:07.5Z", "2026-12-07T11:40:07.123456789Z",
                  "2026-12-07T11:20:00.000Z", f"{MARK}-yesterday", "2026-12-07T11:59:00+00:00",
                  "2026-13-41T11:59:00Z", "2026-12-07T11:59:00.1234567890Z", f"2026-12-07T11:59:00Z {MARK}", 17, None]
        self.host.log = [self.logged("vault.seal_failed", timestamp=t) for t in stamps]

        lines = self.once()

        self.assertEqual(self.security_lines(lines), [
            {"event": "security.events", "part": "vault.seal_failed", "count": len(stamps), "windowMinutes": 60,
             "newest": "2026-12-07T11:40:07Z"}])

    def test_no_line_and_no_mail_holds_a_field_of_the_log(self):
        self.settled()
        self.host.log = ([self.logged(event) for event in BACKEND_EVENTS]
                         + [self.logged("request.refused")] * 2 + [self.logged("guard.refused")] * 3)

        self.once()
        self.later(5)
        self.once()
        self.host.log = []
        self.later(24 * 60)                                  # a day after they were last seen: each clears
        self.once()

        lines = [json.loads(l) for l in self.out.getvalue().splitlines()]
        shown = [l for l in lines if l["event"] in ("security.events", "security.seen")]
        self.assertEqual({l["part"] for l in shown}, set(BACKEND_EVENTS))
        for l in shown:
            self.assertEqual(set(l), SECURITY_KEYS)
            self.assertIn(l["part"], BACKEND_EVENTS)
            self.assertIsInstance(l["count"], int)
            self.assertRegex(l["newest"], r"^2026-12-07T1[12]:[0-9]{2}:[0-9]{2}Z$")
        self.assertEqual(len(FakeSMTP.sent), 8 + 8)          # seven at once, one by threshold; then each cleared
        allowed = {"part", "since", "count", "windowMinutes", "newest", "cleared"}
        written = self.out.getvalue() + "".join(m["Subject"] + m.get_content() for _, m in FakeSMTP.sent)
        for _, m in FakeSMTP.sent:
            rows = [r for r in m.get_content().splitlines()[1:] if r and not r.startswith("Details:")]
            self.assertLessEqual({r.split(":")[0] for r in rows}, allowed)
        for level, unit, fields in BACKEND_EVENTS.values():
            for key, value in fields.items():
                if key == "reason" and value in ("token_reused", "service.unauthenticated"):
                    continue                                 # the watch's own constant: it is not printed either
                for text in (value if isinstance(value, list) else [value]):
                    if isinstance(text, str):
                        self.assertNotIn(text, written)
        for text in ("token_reused", "service.unauthenticated", "traceId", MARK, "accounts.service", "024681916",
                     "retryAfterSeconds", "keyVersion", "ownerId"):
            self.assertNotIn(text, written)

    def test_an_at_once_event_is_mailed_while_the_boot_report_waits(self):
        self.settled()
        self.boot("boot-2", uptime=125)
        self.host.log = [self.logged("vault.integrity_failed"), *[self.logged("request.refused")] * 3]
        self.host.units["ollama"] = "failed"

        lines = self.once()
        self.assertIn("server.starting", [l["event"] for l in lines])
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed"])

        self.boot("boot-2", uptime=725)
        self.later(10)
        self.once()
        self.assertEqual(self.subjects()[1:], ["GMshield server.started_degraded: roberto-server"])
        self.assertIn("codes: security.events:request.refused,security.events:vault.integrity_failed,"
                      "unit.down:ollama\n", FakeSMTP.sent[1][1].get_content())
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 2)              # the report was the others' opening mail

    def test_the_boot_report_after_an_at_once_event_is_degraded_and_names_it_with_no_second_problem_mail(self):
        self.settled()
        self.boot("boot-2", uptime=125)
        self.host.log = [self.logged("vault.integrity_failed")]

        lines = self.once()                                  # during the wait: mailed in this run
        self.assertIn("server.starting", [l["event"] for l in lines])
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed"])

        self.boot("boot-2", uptime=425)
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)              # still waiting, already mailed

        self.boot("boot-2", uptime=725)                      # the wait ends, the event still in the window
        self.later(5)
        lines = self.once()
        self.assertEqual(self.subjects(), ["GMshield security.events: vault.integrity_failed",
                                           "GMshield server.started_degraded: roberto-server"])
        self.assertIn("codes: security.events:vault.integrity_failed\n", FakeSMTP.sent[1][1].get_content())
        self.assertNotIn("server.started", [l["event"] for l in lines])

        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 2)              # no second problem mail for it

    def test_an_event_back_on_the_run_of_the_degraded_boot_report_gets_no_second_mail(self):
        class Refusing(FakeSMTP):
            def login(self, user, password):
                raise alerts.smtplib.SMTPAuthenticationError(535, b"no")

        self.settled()
        self.host.log = [self.logged("vault.seal_failed")]
        self.once()
        self.host.log = []
        self.later(24 * 60)
        self.once(smtp=Refusing)                             # cleared, its .cleared mail refused
        self.assertIn("cleared", self.state()["problems"]["security.events:vault.seal_failed"])
        self.boot("boot-2", uptime=700)
        self.host.log = [self.logged("vault.seal_failed")]   # back on the run that mails the boot report

        self.later(5)
        self.once()

        self.assertEqual(self.subjects(), ["GMshield security.events: vault.seal_failed",
                                           "GMshield server.started_degraded: roberto-server"])
        self.assertIn("codes: security.events:vault.seal_failed\n", FakeSMTP.sent[1][1].get_content())
        problem = self.state()["problems"]["security.events:vault.seal_failed"]
        self.assertEqual((problem["since"], problem["mailed"], problem["open"]), (T0, self.clock.now, True))
        self.assertNotIn("cleared", problem)
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 2)

    def test_a_dry_run_names_the_event_and_its_count_and_changes_nothing(self):
        self.settled()
        before = self.state()
        self.host.log = [self.logged("vault.integrity_failed"), self.logged("guard.refused")]
        start = len(self.out.getvalue())

        lines = self.once(dry_run=True)

        self.assertEqual(self.security_lines(lines), [
            {"event": "security.events", "part": "vault.integrity_failed", "count": 1, "windowMinutes": 60,
             "newest": "2026-12-07T11:58:00Z"}])
        self.assertEqual({l["check"]: l["status"] for l in lines if l["event"] == "check"}["security.events"],
                         "failing")
        printed = self.out.getvalue()[start:]
        for text in (OWNER, ROW, MARK, "traceId", "rowId", "WARN", "vault.service"):
            self.assertNotIn(text, printed)
        self.assertEqual(FakeSMTP.sent, [])
        self.assertEqual(self.state(), before)
        self.host.log, self.host.logs_rc = [], 1
        self.assertEqual({l["check"]: l["status"] for l in self.once(dry_run=True) if l["event"] == "check"}
                         ["security.events"], "unknown")

    # ---------------------------------------------------------------- the bounded read of docker logs

    def assert_gone(self, pid: int):
        """The process was killed and reaped (a moment is allowed for it; a survivor is killed before failing)."""
        deadline = time.monotonic() + 2
        while True:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            if time.monotonic() > deadline:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)
                self.fail(f"process {pid} is still there")
            time.sleep(0.02)

    def read_python(self, script: str, timeout: float = 30) -> tuple[int, list[bytes]]:
        got: list[bytes] = []
        return monitor.read_lines([sys.executable, "-c", script], got.append, timeout), got

    def test_the_reader_hands_over_each_line_of_both_streams_and_the_exit_status(self):
        rc, got = self.read_python(
            "import sys\n"
            "sys.stdout.write('one\\n\\ntwo\\r\\n'); sys.stdout.flush()\n"
            "sys.stderr.write('from standard error\\n'); sys.stderr.flush()\n"
            "sys.stdout.write('last, without a line end'); sys.stdout.flush()\n"
            "sys.exit(3)\n")

        self.assertEqual(rc, 3)
        self.assertEqual(got, [b"one", b"two\r", b"from standard error", b"last, without a line end"])

    def test_a_log_far_larger_than_the_readers_bound_is_counted_whole_in_bounded_memory(self):
        """24 MB in 60,000 lines, around a 6 MB line with no line end inside: the monitor's own reader and check
        count every watched event on both sides of it, holding a chunk and a line at a time."""
        watched = self.logged("vault.integrity_failed").decode()
        refused = self.logged("request.refused").decode()
        script = (
            "import sys\n"
            "w = sys.stdout.buffer.write\n"
            f"quiet = ({self.logged('request.completed', padding='x' * 150).decode()!r} + '\\n').encode()\n"
            f"watched, refused = ({watched!r} + '\\n').encode(), ({refused!r} + '\\n').encode()\n"
            "for half in range(2):\n"
            "    for _ in range(30):\n"
            "        w(quiet * 999 + watched)\n"
            "    w(refused)\n"
            f"    w(b'{{\"event\":\"vault.seal_failed\",\"padding\":\"' + b'y' * {6 * 1024 * 1024} + b'\"}}\\n')\n"
            "    w(b'z' * 70000 + b'\\n' + watched)\n")
        survey = monitor.Survey()
        ctx = self.ctx()
        ctx.read = lambda cmd, each, timeout: monitor.read_lines([sys.executable, "-c", script], each, timeout)

        tracemalloc.start()
        try:
            monitor.check_security(ctx, survey)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

        self.assertEqual(survey.unknown, set())
        self.assertEqual([(f.key, f.fields["count"], f.at_once) for f in survey.findings],
                         [("security.events:vault.integrity_failed", 62, True)])     # the 6 MB line: skipped
        self.assertEqual([json.loads(l)["count"] for l in self.out.getvalue().splitlines()], [2])
        self.assertGreater(monitor.LOG_LINE_MAX, 16 * 1024)   # above what Docker itself keeps as one log entry
        self.assertLess(peak, 2 * 1024 * 1024)                # of 24 MB read

    def test_a_line_above_the_bound_that_comes_in_two_chunks_is_skipped_whole(self):
        got: list[bytes] = []
        lines = monitor._Lines(got.append)

        lines.feed(b'{"event":"vault.seal_failed","p":"' + b"y" * 60000)     # under the bound so far: held
        lines.feed(b"y" * 10000 + b'"}\n')                                   # above it once its end is in
        lines.feed(b'{"event":"request.completed"}\n{"event":"guard.re')
        lines.feed(b'fused"}')
        lines.end()

        self.assertEqual(got, [b'{"event":"request.completed"}', b'{"event":"guard.refused"}'])

    def test_a_read_past_its_time_limit_is_killed_and_answers_124_with_the_lines_before(self):
        # 3 s for the child to start and print, also on a busy server; then it is silent until the limit.
        started = time.monotonic()
        rc, got = self.read_python("import os, time\nprint(os.getpid(), flush=True)\ntime.sleep(60)\n", timeout=3)

        self.assertEqual(rc, 124)
        self.assertEqual(len(got), 1)                        # the line before the limit: the child's pid
        self.assert_gone(int(got[0]))
        self.assertLess(time.monotonic() - started, 15)

    def test_output_that_never_ends_stops_at_the_time_limit_too(self):
        started = time.monotonic()
        rc, got = self.read_python("import time\nwhile True:\n    print('x' * 100, flush=True)\n"
                                   "    time.sleep(0.01)\n", timeout=3)

        self.assertEqual(rc, 124)
        self.assertTrue(got)
        self.assertLess(set(got), {b"x" * 100, b""})
        self.assertLess(time.monotonic() - started, 15)

    def test_a_command_that_cannot_start_answers_127(self):
        self.assertEqual(monitor.read_lines(["/nonexistent/gmshield-no-docker", "logs"], lambda line: None, 5), 127)

    def test_the_hard_limit_landing_in_the_log_read_kills_it(self):
        self.settled()
        ctx = self.ctx()
        ctx.read = lambda cmd, each, timeout: monitor.read_lines(
            [sys.executable, "-c", "import time\ntime.sleep(60)\n"], each, timeout)
        children = []                                        # the pid from Popen itself: no race with the child's start
        popen = monitor.subprocess.Popen
        started = time.monotonic()
        with mock.patch.object(monitor, "HARD_LIMIT", 1), mock.patch.object(
                monitor.subprocess, "Popen", side_effect=lambda *a, **kw: children.append(popen(*a, **kw))
                or children[-1]):
            rc = monitor.run(ctx)

        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(self.out.getvalue().splitlines()[-1])["event"], "monitor.timeout")
        self.assertEqual(len(children), 1)
        self.assert_gone(children[0].pid)
        self.assertLess(time.monotonic() - started, 8)

    def test_the_default_context_reads_the_log_with_the_bounded_reader(self):
        self.assertIs(monitor.Context(self.s, shell=self.host, out=self.out, dry_run=True).read, monitor.read_lines)

    # ---------------------------------------------------------------- the real context, the CLI and run()

    def test_a_default_context_writes_the_monitors_history_and_mails_from_the_monitor(self):
        with mock.patch.object(alerts.smtplib, "SMTP", FakeSMTP):
            def ctx():
                return monitor.Context(self.s, shell=self.host, read=self.host.read, out=self.out,
                                       units_dir=self.units_dir, proc=self.proc, clock=self.clock)
            monitor.check_once(ctx())
            self.host.units["ollama"] = "failed"
            monitor.check_once(ctx())
            self.later(5)
            monitor.check_once(ctx())

        self.assertTrue((self.home / "state" / "monitor" / "history.jsonl").exists())
        self.assertFalse((self.home / "state" / "backups").exists())
        body = FakeSMTP.sent[0][1].get_content()
        self.assertIn("part: ollama", body)
        self.assertIn("journalctl -u gmshield-monitor", body)

    def test_a_default_dry_run_context_leaves_no_monitor_folder(self):
        monitor.check_once(monitor.Context(self.s, shell=self.host, read=self.host.read, out=self.out, dry_run=True,
                                           units_dir=self.units_dir, proc=self.proc, clock=self.clock))
        self.assertFalse((self.home / "state" / "monitor").exists())

    def test_the_cli_passes_the_dry_run_to_the_monitor(self):
        from gmshield_ci import __main__ as cli
        seen = []
        with mock.patch.object(cli, "load_settings", return_value=self.s), \
                mock.patch.object(monitor, "run", side_effect=lambda ctx: seen.append(ctx.dry_run) or 0):
            self.assertEqual(cli.main(["monitor", "--dry-run"]), 0)
            self.assertEqual(cli.main(["monitor"]), 0)
            self.assertEqual(cli.main(["monitor", "--once"]), 0)
        self.assertEqual(seen, [True, False, False])

    def test_a_run_that_raises_is_one_monitor_failed_line_with_the_state_saved(self):
        self.settled()
        with mock.patch.object(monitor, "check_disks", side_effect=ValueError("detail that must not show")):
            rc = monitor.run(self.ctx())

        self.assertEqual(rc, 1)
        lines = [json.loads(l) for l in self.out.getvalue().splitlines()]
        self.assertEqual([l for l in lines if l["event"] == "monitor.failed"][0]["errorType"], "ValueError")
        self.assertEqual(len([l for l in lines if l["event"] == "monitor.failed"]), 1)
        self.assertNotIn("detail that must not show", self.out.getvalue())
        self.assertTrue((self.home / "state" / "monitor" / "state.json").exists())

    def test_a_run_past_the_hard_limit_stops_with_monitor_timeout(self):
        self.settled()
        run = self.host.run

        def slow(cmd, **kw):
            if cmd[0] == "df":
                time.sleep(5)
            return run(cmd, **kw)

        self.host.run = slow
        with mock.patch.object(monitor, "HARD_LIMIT", 1):
            rc = monitor.run(self.ctx())

        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(self.out.getvalue().splitlines()[-1])["event"], "monitor.timeout")

    def test_three_failed_runs_in_a_row_mail_monitor_failing_once_and_a_good_run_resets(self):
        self.settled()
        with mock.patch.object(monitor, "check_disks", side_effect=ValueError()):
            for _ in range(2):
                monitor.run(self.ctx())
            self.assertEqual(FakeSMTP.sent, [])
            monitor.run(self.ctx())
            self.assertEqual(self.subjects(), ["GMshield monitor.failing: monitor"])
            body = FakeSMTP.sent[0][1].get_content()
            self.assertIn("runs: 3", body)
            self.assertIn("errorType: ValueError", body)
            monitor.run(self.ctx())
            self.assertEqual(len(FakeSMTP.sent), 1)

        self.assertEqual(monitor.run(self.ctx()), 0)
        self.assertFalse((self.home / "state" / "monitor" / "failures.json").exists())
        with mock.patch.object(monitor, "check_disks", side_effect=ValueError()):
            for _ in range(3):
                monitor.run(self.ctx())
        self.assertEqual(len(FakeSMTP.sent), 2)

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

    # ---------------------------------------------------------------- reboot.required (security report F11)

    def test_a_pending_reboot_is_a_problem_naming_its_packages_and_clears_after_the_reboot(self):
        self.settled()
        self.reboot.write_text("*** System restart required ***\n")
        self.reboot.with_name("reboot-required.pkgs").write_text(
            "linux-image-6.8.0-90-generic\nlinux-base\nlinux-image-6.8.0-90-generic\n")

        first = self.once()
        self.assertIn({"event": "reboot.required", "part": "server", "packages": "linux-base,linux-image-6.8.0-90-generic"},
                      [{k: v for k, v in l.items() if k != "time"} for l in first])
        self.assertEqual(FakeSMTP.sent, [])                  # by the two-run rule
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield reboot.required: server"])
        self.assertIn("packages: linux-base,linux-image-6.8.0-90-generic", FakeSMTP.sent[0][1].get_content())

        self.reboot.unlink()                                 # /var/run is emptied by the reboot
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield reboot.required: server", "GMshield reboot.required.cleared: server"])
        self.assertFalse([c for c in self.host.calls if "reboot" in " ".join(c) or "shutdown" in " ".join(c)])

    def test_a_pending_reboot_without_a_readable_package_list_says_unknown(self):
        self.settled()
        self.reboot.write_text("*** System restart required ***\n")
        lines = self.once()
        self.assertEqual([l["packages"] for l in lines if l["event"] == "reboot.required"], ["unknown"])
        self.reboot.with_name("reboot-required.pkgs").write_text("Not A Package!\n\n")
        lines = self.once()
        self.assertEqual([l["packages"] for l in lines if l["event"] == "reboot.required"], ["unknown"])

    def test_a_long_package_list_is_cut(self):
        self.settled()
        self.reboot.write_text("\n")
        self.reboot.with_name("reboot-required.pkgs").write_text("".join(f"pkg{i:02d}\n" for i in range(25)))
        lines = self.once()
        packages = [l["packages"] for l in lines if l["event"] == "reboot.required"][0]
        self.assertEqual(packages.split(",")[-1], "+5 more")
        self.assertEqual(len(packages.split(",")), monitor.REBOOT_PKGS_SHOWN + 1)

    # ---------------------------------------------------------------- images.vulnerable (security report F11)

    def rescan_on(self):
        self.s.images["trivy"] = TRIVY

    def until_rescanned(self, most: int = 10) -> list[dict]:
        """Runs, 5 minutes apart, until a pass ends; answers the lines of every run."""
        lines: list[dict] = []
        for _ in range(most):
            self.later(5)
            lines += self.once()
            if "images.rescanned" in [l["event"] for l in lines]:
                return lines
        self.fail("no pass ended")

    def next_monday(self):
        """To the next Monday's rescan hour: the next pass is due."""
        self.clock.now = monitor.rescan_slot(self.clock.now) + 7 * 86400

    def scans(self) -> list[list[str]]:
        return [c for c in self.host.calls if c[:2] == ["docker", "run"] and TRIVY in c]

    def reports(self) -> list[str]:
        return [m.get_content() for _, m in FakeSMTP.sent if m["Subject"].startswith("GMshield images.report: ")]

    def test_a_pass_scans_one_running_image_per_run_with_the_pinned_trivy_and_the_pipelines_cache(self):
        self.settled()
        self.rescan_on()
        self.host.calls.clear()
        lines = self.until_rescanned()

        scanned = [l["part"] for l in lines if l["event"] == "images.scanned"]
        self.assertEqual(scanned, list(monitor.RESCAN))      # the apps' and the data services' images, one a run
        self.assertNotIn("registry", scanned)
        self.assertEqual(len(self.scans()), len(monitor.RESCAN))
        saves = [c for c in self.host.calls if c[:2] == ["docker", "save"]]
        self.assertEqual([c[-1] for c in saves], [self.host.images[n][0] for n in monitor.RESCAN])
        cmd = self.scans()[0]
        self.assertEqual(backups_option(cmd, "--cgroup-parent"), ["ci.slice"])
        self.assertEqual(backups_option(cmd, "--pull"), ["never"])
        self.assertEqual(backups_option(cmd, "--cap-drop"), ["ALL"])
        mounts = backups_option(cmd, "-v")
        self.assertIn(f"{self.home / 'cache' / 'trivy'}:/cache:rw", mounts)
        self.assertFalse([m for m in mounts if "docker.sock" in m])       # Trivy gets no Docker
        self.assertEqual(cmd[cmd.index(TRIVY) + 1], "image")
        for flag in ("--ignore-unfixed", "--quiet"):
            self.assertIn(flag, cmd)
        self.assertEqual(backups_option(cmd, "--severity"), ["HIGH,CRITICAL"])
        self.assertEqual(backups_option(cmd, "--cache-dir"), ["/cache"])
        for tar in self.host.saved:                          # every archive is removed after its scan
            self.assertFalse(tar.exists())
        done = [l for l in lines if l["event"] == "images.rescanned"][0]
        self.assertEqual((done["images"], done["findings"]), (len(monitor.RESCAN), 0))
        # Nothing found: the weekly report all the same, one mail, every image in it.
        self.assertEqual(self.subjects(), ["GMshield images.report: 2026-12-07"])
        body = self.reports()[0]
        for row in ("images: 7", "withFindings: 0", "findings: 0", "new: 0", "fixed: 0",
                    "gmshield-backend: localhost:5000/gmshield-backend:prod; 0 found"):
            self.assertIn(row + "\n", body)

    def test_rescan_slot_is_the_latest_monday_at_the_rescan_hour(self):
        monday = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc).timestamp()
        self.assertEqual(monitor.rescan_slot(monday), monday)
        self.assertEqual(monitor.rescan_slot(monday - 1), monday - 7 * 86400)
        self.assertEqual(monitor.rescan_slot(monday + 6 * 86400 + 23 * 3600), monday)    # Sunday night
        self.assertEqual(monitor.rescan_slot(monday + 7 * 86400), monday + 7 * 86400)

    def test_a_pass_starts_each_monday_at_the_rescan_hour_and_a_missed_monday_the_next_run(self):
        self.settled()
        self.rescan_on()
        self.until_rescanned()
        self.host.calls.clear()
        while self.clock.now + 3600 < monitor.rescan_slot(self.clock.now) + 7 * 86400:   # to Monday 09:xx
            self.later(60)
            self.once()
        self.assertEqual(self.scans(), [])
        self.assertEqual(len(FakeSMTP.sent), 1)              # the first report only: nothing between passes
        self.next_monday()
        lines = self.once()
        self.assertIn("images.rescan_started", [l["event"] for l in lines])
        self.assertEqual(len(self.scans()), 1)
        self.until_rescanned()
        self.assertEqual(self.subjects()[-1], "GMshield images.report: 2026-12-14")
        # The server off on Monday: the first run after it, on Tuesday, starts the pass.
        self.next_monday()
        self.later(26 * 60)
        lines = self.once()
        self.assertIn("images.rescan_started", [l["event"] for l in lines])

    def test_the_report_names_fixable_findings_marks_new_ones_and_counts_the_fixed(self):
        self.settled()
        self.rescan_on()
        backend = self.host.images["gmshield-backend"][0]
        self.host.vulns[backend] = [
            vuln("CVE-2026-1111", "openssl", "3.5.4-r0", "3.5.5-r0", "CRITICAL"),
            vuln("CVE-2026-2222", "zlib", "1.3.1-r1", "", "HIGH"),               # no fix: not a finding
            vuln("CVE-2026-3333", "busybox", "1.37.0-r1", "1.37.0-r2", "MEDIUM"),  # below high
            vuln("CVE-2026-1111", "openssl", "3.5.4-r0", "3.5.5-r0", "CRITICAL")]  # the same twice: one
        lines = self.until_rescanned()
        self.assertEqual([l["findings"] for l in lines if l.get("part") == "gmshield-backend"
                          and l["event"] == "images.scanned"], [1])
        self.assertEqual(self.subjects(), ["GMshield images.report: 2026-12-07"])
        body = self.reports()[0]
        for row in ("withFindings: 1", "findings: 1", "new: 1", "fixed: 0",
                    "gmshield-backend: localhost:5000/gmshield-backend:prod; 1 found, 1 new: "
                    "CVE-2026-1111 openssl 3.5.4-r0 -> 3.5.5-r0 (CRITICAL) new",
                    "redis: redis:1@sha256:" + "a" * 64 + "; 0 found"):
            self.assertIn(row + "\n", body)
        self.assertNotIn("CVE-2026-2222", body)
        self.assertNotIn("CVE-2026-3333", body)
        state = json.loads((self.home / "state" / "monitor" / "state.json").read_text())
        self.assertNotIn("images.vulnerable:gmshield-backend", state["problems"])   # a report, not a problem

        # Days pass: no reminder. The next Monday: the old finding again, not new; one more in redis.
        for _ in range(3):
            self.later(24 * 60)
            self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)
        redis = self.host.images["redis"][0]
        self.host.vulns[redis] = [vuln("CVE-2026-4444", "musl", "1.2.5-r9", "1.2.5-r10", "CRITICAL")]
        self.next_monday()
        self.until_rescanned()
        self.assertEqual(len(FakeSMTP.sent), 2)
        body = self.reports()[1]
        for row in ("withFindings: 2", "findings: 2", "new: 1", "fixed: 0",
                    "gmshield-backend: localhost:5000/gmshield-backend:prod; 1 found, 0 new: "
                    "CVE-2026-1111 openssl 3.5.4-r0 -> 3.5.5-r0 (CRITICAL)",
                    "redis: redis:1@sha256:" + "a" * 64 + "; 1 found, 1 new: "
                    "CVE-2026-4444 musl 1.2.5-r9 -> 1.2.5-r10 (CRITICAL) new"):
            self.assertIn(row + "\n", body)

        self.host.vulns.clear()                              # both fixed: the next report says so
        self.next_monday()
        self.until_rescanned()
        body = self.reports()[2]
        for row in ("withFindings: 0", "findings: 0", "new: 0", "fixed: 2"):
            self.assertIn(row + "\n", body)

    def test_a_report_shows_at_most_ten_findings_an_image(self):
        self.settled()
        self.rescan_on()
        self.host.vulns[self.host.images["gmshield-worker"][0]] = [
            vuln(f"CVE-2026-{1000 + i}", "openssl", "3.5.4", "3.5.5") for i in range(13)]
        self.until_rescanned()
        worker = [l for l in self.reports()[0].splitlines() if l.startswith("gmshield-worker: ")][0]
        self.assertIn("; 13 found, 13 new: ", worker)
        self.assertEqual(worker.count("CVE-2026-"), monitor.RESCAN_SHOWN)
        self.assertTrue(worker.endswith("; +3 more"))

    def test_a_report_that_cannot_go_is_tried_again_by_the_next_run(self):
        self.settled()
        self.rescan_on()
        env = self.home / "secrets" / "backup.env"
        saved = env.read_text()
        env.write_text("GMSHIELD_BACKUP_PASSWORD=repo-pass-SECRET\n")   # no alert address: not sent
        lines = self.until_rescanned()
        self.assertIn("alert.not_sent", [l["event"] for l in lines])
        self.assertEqual(FakeSMTP.sent, [])
        env.write_text(saved)
        self.later(5)
        lines = self.once()
        self.assertEqual(self.subjects(), ["GMshield images.report: 2026-12-07"])
        self.assertIn("images.reported", [l["event"] for l in lines])
        self.later(5)
        self.once()
        self.assertEqual(len(FakeSMTP.sent), 1)

    def test_the_report_waits_while_the_boot_report_waits(self):
        self.settled()
        self.rescan_on()
        self.boot("boot-2", uptime=60)
        self.host.units["ollama"] = "failed"                 # the boot report waits for it
        lines = self.until_rescanned()
        self.assertIn("server.starting", [l["event"] for l in lines])
        self.assertEqual(FakeSMTP.sent, [])
        self.boot("boot-2", uptime=BOOT_WAIT_PAST)
        self.later(5)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield server.started_degraded: roberto-server",
                                           "GMshield images.report: 2026-12-07"])
        self.assertNotIn("images.vulnerable", FakeSMTP.sent[0][1].get_content())

    def test_image_problems_from_before_the_weekly_report_go_without_a_mail(self):
        self.settled()
        path = self.home / "state" / "monitor" / "state.json"
        state = json.loads(path.read_text())
        for part in ("redis", "unjudged"):
            state["problems"][f"images.vulnerable:{part}"] = {
                "code": "images.vulnerable", "part": part, "since": T0, "streak": 3, "open": True, "opened": T0,
                "mailed": T0, "told": ["CVE-2026-1|openssl"]}
        path.write_text(json.dumps(state))
        self.later(5)
        lines = self.once()
        self.assertEqual([l["part"] for l in lines if l["event"] == "images.problem_dropped"], ["redis"])
        # No .cleared mail for redis; images.vulnerable:unjudged stays a problem, judged now: it clears as usual.
        self.assertEqual(self.subjects(), ["GMshield images.vulnerable.cleared: unjudged"])
        self.assertNotIn("images.vulnerable:redis", json.loads(path.read_text())["problems"])

    def test_a_scan_that_fails_or_runs_out_of_time_is_not_judged_and_goes_to_the_end_of_the_queue(self):
        self.settled()
        self.rescan_on()
        self.until_rescanned()
        self.next_monday()
        # A failed image goes to the end of the queue: the next run tries the next one.
        for rc, reason, part in ((124, "trivy ran out of time", "gmshield-backend"),
                                 (1, "trivy failed", "gmshield-frontend")):
            self.host.trivy_rc = rc
            self.host.calls.clear()
            lines = self.once()
            unknown = [l for l in lines if l["event"] == "images.unknown"]
            self.assertEqual([(l["part"], l["reason"]) for l in unknown], [(part, reason)])
            self.assertIn("images.vulnerable", lines[-1]["unknown"])
            removed = [c for c in self.host.calls if c[:3] == ["docker", "rm", "-f"]]
            self.assertEqual(len(removed), 1 if rc == 124 else 0)
            self.later(5)
        self.host.trivy_rc, self.host.save_rc = 0, 1
        lines = self.once()
        self.assertEqual([(l["part"], l["reason"]) for l in lines if l["event"] == "images.unknown"],
                         [("gmshield-worker", "docker save failed")])
        self.assertEqual(len(FakeSMTP.sent), 1)              # no report before the pass ends
        for tar in self.host.saved:
            self.assertFalse(tar.exists())

        self.host.save_rc = 0                                # the others first, then the three that failed
        lines = self.until_rescanned()
        self.assertEqual([l["part"] for l in lines if l["event"] == "images.scanned"],
                         ["postgres", "redis", "qdrant", "cloudflared", "gmshield-backend", "gmshield-frontend", "gmshield-worker"])
        self.assertEqual(self.subjects()[-1], "GMshield images.report: 2026-12-14")

    def test_no_scan_starts_late_in_a_run(self):
        self.settled()
        self.rescan_on()
        ctx = self.ctx()
        ctx.started = time.monotonic() - monitor.RESCAN_START_BY - 1
        start = len(self.out.getvalue().splitlines())
        monitor.check_once(ctx)
        lines = [json.loads(l) for l in self.out.getvalue().splitlines()[start:]]
        self.assertEqual(self.scans(), [])
        self.assertEqual([c for c in self.host.calls if c[:2] == ["docker", "save"]], [])
        self.assertEqual([l["part"] for l in lines if l["event"] == "images.scan_late"], ["gmshield-backend"])
        self.assertIn("images.vulnerable", lines[-1]["unknown"])   # counts toward images.vulnerable:unjudged
        state = json.loads((self.home / "state" / "monitor" / "state.json").read_text())
        self.assertEqual(state["unjudged"]["images.vulnerable"], 1)

    def test_a_dry_run_never_scans_and_judges_from_the_last_pass(self):
        self.rescan_on()
        lines = self.once(dry_run=True)
        self.assertEqual({l["check"]: l["status"] for l in lines if l["event"] == "check"}["images.vulnerable"],
                         "skipped")
        self.assertEqual(self.scans(), [])
        self.host.vulns[self.host.images["redis"][0]] = [vuln("CVE-2026-7777", "redis", "8.1", "8.2")]
        self.settled()
        self.until_rescanned()
        self.host.calls.clear()
        lines = self.once(dry_run=True)
        self.assertEqual({l["check"]: l["status"] for l in lines if l["event"] == "check"}["images.vulnerable"],
                         "failing")
        self.assertEqual([(l["part"], l["count"]) for l in lines if l["event"] == "images.vulnerable"], [("redis", 1)])
        self.assertEqual(self.scans(), [])

    def test_a_container_missing_during_a_pass_is_left_out_of_the_pass_and_its_report(self):
        self.settled()
        self.rescan_on()
        self.until_rescanned()
        del self.host.images["redis"]                       # the container is gone (and app.down says so)
        del self.host.containers["redis"]
        self.next_monday()
        lines = self.until_rescanned()
        self.assertNotIn("redis", [l["part"] for l in lines if l["event"] == "images.scanned"])
        self.assertEqual([l["images"] for l in lines if l["event"] == "images.rescanned"], [len(monitor.RESCAN) - 1])
        body = self.reports()[-1]
        self.assertIn("images: 6\n", body)
        self.assertNotIn("\nredis: ", body)
        state = json.loads((self.home / "state" / "monitor" / "state.json").read_text())
        self.assertNotIn("redis", state["rescan"]["images"])

    def test_a_docker_inspect_that_fails_or_times_out_leaves_the_check_unjudged(self):
        self.settled()
        self.rescan_on()
        self.until_rescanned()
        for rc in (124, 1):
            with self.subTest(rc=rc):
                self.host.inspect_rc = rc
                self.later(5)
                lines = self.once()
                self.assertEqual([l.get("reason") for l in lines if l["event"] == "images.unknown"],
                                 ["docker inspect failed"])
                self.assertIn("images.vulnerable", lines[-1]["unknown"])
        self.assertEqual(len(FakeSMTP.sent), 1)

    def test_an_image_that_changes_between_passes_is_scanned_by_the_next_run_without_a_mail(self):
        self.settled()
        self.rescan_on()
        self.until_rescanned()
        self.later(24 * 60)                                  # mid-week: a new pin and stack.sh up, vulnerable
        new = image_id(77)
        self.host.images["postgres"] = (new, "postgres:2@sha256:" + "b" * 64)
        self.host.vulns[new] = [vuln("CVE-2026-8888", "krb5-libs", "1.22.2", "1.22.3")]
        lines = self.once()
        self.assertEqual([(l["part"], l["findings"]) for l in lines if l["event"] == "images.scanned"],
                         [("postgres", 1)])
        self.assertNotIn("images.rescan_started", [l["event"] for l in lines])
        self.assertEqual(len(FakeSMTP.sent), 1)              # told on Monday, not now
        self.next_monday()
        self.until_rescanned()
        self.assertIn("postgres: postgres:2@sha256:" + "b" * 64 + "; 1 found, 1 new: CVE-2026-8888",
                      self.reports()[-1])

    def test_no_scan_while_a_disk_is_full_and_no_failure_counted(self):
        self.settled()
        self.rescan_on()
        self.host.disks["/"] = 90
        self.host.calls.clear()
        lines = self.once()
        self.assertEqual([l["part"] for l in lines if l["event"] == "images.scan_deferred"], ["gmshield-backend"])
        self.assertEqual([c for c in self.host.calls if c[:2] == ["docker", "save"]], [])
        self.assertNotIn("images.vulnerable", lines[-1].get("unknown", []))
        self.host.disks["/"] = 40
        self.later(5)
        lines = self.once()
        self.assertEqual([l["part"] for l in lines if l["event"] == "images.scanned"], ["gmshield-backend"])

    def test_without_a_trivy_pin_existing_results_are_not_judged(self):
        self.settled()
        self.rescan_on()
        self.until_rescanned()
        del self.s.images["trivy"]
        for _ in range(3):
            self.later(5)
            lines = self.once()
            self.assertIn("images.vulnerable", lines[-1]["unknown"])
        self.assertEqual(len(FakeSMTP.sent), 1)

    def test_images_unjudged_gets_the_daily_reminder(self):
        self.settled()
        self.rescan_on()
        self.host.trivy_rc = 1
        for _ in range(monitor.UNJUDGED_RUNS + 1):
            self.later(5)
            self.once()
        self.assertEqual(self.subjects(), ["GMshield images.vulnerable: unjudged"])
        self.later(24 * 60)
        self.once()
        self.assertEqual(self.subjects(), ["GMshield images.vulnerable: unjudged"] * 2)
        self.assertIn("note: still open", FakeSMTP.sent[1][1].get_content())

    def test_a_rescan_state_of_unexpected_shape_is_reset(self):
        self.settled()
        self.rescan_on()
        path = self.home / "state" / "monitor" / "state.json"
        for bad in ("text", {"pass": []}, {"images": {"redis": "x"}}, {"pass": {"images": None}},
                    {"images": {"redis": {"id": "x", "findings": [{"id": 1}]}}}, {"queue": "redis"},
                    {"report": {"started": "x"}}, {"told": [1]}):
            with self.subTest(bad=bad):
                state = json.loads(path.read_text())
                state["rescan"] = bad
                path.write_text(json.dumps(state))
                self.later(5)
                lines = self.once()
                self.assertIn("images.state_reset", [l["event"] for l in lines])
                self.assertFalse([l for l in lines if l["event"] == "monitor.failed"])
                self.assertIsInstance(json.loads(path.read_text())["rescan"], dict)

    def test_trivy_findings_are_the_fixable_critical_and_high_ones_in_plain_characters(self):
        report = {"Results": [
            {"Vulnerabilities": [vuln("CVE-2026-1", "a", "1", "2", "HIGH"), vuln("CVE-2026-2", "b", "1", "", "CRITICAL"),
                                 vuln("CVE-2026-3", "c", "1", "2", "LOW"), vuln("GHSA-xxxx-yyyy", "d e", "1", "2, 3",
                                                                                 "CRITICAL")]},
            {"Vulnerabilities": None}, {}]}
        self.assertEqual(monitor.trivy_findings(report), [
            {"id": "GHSA-xxxx-yyyy", "pkg": "unknown", "installed": "1", "fixed": "2,3", "severity": "CRITICAL"},
            {"id": "CVE-2026-1", "pkg": "a", "installed": "1", "fixed": "2", "severity": "HIGH"}])
        self.assertEqual(monitor.trivy_findings({}), [])


def backups_option(cmd: list[str], flag: str) -> list[str]:
    return [cmd[i + 1] for i, a in enumerate(cmd[:-1]) if a == flag]


if __name__ == "__main__":
    unittest.main()
