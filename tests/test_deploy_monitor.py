"""Tests for deploy/install-monitor.sh (Story 10.7).

The system tools (id, systemctl, docker) are PATH stubs that log their arguments; every file the script writes lives
under a temporary GMSHIELD_ROOT. Run: python3 -m unittest tests.test_deploy_monitor -v
"""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from gmshield_ci import monitor

from tests.test_deploy_backups import STUB      # id, systemctl and docker stubs that log their arguments

REPO = Path(__file__).resolve().parent.parent
INSTALL = REPO / "deploy" / "install-monitor.sh"
ZAP = "ghcr.io/zaproxy/zaproxy:2.17.0@sha256:" + "a" * 64


class InstallMonitorTest(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root, self.bin, self.log = base / "root", base / "bin", base / "calls.log"
        self.bin.mkdir()
        for tool in ("id", "systemctl", "docker"):
            (self.bin / tool).write_text(STUB)
            (self.bin / tool).chmod(0o755)
        self.log.touch()
        runner = self.root / "home/roberto/gmshield-ci/runner"
        (runner / "gmshield_ci").mkdir(parents=True)
        (runner / "gmshield_ci/monitor.py").touch()
        (runner / "tools.toml").write_text(f'[images]\npostgres = "postgres:18"\nzap      = "{ZAP}"\n')
        self.units = self.root / "etc/systemd/system"

    def run_script(self, *args, **env):
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "GMSHIELD_ROOT": str(self.root), "STUB_LOG": str(self.log),
             "LC_ALL": "C", **env}
        return subprocess.run(["bash", str(INSTALL), *args], capture_output=True, text=True, env=e, timeout=60)

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def test_it_writes_a_oneshot_service_as_roberto_in_ci_slice_that_waits_for_the_encrypted_volume(self):
        r = self.run_script()

        self.assertEqual(r.returncode, 0, r.stderr)
        service = (self.units / "gmshield-monitor.service").read_text()
        self.assertIn("RequiresMountsFor=/srv/gmshield /home/roberto/gmshield-ci", service)
        self.assertNotIn("Requires=docker.service", service)    # a Docker that is down is reported, not waited for
        self.assertIn("User=roberto", service)
        self.assertIn("Slice=ci.slice", service)
        self.assertIn("Type=oneshot", service)
        self.assertEqual([l for l in service.splitlines() if l.startswith("ExecStart=")],
                         ["ExecStart=/usr/bin/python3 -m gmshield_ci monitor --once"])
        self.assertNotIn("PAUSED", service)
        self.assertIn("systemctl enable --now gmshield-monitor.timer", self.calls())
        self.assertIn(f"docker image inspect {ZAP}", self.calls())
        self.assertNotIn(f"docker pull -q {ZAP}", self.calls())
        self.assertIn("backup.env is missing", r.stdout)

    def test_the_timer_runs_every_5_minutes_and_2_minutes_after_boot(self):
        self.assertEqual(self.run_script().returncode, 0)

        timer = (self.units / "gmshield-monitor.timer").read_text()
        self.assertIn("OnBootSec=2min", timer)
        self.assertIn("OnCalendar=*-*-* *:00/5:00", timer)
        self.assertIn("WantedBy=timers.target", timer)

    def test_the_hard_time_limit_is_below_5_minutes_and_above_the_runs_own(self):
        self.assertEqual(self.run_script().returncode, 0)
        service = (self.units / "gmshield-monitor.service").read_text()
        limit = int(re.search(r"^TimeoutStartSec=(\d+)$", service, re.M).group(1))

        self.assertLess(limit, monitor.TIMER_SECONDS)
        self.assertGreater(limit, monitor.HARD_LIMIT)
        self.assertLess(monitor.CHECKS_BUDGET, monitor.MAIL_BUDGET)
        self.assertLess(monitor.MAIL_BUDGET, monitor.HARD_LIMIT)
        # The longest check family started at the budget still ends in time: the containers (docker inspect, then two
        # probes, each timing out and followed by its docker rm -f), every certificate, or the backend's log.
        containers = monitor.INSPECT_TIMEOUT + 2 * (monitor.PROBE_TIMEOUT + monitor.PROBE_RM_TIMEOUT)
        longest = max(containers, monitor.MAX_CERTS * monitor.OPENSSL_TIMEOUT, monitor.LOGS_TIMEOUT)
        self.assertLess(monitor.CHECKS_BUDGET + longest, monitor.HARD_LIMIT)
        # The log is the last check with no start limit of its own: started at the budget and read to its limit, the
        # mails of what it found (the at-once events) still go in that run. After it come the reboot flag (a file
        # read) and the rescan: its docker inspect, and an image scan only when the run is RESCAN_START_BY seconds old
        # at most, so that a save and a scan both timing out still end before the mails' budget.
        self.assertEqual(monitor.CODES[-3:], ("security.events", "reboot.required", "images.vulnerable"))
        self.assertLess(monitor.CHECKS_BUDGET + monitor.LOGS_TIMEOUT, monitor.MAIL_BUDGET)
        self.assertLess(monitor.CHECKS_BUDGET + monitor.INSPECT_TIMEOUT, monitor.MAIL_BUDGET)
        self.assertLess(monitor.RESCAN_START_BY + monitor.SAVE_TIMEOUT + monitor.TRIVY_TIMEOUT
                        + monitor.PROBE_RM_TIMEOUT, monitor.MAIL_BUDGET)

    def test_it_pulls_the_pinned_zap_image_when_missing_and_is_quiet_about_present_secrets(self):
        secrets = self.root / "home/roberto/gmshield-ci/secrets"
        secrets.mkdir(parents=True)
        (secrets / "backup.env").touch()

        r = self.run_script(STUB_IMAGE_MISSING="1")

        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"docker pull -q {ZAP}", self.calls())
        self.assertNotIn("backup.env is missing", r.stdout)

    def test_it_refuses_without_sudo_or_a_runner_without_the_monitor(self):
        self.assertNotEqual(self.run_script(STUB_UID="1000").returncode, 0)
        self.assertNotEqual(self.run_script("--bogus").returncode, 0)
        (self.root / "home/roberto/gmshield-ci/runner/gmshield_ci/monitor.py").unlink()
        r = self.run_script()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no monitor.py", r.stderr)
        self.assertFalse(self.units.exists())

    def test_remove_takes_the_units_away_and_keeps_the_state(self):
        self.assertEqual(self.run_script().returncode, 0)

        r = self.run_script("--remove")

        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.units / "gmshield-monitor.service").exists())
        self.assertFalse((self.units / "gmshield-monitor.timer").exists())
        self.assertIn("systemctl disable --now gmshield-monitor.timer", self.calls())
        self.assertFalse([c for c in self.calls() if " rm " in f" {c} "])


if __name__ == "__main__":
    unittest.main()
