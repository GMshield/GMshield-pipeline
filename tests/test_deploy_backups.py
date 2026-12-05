"""Tests for deploy/install-backups.sh and deploy/backup-secrets.sh (Story 10.6 part B).

The system tools (id, systemctl, docker) are PATH stubs that log their arguments; every file install-backups.sh
writes lives under a temporary GMSHIELD_ROOT, and backup-secrets.sh writes under a temporary GMSHIELD_HOME.
Run: python3 -m unittest tests.test_deploy_backups -v
"""
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
INSTALL = REPO / "deploy" / "install-backups.sh"
SECRETS = REPO / "deploy" / "backup-secrets.sh"
RESTIC = "restic/restic:0.20.0@sha256:" + "a" * 64
STUB = """#!/bin/sh
echo "$(basename "$0") $*" >> "$STUB_LOG"
case "$(basename "$0") $1" in
  "id -u") echo "${STUB_UID:-0}" ;;
  "docker image") exit "${STUB_IMAGE_MISSING:-0}" ;;
esac
exit 0
"""
ENDPOINT = "https://" + "c" * 32 + ".r2.cloudflarestorage.com"
KEY_ID = "d" * 32
SECRET = "f" * 64


class InstallBackupsTest(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root, self.bin, self.log = base / "root", base / "bin", base / "calls.log"
        self.bin.mkdir()
        for tool in ("id", "systemctl", "docker"):
            (self.bin / tool).write_text(STUB)
            (self.bin / tool).chmod(0o755)
        self.log.touch()
        (self.root / "usr/share/zoneinfo/America").mkdir(parents=True)
        (self.root / "usr/share/zoneinfo/America/Sao_Paulo").touch()
        runner = self.root / "home/roberto/gmshield-ci/runner"
        (runner / "gmshield_ci").mkdir(parents=True)
        (runner / "gmshield_ci/backups.py").touch()
        (runner / "tools.toml").write_text(f'[images]\npostgres = "postgres:18"\nrestic = "{RESTIC}"\n')
        self.units = self.root / "etc/systemd/system"

    def run_script(self, *args, **env):
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "GMSHIELD_ROOT": str(self.root), "STUB_LOG": str(self.log),
             "LC_ALL": "C", **env}
        return subprocess.run(["bash", str(INSTALL), *args], capture_output=True, text=True, env=e, timeout=60)

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def test_it_writes_a_oneshot_service_that_waits_for_the_encrypted_volume_and_a_persistent_timer(self):
        r = self.run_script()

        self.assertEqual(r.returncode, 0, r.stderr)
        service = (self.units / "gmshield-backup.service").read_text()
        self.assertIn("RequiresMountsFor=/srv/gmshield /home/roberto/gmshield-ci /home/roberto/.config/gmshield "
                      "/home/roberto/stack", service)
        self.assertIn("Requires=docker.service", service)
        self.assertIn("User=roberto", service)
        self.assertIn("Slice=ci.slice", service)
        self.assertIn("Type=oneshot", service)
        execs = [l for l in service.splitlines() if l.startswith("ExecStart=")]
        self.assertEqual(execs, ["ExecStart=/usr/bin/python3 -m gmshield_ci backup",
                                 "ExecStart=/usr/bin/python3 -m gmshield_ci restore-test"])
        self.assertIn("SuccessExitStatus=3", service)
        timer = (self.units / "gmshield-backup.timer").read_text()
        self.assertIn("OnCalendar=*-*-* 03:30:00 America/Sao_Paulo", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("systemctl enable --now gmshield-backup.timer", self.calls())
        self.assertIn(f"docker image inspect {RESTIC}", self.calls())
        self.assertNotIn(f"docker pull -q {RESTIC}", self.calls())
        self.assertIn("backup.env is missing", r.stdout)

    def test_it_pulls_the_pinned_restic_image_when_missing_and_is_quiet_about_present_secrets(self):
        secrets = self.root / "home/roberto/gmshield-ci/secrets"
        secrets.mkdir(parents=True)
        (secrets / "backup.env").touch()

        r = self.run_script(STUB_IMAGE_MISSING="1")

        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"docker pull -q {RESTIC}", self.calls())
        self.assertNotIn("backup.env is missing", r.stdout)

    def test_it_refuses_without_sudo_a_bad_time_or_a_runner_without_backups(self):
        self.assertNotEqual(self.run_script(STUB_UID="1000").returncode, 0)
        self.assertNotEqual(self.run_script(BACKUP_TIME="3h").returncode, 0)
        (self.root / "home/roberto/gmshield-ci/runner/gmshield_ci/backups.py").unlink()
        r = self.run_script()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no backups.py", r.stderr)
        self.assertFalse(self.units.exists())

    def test_remove_takes_the_units_away_and_keeps_the_repository(self):
        self.assertEqual(self.run_script().returncode, 0)

        r = self.run_script("--remove")

        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.units / "gmshield-backup.service").exists())
        self.assertFalse((self.units / "gmshield-backup.timer").exists())
        self.assertIn("systemctl disable --now gmshield-backup.timer", self.calls())
        self.assertFalse([c for c in self.calls() if "volume rm" in c])


    def test_the_service_timeout_is_above_every_steps_timeout_added_up(self):
        import re
        from gmshield_ci import backups
        self.assertEqual(self.run_script().returncode, 0)
        service = (self.units / "gmshield-backup.service").read_text()
        hours = int(re.search(r"^TimeoutStartSec=(\d+)h$", service, re.M).group(1))
        self.assertGreater(hours * 3600, backups.BACKUP_MAX_SECONDS + backups.RESTORE_TEST_MAX_SECONDS)
        startup = re.search(r"^startup = (\d+)", (REPO / "tools.toml").read_text(), re.M).group(1)
        self.assertEqual(int(startup), backups.STARTUP_ASSUMED)


class BackupSecretsTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.home / "secrets" / "backup.env"

    def run_script(self, answers: str, *args):
        e = {"PATH": "/usr/bin:/bin", "GMSHIELD_HOME": str(self.home), "LC_ALL": "C"}
        return subprocess.run(["bash", str(SECRETS), *args], input=answers, capture_output=True, text=True, env=e,
                              timeout=60)

    def values(self) -> dict[str, str]:
        return dict(l.split("=", 1) for l in self.file.read_text().splitlines())

    def test_a_first_run_generates_the_password_writes_the_answers_mode_600_and_prints_names_only(self):
        if os.geteuid() == 0:
            self.skipTest("the script refuses root")
        r = self.run_script(f"{ENDPOINT}\ngm-backups\n{KEY_ID}\n{SECRET}\ndalton@example.test\n", "--offsite")

        self.assertEqual(r.returncode, 0, r.stderr)
        v = self.values()
        self.assertRegex(v["GMSHIELD_BACKUP_PASSWORD"], r"^[0-9a-f]{64}$")
        self.assertEqual(v["GMSHIELD_BACKUP_OFFSITE_REPOSITORY"], f"s3:{ENDPOINT}/gm-backups/gmshield")
        self.assertEqual(v["GMSHIELD_BACKUP_OFFSITE_ACCESS_KEY_ID"], KEY_ID)
        self.assertEqual(v["GMSHIELD_BACKUP_OFFSITE_SECRET_ACCESS_KEY"], SECRET)
        self.assertEqual(v["GMSHIELD_BACKUP_ALERT_TO"], "dalton@example.test")
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.file.parent.stat().st_mode), 0o700)
        for secret in (v["GMSHIELD_BACKUP_PASSWORD"], KEY_ID, SECRET):
            self.assertNotIn(secret, r.stdout + r.stderr)

    def test_a_rerun_keeps_everything_and_offsite_replaces_the_r2_values_but_never_the_password(self):
        if os.geteuid() == 0:
            self.skipTest("the script refuses root")
        self.assertEqual(self.run_script(f"{ENDPOINT}\ngm-backups\n{KEY_ID}\n{SECRET}\nd@example.test\n",
                                         "--offsite").returncode, 0)
        first = self.values()

        r = self.run_script("")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.values(), first)

        r = self.run_script(f"{ENDPOINT}\nother-bucket\n{'1' * 32}\n{'e' * 64}\n", "--offsite")
        self.assertEqual(r.returncode, 0, r.stderr)
        after = self.values()
        self.assertEqual(after["GMSHIELD_BACKUP_PASSWORD"], first["GMSHIELD_BACKUP_PASSWORD"])
        self.assertEqual(after["GMSHIELD_BACKUP_OFFSITE_REPOSITORY"], f"s3:{ENDPOINT}/other-bucket/gmshield")
        self.assertEqual(after["GMSHIELD_BACKUP_OFFSITE_SECRET_ACCESS_KEY"], "e" * 64)
        self.assertEqual(after["GMSHIELD_BACKUP_ALERT_TO"], "d@example.test")
        self.assertEqual(len(self.file.read_text().splitlines()), 5)

    def test_without_offsite_a_first_run_asks_only_the_alert_address_and_keeps_the_backups_local(self):
        if os.geteuid() == 0:
            self.skipTest("the script refuses root")
        r = self.run_script("dalton@example.test\n")

        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(set(self.values()), {"GMSHIELD_BACKUP_PASSWORD", "GMSHIELD_BACKUP_ALERT_TO"})
        self.assertIn("off-site copy: not set", r.stdout)
        self.assertIn("DONE", r.stdout)

        r = self.run_script(f"{ENDPOINT}\ngm-backups\n{KEY_ID}\n{SECRET}\n", "--offsite")   # the bucket, later
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.values()["GMSHIELD_BACKUP_OFFSITE_REPOSITORY"], f"s3:{ENDPOINT}/gm-backups/gmshield")
        self.assertEqual(self.values()["GMSHIELD_BACKUP_ALERT_TO"], "dalton@example.test")

    def test_an_invalid_alert_address_fails_and_writes_no_address(self):
        if os.geteuid() == 0:
            self.skipTest("the script refuses root")
        r = self.run_script("not-an-address\n")

        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("DONE", r.stdout)
        self.assertNotIn("GMSHIELD_BACKUP_ALERT_TO", self.file.read_text())

    def test_an_invalid_answer_fails_and_writes_nothing_for_it(self):
        if os.geteuid() == 0:
            self.skipTest("the script refuses root")
        r = self.run_script(f"http://plain.example\ngm-backups\n{KEY_ID}\n{SECRET}\nd@example.test\n", "--offsite")

        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not valid", r.stderr)
        self.assertNotIn("GMSHIELD_BACKUP_OFFSITE_REPOSITORY", self.file.read_text())


if __name__ == "__main__":
    unittest.main()
