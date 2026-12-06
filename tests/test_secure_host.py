"""Tests for deploy/secure-host.sh against a fake server (tests/fixtures/secure-host/stub.py).

The system tools are PATH stubs that log their arguments and keep a small state; every file the script
touches lives under a temporary GMSHIELD_ROOT, laid out as roberto-server was on 2026-12-05: a main
sshd_config that includes the drop-ins first and then says `X11Forwarding yes`, cloud-init's drop-in that
allows passwords, one authorized key, roberto in lxd, kdump-tools and apport enabled and running, a crash
kernel loaded, crashkernel= added by the package's grub.d file, apport's core pattern. The stub's sshd
reads those files the way sshd does, and its update-grub sources the grub.d files with sh, so the
drop-ins the script writes are the ones under test. The SSH drop-in was also read by the real sshd
(OpenSSH 10) in a throwaway container on 2026-12-05. Run: python3 -m unittest tests.test_secure_host -v
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import parallel

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "deploy" / "secure-host.sh"
STUB = Path(__file__).resolve().parent / "fixtures" / "secure-host" / "stub.py"
TOOLS = ["id", "getent", "sshd", "ssh", "systemctl", "gpasswd", "kexec", "update-grub", "sysctl"]
STEPS, REMOVE_STEPS = 6, 6
DROPIN = "etc/ssh/sshd_config.d/00-gmshield.conf"
CLOUD_INIT = "etc/ssh/sshd_config.d/50-cloud-init.conf"
KEYS = "home/roberto/.ssh/authorized_keys"
GRUB_DROPIN = "etc/default/grub.d/zz-gmshield-no-crashkernel.cfg"
GRUB_CFG = "boot/grub/grub.cfg"
SYSCTL_FILE = "etc/sysctl.d/99-gmshield-no-core-dumps.conf"
CRASH_LOADED = "sys/kernel/kexec_crash_loaded"
STATE_DIR = "var/lib/gmshield/secure-host"
KDUMP, APPORT, SSH, SSH_SOCKET = "kdump-tools.service", "apport.service", "ssh.service", "ssh.socket"
CRASHKERNEL = "crashkernel=2G-4G:320M,4G-32G:512M,32G-64G:1024M,64G-128G:2048M,128G-:4096M"
APPORT_PATTERN = "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E"
A_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEexampleEXAMPLEexampleEXAMPLEexample0000 dalton@workstation\n"
# What the drop-in sets, as the script must write it and as `sshd -T` shows it.
SSH_LINES = ["PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no", "X11Forwarding no",
             "AllowUsers roberto", "MaxAuthTries 3"]
SSH_VALUES = {"passwordauthentication": "no", "kbdinteractiveauthentication": "no", "permitrootlogin": "no",
              "x11forwarding": "no", "maxauthtries": "3", "pubkeyauthentication": "yes", "allowusers": ["roberto"]}
MUTATING = {"systemctl": ("enable", "disable", "start", "stop", "reload", "restart", "mask", "daemon-reload", "reboot"),
            "sysctl": ("-p", "-w", "--system"), "gpasswd": None, "kexec": None, "update-grub": None}


class Server:
    """One fake roberto-server: a root folder, the stubs on a PATH, their state and their log."""

    def __init__(self, base: Path, of: "Server | None" = None):
        self.base = base
        self.root, self.bin = base / "root", base / "bin"
        self.state, self.log = base / "state.json", base / "calls.log"
        if of is not None:                             # a copy of a server as it is: no file holds its own path
            shutil.copytree(of.base, base, symlinks=True)
            return
        self.bin.mkdir(parents=True)
        for tool in TOOLS:
            (self.bin / tool).symlink_to(STUB)
        self.write("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\n"
                   "UsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_* COLORTERM NO_COLOR\n"
                   "Subsystem\tsftp\t/usr/lib/openssh/sftp-server\n")
        self.write(CLOUD_INIT, "PasswordAuthentication yes\n", 0o600)
        self.write(KEYS, A_KEY, 0o600)
        self.write("etc/default/grub", 'GRUB_DEFAULT=0\nGRUB_TIMEOUT=0\nGRUB_CMDLINE_LINUX_DEFAULT=""\nGRUB_CMDLINE_LINUX=""\n')
        self.write("etc/default/grub.d/kdump-tools.cfg",
                   f'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT {CRASHKERNEL}"\n')
        self.write("etc/sysctl.d/99-ai-server.conf", "vm.swappiness=10\n")
        self.write(CRASH_LOADED, "1\n")
        self.write("sys/kernel/kexec_crash_size", "536870912\n")
        self.write("proc/cmdline", f"BOOT_IMAGE=/vmlinuz-7.3.0-11-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro {CRASHKERNEL}\n")
        self.write("var/crash/kexec_cmd", "/sbin/kexec -p --initrd=/var/lib/kdump/initrd.img /var/lib/kdump/vmlinuz\n")
        self.state.write_text(json.dumps({
            "user": True, "home": "/home/roberto", "group_exists": True,
            "groups": ["adm", "docker", "lxd", "ollama", "roberto", "sudo"],
            "units": {KDUMP: {"enabled": True, "active": "active"}, APPORT: {"enabled": True, "active": "active"},
                      SSH: {"enabled": False, "active": "active"}},          # started by ssh.socket
            "sysctl": {"kernel.core_pattern": APPORT_PATTERN, "fs.suid_dumpable": "2", "kernel.core_pipe_limit": "10",
                       "vm.swappiness": "10"},
            "reserved": True, "sshd_loaded": {}}))
        self.log.touch()
        (self.root / "var/lib/gmshield").mkdir(parents=True)       # the other deploy scripts keep their state there
        self.tool("update-grub")                       # the boot configuration as the packages wrote it
        self.tool("systemctl", "reload", SSH)          # the running sshd has read the files above
        self.log.write_text("")

    def write(self, path: str, text: str, mode: int = 0o644) -> None:
        f = self.root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        f.chmod(mode)

    def read(self, path: str) -> str:
        return (self.root / path).read_text()

    def env(self, **more) -> dict:
        return {"PATH": f"{self.bin}:/usr/bin:/bin", "GMSHIELD_ROOT": str(self.root), "STUB_STATE": str(self.state),
                "STUB_LOG": str(self.log), "LC_ALL": "C", **more}

    def tool(self, *args) -> str:
        """One call of a stub, as root; its output."""
        return subprocess.run(list(args), capture_output=True, text=True, env=self.env(), check=True).stdout

    def run(self, *args, **env):
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=self.env(**env), timeout=120)

    def st(self) -> dict:
        return json.loads(self.state.read_text())

    def edit(self, change) -> None:
        st = self.st()
        change(st)
        self.state.write_text(json.dumps(st))

    def snapshot(self) -> dict:
        files = {str(f.relative_to(self.root)): f"{f.stat().st_mode & 0o777:o} {hashlib.sha256(f.read_bytes()).hexdigest()}"
                 for f in sorted(self.root.rglob("*")) if f.is_file()}
        folders = sorted(str(f.relative_to(self.root)) for f in self.root.rglob("*") if f.is_dir())
        return {"files": files, "folders": folders, "state": self.st()}

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def mutating_calls(self) -> list[str]:
        out = []
        for call in self.calls():
            tool, *args = call.split()
            verbs = MUTATING.get(tool, ())
            if verbs is None or any(a in verbs for a in args):
                out.append(call)
        return out

    def sshd_t(self) -> dict:
        """What `sshd -T` shows for the files as they are: {keyword: value}, allowusers as a list."""
        out: dict = {"allowusers": []}
        for line in self.tool("sshd", "-T").splitlines():
            key, _, value = line.partition(" ")
            key = key.lower()                          # OpenSSH 10 prints PasswordAuthentication
            if key == "allowusers":
                out["allowusers"].append(value)
            else:
                out[key] = value
        return out


class SecureHostTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.s = Server(Path(self.tmp.name) / "server")

    def tearDown(self):
        self.tmp.cleanup()

    def apply_ok(self, server=None, **env):
        res = (server or self.s).run("apply", **env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def clean_run(self) -> dict:
        """The snapshot of a second server after one apply that nothing interrupted."""
        twin = Server(Path(self.tmp.name) / "twin")
        self.apply_ok(twin)
        return twin.snapshot()

    def assert_untouched(self, before: dict, res, step: int = 0) -> None:
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn(f"FAILED at step {step}", res.stderr)
        self.assertEqual(self.s.snapshot(), before)
        self.assertEqual(self.s.mutating_calls(), [])

    # ---------- the fake server is the one the report describes ----------
    def test_before_apply_the_server_accepts_passwords_and_x11_and_dumps_to_var_crash(self):
        shown = self.s.sshd_t()
        self.assertEqual(shown["passwordauthentication"], "yes")       # cloud-init's drop-in
        self.assertEqual(shown["x11forwarding"], "yes")                # the main file
        self.assertEqual(shown["permitrootlogin"], "prohibit-password")
        self.assertIn("PasswordAuthentication yes\n", self.s.tool("sshd", "-T"))   # as OpenSSH 10 spells it
        self.assertEqual(shown["allowusers"], [])
        self.assertEqual(self.s.st()["sshd_loaded"]["passwordauthentication"], "yes")
        self.assertIn(CRASHKERNEL, self.s.read(GRUB_CFG))
        res = self.s.run("status")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.count("[  --]"), STEPS)

    # ---------- plan and refusals ----------
    def test_plan_without_root_changes_nothing_and_says_what_needs_root(self):
        before = self.s.snapshot()
        res = self.s.run("plan", STUB_UID="1000")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("nothing is changed", res.stdout)
        self.assertIn("not root: sshd's values (sshd -T) and the next boot's command line need root", res.stdout)
        self.assertNotIn("apply would refuse", res.stdout)
        self.assertEqual(res.stdout.count("[  --]"), STEPS)
        self.assertEqual(self.s.snapshot(), before)
        self.assertEqual(self.s.mutating_calls(), [])

    def test_plan_as_root_changes_nothing(self):
        before = self.s.snapshot()
        res = self.s.run("plan")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("not root", res.stdout)
        self.assertNotIn("apply would refuse", res.stdout)
        self.assertEqual(res.stdout.count("[  --]"), STEPS)
        self.assertIn("In /var/crash", res.stdout)
        self.assertEqual(self.s.snapshot(), before)
        self.assertEqual(self.s.mutating_calls(), [])

    def test_plan_after_apply_without_root_shows_what_it_can_read(self):
        self.apply_ok()
        (self.s.root / GRUB_CFG).chmod(0)                      # on the server root alone reads it (mode 600)
        res = self.s.run("plan", STUB_UID="1000")              # sshd -T needs root
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[  --] 1 SSH", res.stdout)
        if os.geteuid() != 0:
            self.assertIn("[  --] 4 Take crashkernel=", res.stdout)
        for n in (2, 3, 5, 6):
            self.assertIn(f"[done] {n} ", res.stdout)

    def test_apply_refuses_without_an_authorized_key(self):
        keys = self.s.root / KEYS
        for text in ("", "\n\n", "# ssh-ed25519 AAAAC3Nza old key, commented out\n", "not a key at all\n",
                     # it signs in, and runs that command only: no session to work in
                     'command="/usr/bin/rrsync /srv/backup",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample backup\n', None):
            if text is None:
                keys.unlink()                                  # no file
            else:
                keys.write_text(text)
            before = self.s.snapshot()
            res = self.s.run("apply")
            self.assert_untouched(before, res)
            self.assertIn("refused: roberto has no authorized key (/home/roberto/.ssh/authorized_keys", res.stderr)
            self.assertIn("nobody could sign in", res.stderr)
            self.assertIn("apply would refuse: roberto has no authorized key", self.s.run("plan").stdout)
        shutil.rmtree(keys.parent)                             # no .ssh folder either
        self.assert_untouched(self.s.snapshot(), self.s.run("apply"))

    def test_a_key_with_options_or_of_another_type_counts(self):
        for line in ('no-agent-forwarding,from="192.168.15.*" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample me\n',
                     "# a comment first\n\necdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYexample me\n",
                     "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29texample me\n"):
            self.s.write(KEYS, line, 0o600)
            self.assertNotIn("apply would refuse", self.s.run("plan").stdout, line)

    def test_apply_refuses_when_sshd_reads_its_keys_from_another_file(self):
        self.s.write("etc/ssh/sshd_config.d/10-keys.conf", "AuthorizedKeysFile /etc/ssh/keys/%u\n")
        before = self.s.snapshot()
        res = self.s.run("apply")
        self.assert_untouched(before, res)
        self.assertIn("refused: sshd reads the keys from '/etc/ssh/keys/%u' (AuthorizedKeysFile)", res.stderr)
        self.assertNotIn("apply would refuse", self.s.run("plan", STUB_UID="1000").stdout)   # sshd -T needs root
        self.s.write("etc/ssh/sshd_config.d/10-keys.conf", "AuthorizedKeysFile /etc/ssh/keys/%u %h/.ssh/authorized_keys\n")
        self.assertNotIn("apply would refuse", self.s.run("plan").stdout)

    def test_apply_refuses_when_the_user_does_not_exist(self):
        self.s.edit(lambda st: st.update({"user": False}))
        before = self.s.snapshot()
        res = self.s.run("apply")
        self.assert_untouched(before, res)
        self.assertIn("refused: there is no user roberto on this machine", res.stderr)

    def test_apply_refuses_when_a_tool_is_missing(self):
        tools = Path(self.tmp.name) / "tools"                  # only the stubs and what the preconditions call
        tools.mkdir()
        for name in ("bash", "grep", "cut", "tr", "sed", "awk", "cat", "python3"):     # python3 runs the stubs
            (tools / name).symlink_to(shutil.which(name))
        (self.s.bin / "update-grub").unlink()
        (self.s.bin / "kexec").unlink()
        before = self.s.snapshot()
        res = self.s.run("apply", PATH=f"{self.s.bin}:{tools}")
        self.assert_untouched(before, res)
        self.assertIn("refused: missing tool: update-grub", res.stderr)
        self.assertIn("refused: missing tool: kexec (a crash kernel is loaded", res.stderr)

    def test_apply_refuses_a_machine_that_does_not_boot_through_grub(self):
        (self.s.root / GRUB_CFG).unlink()
        before = self.s.snapshot()
        res = self.s.run("apply")
        self.assert_untouched(before, res)
        self.assertIn("refused: there is no /boot/grub/grub.cfg", res.stderr)

    def test_apply_and_remove_refuse_without_root(self):
        before = self.s.snapshot()
        for cmd in ("apply", "remove"):
            res = self.s.run(cmd, STUB_UID="1000")
            self.assertEqual(res.returncode, 1)
            self.assertIn("not root", res.stderr)
        self.assertEqual(self.s.snapshot(), before)
        self.assertEqual(self.s.mutating_calls(), [])

    def test_usage(self):
        self.assertEqual(self.s.run().returncode, 2)
        self.assertEqual(self.s.run("apply", "--now").returncode, 2)
        self.assertEqual(self.s.run("undo").returncode, 2)

    # ---------- first apply ----------
    def test_first_apply_does_every_step(self):
        res = self.apply_ok()
        st = self.s.st()
        # SSH: the drop-in, read before cloud-init's, decides every value, and the running sshd has loaded it
        dropin = self.s.root / DROPIN
        self.assertEqual([x for x in dropin.read_text().splitlines() if not x.startswith("#")], SSH_LINES)
        self.assertEqual(dropin.stat().st_mode & 0o777, 0o644)
        self.assertLess(dropin.name, Path(CLOUD_INIT).name)
        self.assertEqual(self.s.read(CLOUD_INIT), "PasswordAuthentication yes\n")          # nobody else's file changed
        self.assertIn("X11Forwarding yes", self.s.read("etc/ssh/sshd_config"))
        for shown in (self.s.sshd_t(), st["sshd_loaded"]):
            self.assertEqual({k: shown[k] for k in SSH_VALUES}, SSH_VALUES)
            self.assertEqual(shown["allowtcpforwarding"], "yes")                           # the tunnels still work
        self.assertEqual([c for c in self.s.calls() if c.startswith("systemctl") and SSH in c],
                         [f"systemctl is-active {SSH}", f"systemctl reload {SSH}"])        # reloaded once, never restarted
        # and the running sshd was asked, after the reload, by a client that sends no key and tries no password
        calls = self.s.calls()
        asked = [n for n, c in enumerate(calls) if c.startswith("ssh ")]
        self.assertGreater(asked[0], calls.index(f"systemctl reload {SSH}"))
        for word in ("BatchMode=yes", "PreferredAuthentications=none", "PubkeyAuthentication=no", "roberto@127.0.0.1"):
            self.assertIn(word, calls[asked[0]].split())
        # the group: lxd alone
        self.assertEqual(st["groups"], ["adm", "docker", "ollama", "roberto", "sudo"])
        # the kernel's dump: both the unit and the loaded crash kernel, and the next boot reserves nothing
        self.assertEqual(st["units"][KDUMP], {"enabled": False, "active": "inactive"})
        self.assertEqual(self.s.read(CRASH_LOADED), "0\n")
        self.assertNotIn("crashkernel", self.s.read(GRUB_CFG))
        self.assertEqual(self.s.read(GRUB_CFG).count("root=/dev/mapper/ubuntu--vg-ubuntu--lv ro\n"), 1)
        self.assertIn(CRASHKERNEL, self.s.read("etc/default/grub.d/kdump-tools.cfg"))      # the package's file is as it was
        # a process's dump: apport off, and the kernel discards what any process, a container's included, dumps
        self.assertEqual(st["units"][APPORT], {"enabled": False, "active": "inactive"})
        self.assertEqual(st["sysctl"]["kernel.core_pattern"], "|/bin/false")
        self.assertEqual(st["sysctl"]["fs.suid_dumpable"], "0")
        self.assertEqual([x for x in self.s.read(SYSCTL_FILE).splitlines() if not x.startswith("#")],
                         ["kernel.core_pattern=|/bin/false", "fs.suid_dumpable=0"])
        self.assertEqual(st["sysctl"]["vm.swappiness"], "10")
        # what remove will read
        self.assertEqual(self.s.read(f"{STATE_DIR}/{KDUMP}.before"), "enabled active\n")
        self.assertEqual(self.s.read(f"{STATE_DIR}/{APPORT}.before"), "enabled active\n")
        self.assertEqual(self.s.read(f"{STATE_DIR}/core-settings.before"),
                         f"kernel.core_pattern={APPORT_PATTERN}\nfs.suid_dumpable=2\n")     # not what stopping apport left
        self.assertEqual(self.s.read(f"{STATE_DIR}/ssh-dropin.loaded"), dropin.read_text())
        self.assertEqual(sorted(p.name for p in (self.s.root / STATE_DIR).iterdir()),
                         [f"{APPORT}.before", "boot.changed", "core-settings.before", "group-lxd.removed",
                          f"{KDUMP}.before", "ssh-dropin.loaded"])
        # what it says
        self.assertEqual(res.stdout.count("already done"), 0)
        self.assertIn("DONE", res.stdout)
        self.assertIn("The 512 MB reserved for the crash kernel return at the next reboot", res.stdout)
        self.assertIn("open a second one", res.stdout)
        # The commands it names run from any folder (it is run from the home folder): this script's own paths.
        self.assertIn(f"or sudo bash {SCRIPT} remove (everything apply changed). "
                      f"Then: bash {REPO / 'tests' / 'stack_check.sh'}\n", res.stdout)
        self.assertNotIn("bash deploy/", res.stdout)
        self.assertNotIn("bash tests/", res.stdout)
        self.assertIn("In /var/crash", res.stdout)
        status = self.s.run("status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertEqual(status.stdout.count("[done]"), STEPS)

    def test_apply_never_reboots_restarts_or_deletes_a_dump(self):
        self.s.write("var/crash/_usr_bin_python3.1000.crash", "a report\n", 0o640)
        self.apply_ok()
        self.assertEqual(self.s.run("remove").returncode, 0)
        self.assertLessEqual({c.split()[0] for c in self.s.calls()}, set(TOOLS))
        for call in self.s.calls():
            self.assertNotRegex(call, r"\b(reboot|restart|poweroff|kexec -e|isolate|purge|remove)\b")
        self.assertEqual(sorted(p.name for p in (self.s.root / "var/crash").iterdir()),
                         ["_usr_bin_python3.1000.crash", "kexec_cmd"])
        # Nor does the script hold a command that would: none of these words stands where a command does.
        never = r"(reboot|shutdown|poweroff|halt|docker|dockerd|ufw|iptables|nft|apt|apt-get|dpkg|snap)"
        text = SCRIPT.read_text()
        self.assertIsNone(re.search(rf"(?m)(^|[;&|(]|\b(then|do|else|sudo))[ \t]*{never}\b(?!=)", text))
        self.assertIsNone(re.search(r"systemctl +(reboot|restart|poweroff|halt|kexec|isolate)", text))
        self.assertIsNone(re.search(r"(?m)^[^#\n]*\brm\b[^\n]*CRASH_DIR", text))

    def test_rerun_changes_nothing(self):
        self.apply_ok()
        self.s.log.write_text("")
        before = self.s.snapshot()
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), STEPS)
        self.assertEqual(self.s.snapshot(), before)
        self.assertEqual(self.s.mutating_calls(), [])

    def test_an_sshd_that_prints_its_values_in_lower_case_is_read_the_same(self):
        """OpenSSH before 10 printed `passwordauthentication no`; 10.5 prints `PasswordAuthentication no`."""
        self.apply_ok(STUB_SSHD_LOWER="1")
        self.assertEqual(self.s.run("status", STUB_SSHD_LOWER="1").stdout.count("[done]"), STEPS)
        self.assertEqual(self.s.run("status").stdout.count("[done]"), STEPS)
        self.s.write("etc/ssh/sshd_config.d/00-first.conf", "PasswordAuthentication yes\n")
        for env in ({}, {"STUB_SSHD_LOWER": "1"}):
            self.assertIn("[  --] 1 SSH", self.s.run("status", **env).stdout)

    def test_with_sshd_not_running_nothing_is_reloaded(self):
        """At the console, no connection since boot: ssh.socket starts sshd, which then reads the files."""
        self.s.edit(lambda st: st["units"][SSH].update({"active": "inactive"}))
        self.apply_ok()
        self.assertNotIn(f"systemctl reload {SSH}", self.s.calls())
        self.assertEqual({k: self.s.sshd_t()[k] for k in SSH_VALUES}, SSH_VALUES)
        self.assertEqual(self.s.run("status").stdout.count("[done]"), STEPS)

    def test_sshd_started_by_its_socket_for_a_connection_is_asked_too(self):
        def waiting(st):
            st["units"][SSH]["active"] = "inactive"
            st["units"][SSH_SOCKET] = {"enabled": True, "active": "active"}
        self.s.edit(waiting)
        self.apply_ok()
        self.assertNotIn(f"systemctl reload {SSH}", self.s.calls())
        self.assertEqual({k: self.s.st()["sshd_loaded"][k] for k in SSH_VALUES}, SSH_VALUES)   # read when it started
        self.s.edit(waiting)                                   # idle again: silence is now an answer that is missing
        self.assertIn("[  --] 1 SSH", self.s.run("status", STUB_SSH_SILENT="1").stdout)

    def test_other_kernel_options_stay_on_the_next_boots_command_line(self):
        self.s.write("etc/default/grub", 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\nGRUB_CMDLINE_LINUX="crashkernel=256M console=ttyS0"\n')
        self.s.write("etc/default/grub.d/zz-last.cfg", 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT panic=10"\n')
        self.s.tool("update-grub")
        self.assertEqual(self.s.read(GRUB_CFG).count("crashkernel="), 3)
        self.apply_ok()
        cfg = self.s.read(GRUB_CFG)
        self.assertNotIn("crashkernel", cfg)
        self.assertIn(" ro console=ttyS0 quiet splash panic=10\n", cfg)
        self.assertIn(" ro recovery nomodeset console=ttyS0\n", cfg)

    def test_a_stop_that_leaves_the_crash_kernel_loaded_is_followed_by_an_unload(self):
        self.apply_ok(STUB_KDUMP_STOP_LEAVES="1")
        self.assertIn("kexec -p -u", self.s.calls())
        self.assertEqual(self.s.read(CRASH_LOADED), "0\n")

    def test_a_crash_kernel_without_its_unit_running_is_unloaded(self):
        self.s.edit(lambda st: st["units"][KDUMP].update({"enabled": False, "active": "inactive"}))
        self.assertIn("[  --] 3 Disable and stop", self.s.run("plan").stdout)
        self.apply_ok(STUB_KEXEC_LOCKDOWN="1")                 # a locked-down kernel takes the file-based call only
        self.assertEqual([c for c in self.s.calls() if c.startswith("kexec")], ["kexec -p -u", "kexec -s -p -u"])
        self.assertEqual(self.s.read(CRASH_LOADED), "0\n")

    def test_a_machine_without_the_two_packages_and_without_the_group_has_less_to_do(self):
        def bare(st):
            st["units"] = {SSH: st["units"][SSH]}
            st["groups"].remove("lxd")
            st["sysctl"].update({"kernel.core_pattern": "core", "fs.suid_dumpable": "0"})
        self.s.edit(bare)
        self.s.write(CRASH_LOADED, "0\n")
        (self.s.bin / "kexec").unlink()                        # kexec-tools comes with kdump-tools
        before = self.s.snapshot()
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), 3)  # the group, kdump, apport
        self.assertEqual([c for c in self.s.mutating_calls() if c.startswith(("systemctl", "gpasswd"))],
                         [f"systemctl reload {SSH}"])
        self.assertEqual(self.s.st()["sysctl"]["kernel.core_pattern"], "|/bin/false")
        self.assertEqual(self.s.run("status").stdout.count("[done]"), STEPS)
        self.assertEqual(self.s.run("remove").returncode, 0)
        self.assertEqual(self.s.snapshot(), before)

    # ---------- no lockout ----------
    def refused_ssh(self, res, before: dict) -> None:
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("FAILED at step 1", res.stderr)
        self.assertIn("sshd was not reloaded", res.stderr)
        self.assertIn("00-gmshield.conf is back as it was", res.stderr)
        self.assertNotIn(f"systemctl reload {SSH}", self.s.calls())
        self.assertEqual(self.s.mutating_calls(), [])          # and no later step ran
        self.assertEqual(self.s.snapshot(), before)            # the drop-in and the running sshd as they were, no state left
        self.assertIn("[  --] 1 SSH", self.s.run("status").stdout)

    def test_a_configuration_sshd_refuses_is_never_loaded(self):
        before = self.s.snapshot()
        res = self.s.run("apply", STUB_SSHD_REJECTS="maxauthtries")
        self.refused_ssh(res, before)
        self.assertIn("Bad configuration option: MaxAuthTries", res.stderr)        # sshd's own message
        self.assertIn("sshd -t refuses the configuration", res.stderr)
        self.assertFalse((self.s.root / DROPIN).exists())
        self.apply_ok()                                        # the cause gone: a rerun does everything
        self.assertEqual(self.s.snapshot(), self.clean_run())

    def test_a_drop_in_that_was_there_before_is_put_back_as_it_was(self):
        self.s.write(DROPIN, "# an older version of this file\nPermitRootLogin no\n", 0o600)
        self.s.tool("systemctl", "reload", SSH)
        self.s.log.write_text("")
        before = self.s.snapshot()
        res = self.s.run("apply", STUB_SSHD_REJECTS="maxauthtries")
        self.refused_ssh(res, before)
        self.assertEqual(self.s.read(DROPIN), "# an older version of this file\nPermitRootLogin no\n")
        self.assertEqual((self.s.root / DROPIN).stat().st_mode & 0o777, 0o600)
        self.apply_ok()                                        # and replaced once sshd accepts the new one
        self.assertEqual({k: self.s.st()["sshd_loaded"][k] for k in SSH_VALUES}, SSH_VALUES)

    def test_when_another_file_wins_the_drop_in_is_put_back_and_nothing_is_loaded(self):
        cases = (("etc/ssh/sshd_config.d/00-first.conf", "PasswordAuthentication yes\n",
                  "passwordauthentication no (sshd -T shows: passwordauthentication yes)"),
                 ("etc/ssh/sshd_config.d/00-first.conf", "PermitRootLogin yes\nX11Forwarding yes\n",
                  "x11forwarding no (sshd -T shows: x11forwarding yes)"),
                 ("etc/ssh/sshd_config.d/00-first.conf", "PubkeyAuthentication no\n",          # the key would stop working
                  "pubkeyauthentication yes (sshd -T shows: pubkeyauthentication no)"),
                 ("etc/ssh/sshd_config.d/60-more.conf", "AllowUsers alice\n",                 # AllowUsers adds up
                  "allowusers roberto alone (sshd -T shows: allowusers roberto alice)"))
        for path, text, said in cases:
            self.s.write(path, text)
            self.s.tool("systemctl", "reload", SSH)            # the running sshd had read that file
            self.s.log.write_text("")
            before = self.s.snapshot()
            res = self.s.run("apply")
            self.refused_ssh(res, before)
            self.assertIn(said, res.stderr)
            self.assertIn("another file decides these values", res.stderr)
            (self.s.root / path).unlink()
        self.s.tool("systemctl", "reload", SSH)
        self.s.log.write_text("")
        self.apply_ok()

    def test_a_match_block_counts_as_another_file_deciding(self):
        """`sshd -T` applies no Match block, and a Match block overrides the drop-in wherever its file sorts."""
        for path, text in (("etc/ssh/sshd_config.d/90-lan.conf", "Match Address 192.168.15.0/24\n    PasswordAuthentication yes\n"),
                           ("etc/ssh/sshd_config", self.s.read("etc/ssh/sshd_config") + "match User alice\nX11Forwarding yes\n")):
            kept = self.s.read(path) if (self.s.root / path).exists() else None
            self.s.write(path, text)
            self.assertEqual(self.s.sshd_t()["passwordauthentication"], "yes")     # sshd -T: cloud-init's, not the block's
            self.s.log.write_text("")
            before = self.s.snapshot()
            res = self.s.run("apply")
            self.refused_ssh(res, before)
            self.assertIn(f"no Match block (/{path}: {text.splitlines()[-2].strip()})", res.stderr)
            self.assertIn("another file decides these values", res.stderr)
            if kept is None:
                (self.s.root / path).unlink()
            else:
                self.s.write(path, kept)
        self.apply_ok()
        self.s.write("etc/ssh/sshd_config.d/90-lan.conf", "Match Address 192.168.15.0/24\nPasswordAuthentication yes\n")
        self.assertIn("[  --] 1 SSH", self.s.run("status").stdout)                 # added later: not done any more

    def test_another_file_that_allows_the_same_user_again_is_not_another_user(self):
        self.s.write("etc/ssh/sshd_config.d/60-more.conf", "AllowUsers roberto\n")
        self.apply_ok()
        self.assertEqual(self.s.tool("sshd", "-T").count("AllowUsers roberto\n"), 2)       # listed twice, one user
        self.assertEqual(self.s.run("status").stdout.count("[done]"), STEPS)

    def test_values_that_cannot_be_read_are_not_loaded(self):
        before = self.s.snapshot()
        res = self.s.run("apply", STUB_FAIL="sshd:-T")         # sshd -t accepts the files
        self.refused_ssh(res, before)
        self.assertIn("sshd -t", self.s.calls())
        self.assertIn("sshd -T cannot be read", res.stderr)

    def test_a_running_sshd_that_does_not_offer_the_key_alone_gets_its_files_back(self):
        """The reload returned, yet the daemon still takes a password, or does not answer: asked as a client asks."""
        before = self.s.snapshot()
        for env, said in (({"STUB_SSH_OFFERS": "publickey,password"}, "the running sshd offers: publickey,password (expected publickey alone)"),
                          ({"STUB_SSH_SILENT": "1"}, "the running sshd does not answer a client on 127.0.0.1:22")):
            self.s.log.write_text("")
            res = self.s.run("apply", **env)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("FAILED at step 1", res.stderr)
            self.assertIn(said, res.stderr)
            self.assertIn("00-gmshield.conf is back as it was", res.stderr)
            self.assertIn("sshd was reloaded again", res.stderr)
            self.assertEqual(self.s.mutating_calls(), [f"systemctl reload {SSH}"] * 2)     # with the drop-in, then without
            self.assertEqual(self.s.snapshot(), before)        # the running sshd has its old files again, no state left
        self.apply_ok()
        for env in ({"STUB_SSH_OFFERS": "publickey,hostbased"}, {"STUB_SSH_SILENT": "1"}):
            self.assertIn("[  --] 1 SSH", self.s.run("status", **env).stdout)      # asked at every check

    def test_an_unchecked_drop_in_left_by_a_killed_run_goes_when_the_next_run_stops(self):
        """Killed between writing the drop-in and its checks: the file is there, with the note that there was none."""
        before = self.s.snapshot()

        def killed():
            self.s.write(DROPIN, "PasswordAuthentication no\nAllowUsers nobody\n")
            self.s.write(f"{STATE_DIR}/ssh-dropin.none", "")
            self.s.log.write_text("")
        killed()
        res = self.s.run("apply", STUB_SSHD_REJECTS="maxauthtries")
        self.refused_ssh(res, before)                          # no drop-in, no state folder
        killed()
        (self.s.root / KEYS).unlink()                          # refused before the first step
        res = self.s.run("apply")
        self.assertIn("FAILED at step 0", res.stderr)
        self.assertFalse((self.s.root / DROPIN).exists())
        self.assertFalse((self.s.root / STATE_DIR).exists())

    def test_a_signal_during_the_ssh_step_puts_the_drop_in_back(self):
        before = self.s.snapshot()
        for name, code in (("INT", 130), ("TERM", 143), ("HUP", 129)):
            res = self.s.run("apply", STUB_SIGNAL=f"sshd:-t:{name}")       # the drop-in is written, nothing checked yet
            self.assertEqual(res.returncode, code, name + res.stdout + res.stderr)
            self.assertIn("FAILED at step 1", res.stderr)
            self.assertIn("00-gmshield.conf is back as it was", res.stderr)
            self.assertEqual(self.s.snapshot(), before, name)
            self.assertEqual(self.s.mutating_calls(), [], name)

    def test_a_main_file_that_does_not_include_the_drop_ins_first_is_another_file_winning(self):
        main = self.s.read("etc/ssh/sshd_config")
        self.s.write("etc/ssh/sshd_config", "PasswordAuthentication yes\n" + main)
        self.s.tool("systemctl", "reload", SSH)
        self.s.log.write_text("")
        before = self.s.snapshot()
        res = self.s.run("apply")
        self.refused_ssh(res, before)
        self.assertIn("passwordauthentication no (sshd -T shows: passwordauthentication yes)", res.stderr)

    def test_a_reload_that_fails_puts_the_drop_in_back(self):
        before = self.s.snapshot()
        res = self.s.run("apply", STUB_FAIL="systemctl:reload")
        self.assertEqual(res.returncode, 1)
        self.assertIn("FAILED at step 1", res.stderr)
        self.assertIn("ssh.service did not reload", res.stderr)
        self.assertEqual(self.s.snapshot(), before)
        self.apply_ok()
        self.assertEqual(self.s.snapshot(), self.clean_run())

    def test_a_drop_in_sshd_never_loaded_does_not_count_as_done(self):
        """A run that died between writing the file and the reload: the running sshd still takes passwords."""
        self.apply_ok()
        twin = self.s.snapshot()
        (self.s.root / STATE_DIR / "ssh-dropin.loaded").unlink()
        self.s.tool("sshd", "-T")
        self.assertIn("[  --] 1 SSH", self.s.run("status").stdout)
        self.s.log.write_text("")
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), STEPS - 1)
        self.assertIn(f"systemctl reload {SSH}", self.s.calls())
        self.assertEqual(self.s.snapshot(), twin)

    # ---------- a run that fails halfway ----------
    def test_a_run_that_fails_at_any_step_resumes_and_ends_like_a_clean_run(self):
        clean = self.clean_run()
        for n, (fail, step) in enumerate((("gpasswd", 2), ("systemctl:disable", 3), ("systemctl:stop", 3), ("kexec", 3),
                                          ("update-grub", 4), ("sysctl:-p", 6))):
            server = Server(Path(self.tmp.name) / f"server-{n}")
            leaves = {"STUB_KDUMP_STOP_LEAVES": "1"} if fail == "kexec" else {}
            res = server.run("apply", STUB_FAIL=fail, **leaves)
            self.assertNotEqual(res.returncode, 0, fail)
            self.assertIn(f"FAILED at step {step}", res.stderr, fail)
            self.assertEqual({k: server.st()["sshd_loaded"][k] for k in SSH_VALUES}, SSH_VALUES)   # step 1 stays done
            res = self.apply_ok(server, **leaves)
            # Step 6 had written its file, and the two values were already the kernel's: step 5 set the
            # pattern, apport's stop the other.
            self.assertEqual(res.stdout.count("already done"), STEPS if fail == "sysctl:-p" else step - 1, fail)
            self.assertEqual(server.snapshot(), clean, fail)
            self.assertEqual(server.run("status").stdout.count("[done]"), STEPS)

    def test_apport_stopped_and_the_core_step_failed_leaves_no_core_file_pattern(self):
        """Stopping apport sets the pattern to `core` (a file where the process runs): its own step replaces it."""
        self.s.tool("systemctl", "stop", APPORT)
        self.assertEqual(self.s.st()["sysctl"]["kernel.core_pattern"], "core")     # what the stop alone leaves
        self.s.tool("systemctl", "start", APPORT)
        self.s.log.write_text("")
        res = self.s.run("apply", STUB_FAIL="sysctl:-p")
        self.assertEqual(res.returncode, 23)
        self.assertIn("FAILED at step 6", res.stderr)
        self.assertEqual(self.s.st()["sysctl"]["kernel.core_pattern"], "|/bin/false")
        calls = self.s.calls()
        self.assertEqual(calls.index("sysctl -w kernel.core_pattern=|/bin/false"), calls.index(f"systemctl stop {APPORT}") + 1)
        self.assertIn("kernel.core_pattern: |/bin/false\n", self.s.run("status").stdout)
        self.apply_ok()
        self.assertEqual(self.s.st()["sysctl"]["kernel.core_pattern"], "|/bin/false")
        self.assertEqual(self.s.read(f"{STATE_DIR}/core-settings.before"),
                         f"kernel.core_pattern={APPORT_PATTERN}\nfs.suid_dumpable=2\n")

    def test_core_settings_that_cannot_be_read_are_not_recorded_and_apport_keeps_running(self):
        res = self.s.run("apply", STUB_FAIL="sysctl:-n")
        self.assertEqual(res.returncode, 23)
        self.assertIn("FAILED at step 5", res.stderr)
        self.assertFalse((self.s.root / STATE_DIR / "core-settings.before").exists())
        self.assertEqual(self.s.st()["units"][APPORT], {"enabled": True, "active": "active"})

    def test_a_step_that_ran_and_whose_check_still_fails_stops_the_run(self):
        """A file read after this script's puts crashkernel= back: update-grub succeeds, the command line has it."""
        self.s.write("etc/default/grub.d/zzz-later.cfg", 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT crashkernel=512M"\n')
        res = self.s.run("apply")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("update-grub", self.s.calls())
        self.assertIn("the step ran but its check still fails", res.stderr)
        self.assertIn("FAILED at step 4", res.stderr)
        self.assertNotIn("DONE", res.stdout)
        self.assertNotIn("5/6", res.stdout)                    # no later step ran

    def test_a_setting_or_a_unit_changed_back_by_hand_is_not_done_and_a_rerun_repairs_it(self):
        self.apply_ok()
        clean = self.s.snapshot()
        self.s.tool("systemctl", "enable", APPORT)
        self.s.tool("systemctl", "start", APPORT)              # apport's own pattern again
        self.s.tool("systemctl", "start", KDUMP)               # the crash kernel loaded again
        self.s.tool("gpasswd", "-a", "roberto", "lxd")
        out = self.s.run("status").stdout
        for n in (2, 3, 5, 6):
            self.assertIn(f"[  --] {n} ", out)
        self.apply_ok()
        self.assertEqual(self.s.snapshot(), clean)

    # ---------- /var/crash ----------
    def test_dumps_already_there_are_listed_and_left(self):
        self.s.write("var/crash/_usr_bin_python3.1000.crash", "a report\n", 0o640)
        self.s.write("var/crash/202612041228/dump.202612041228", "a kernel dump\n", 0o600)
        self.s.write("var/crash/kdump_lock", "", 0o644)
        for cmd in ("plan", "status", "apply", "status", "remove"):
            res = self.s.run(cmd)
            self.assertEqual(res.returncode, 0, res.stderr)
            if cmd != "remove":
                listing = res.stdout.split("In /var/crash")[1]
                self.assertIn("this script deletes nothing", listing)
                self.assertEqual([x.strip() for x in listing.splitlines()[1:3]], ["202612041228", "_usr_bin_python3.1000.crash"])
                self.assertNotIn("kexec_cmd", listing)
                self.assertNotIn("kdump_lock", listing)
            self.assertEqual(self.s.read("var/crash/_usr_bin_python3.1000.crash"), "a report\n")
            self.assertEqual(self.s.read("var/crash/202612041228/dump.202612041228"), "a kernel dump\n")

    def test_an_empty_var_crash_reads_none(self):
        for cmd in ("plan", "status", "apply"):
            self.assertRegex(self.s.run(cmd).stdout, r"In /var/crash[^\n]*\n  none\n")

    # ---------- remove ----------
    def test_remove_puts_back_what_apply_changed(self):
        before = self.s.snapshot()
        self.apply_ok()
        self.s.log.write_text("")
        res = self.s.run("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("already done"), 0)
        self.assertEqual(self.s.snapshot(), before)            # every file, folder, group, unit and kernel setting
        st = self.s.st()
        self.assertEqual(st["sshd_loaded"]["passwordauthentication"], "yes")       # sshd reloaded without the drop-in
        self.assertEqual(st["sysctl"]["kernel.core_pattern"], APPORT_PATTERN)
        self.assertIn(CRASHKERNEL, self.s.read(GRUB_CFG))
        self.assertEqual(self.s.read(CRASH_LOADED), "1\n")
        self.assertIn(f"systemctl reload {SSH}", self.s.calls())
        self.assertEqual(self.s.run("status").stdout.count("[  --]"), STEPS)

    def nothing_to_remove(self):
        self.s.log.write_text("")
        before = self.s.snapshot()
        res = self.s.run("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("already done"), REMOVE_STEPS)
        self.assertEqual(self.s.snapshot(), before)
        self.assertEqual(self.s.mutating_calls(), [])

    def test_remove_twice_changes_nothing(self):
        self.apply_ok()
        self.assertEqual(self.s.run("remove").returncode, 0)
        self.nothing_to_remove()

    def test_remove_where_apply_never_ran_changes_nothing(self):
        self.nothing_to_remove()

    def test_remove_puts_back_only_what_apply_changed(self):
        """roberto was not in lxd, apport was already disabled and stopped: remove leaves both that way."""
        def already(st):
            st["groups"].remove("lxd")
            st["units"][APPORT] = {"enabled": False, "active": "inactive"}
            st["sysctl"].update({"kernel.core_pattern": "core", "fs.suid_dumpable": "0", "kernel.core_pipe_limit": "0"})
        self.s.edit(already)
        before = self.s.snapshot()
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), 2)
        self.s.log.write_text("")
        self.assertEqual(self.s.run("remove").returncode, 0)
        self.assertEqual(self.s.snapshot(), before)
        calls = self.s.mutating_calls()
        self.assertNotIn("gpasswd -a roberto lxd", calls)
        self.assertEqual([c for c in calls if APPORT in c], [])
        self.assertIn(f"systemctl enable {KDUMP}", calls)

    def test_a_unit_that_was_enabled_but_not_running_is_enabled_again_and_not_started(self):
        self.s.edit(lambda st: st["units"][APPORT].update({"active": "inactive"}))
        self.apply_ok()
        self.assertEqual(self.s.read(f"{STATE_DIR}/{APPORT}.before"), "enabled inactive\n")
        self.s.log.write_text("")
        self.assertEqual(self.s.run("remove").returncode, 0)
        self.assertEqual(self.s.st()["units"][APPORT], {"enabled": True, "active": "inactive"})
        self.assertNotIn(f"systemctl start {APPORT}", self.s.calls())

    def test_remove_after_an_apply_that_stopped_halfway(self):
        before = self.s.snapshot()
        res = self.s.run("apply", STUB_FAIL="update-grub")
        self.assertEqual(res.returncode, 23)
        res = self.s.run("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("already done"), 2)  # the core settings and apport were never touched
        self.assertEqual(self.s.snapshot(), before)

    def test_remove_after_a_reboot_says_that_no_crash_kernel_can_load_yet(self):
        self.apply_ok()
        self.s.edit(lambda st: st.update({"reserved": False}))                 # booted without crashkernel=
        self.s.write("sys/kernel/kexec_crash_size", "0\n")
        self.assertNotIn("reserved for the crash kernel", self.apply_ok().stdout)
        res = self.s.run("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("no crash kernel is loaded", res.stdout)
        self.assertEqual(self.s.st()["units"][KDUMP], {"enabled": True, "active": "active"})
        self.assertIn(CRASHKERNEL, self.s.read(GRUB_CFG))      # back at the reboot after this one

    def test_remove_does_not_reload_a_configuration_sshd_refuses(self):
        self.apply_ok()
        self.s.write("etc/ssh/sshd_config.d/70-broken.conf", "NoSuchOption yes\n")
        self.s.log.write_text("")
        res = self.s.run("remove")
        self.assertEqual(res.returncode, 1)
        self.assertIn("FAILED at step 1", res.stderr)
        self.assertNotIn(f"systemctl reload {SSH}", self.s.calls())
        self.assertEqual(self.s.mutating_calls(), [])          # and no later step ran
        self.assertEqual({k: self.s.st()["sshd_loaded"][k] for k in SSH_VALUES}, SSH_VALUES)   # still what it had loaded
        (self.s.root / "etc/ssh/sshd_config.d/70-broken.conf").unlink()
        self.assertEqual(self.s.run("remove").returncode, 0)   # resumes at the same step
        self.assertEqual(self.s.st()["sshd_loaded"]["passwordauthentication"], "yes")
        self.assertFalse((self.s.root / STATE_DIR).exists())

    def test_a_remove_that_fails_at_any_step_has_put_ssh_back_first_and_resumes(self):
        before = self.s.snapshot()
        self.apply_ok()
        for n, (fail, step) in enumerate((("sysctl:-p", 2), ("systemctl:enable", 3), ("update-grub", 4),
                                          (f"systemctl:{KDUMP}", 5), ("gpasswd", 6))):
            server = Server(Path(self.tmp.name) / f"copy-{n}", of=self.s)
            res = server.run("remove", STUB_FAIL=fail)
            self.assertNotEqual(res.returncode, 0, fail)
            self.assertIn(f"FAILED at step {step}", res.stderr, fail)
            self.assertFalse((server.root / DROPIN).exists(), fail)                # the way back in came first
            self.assertEqual(server.st()["sshd_loaded"]["passwordauthentication"], "yes", fail)
            res = server.run("remove")
            self.assertEqual(res.returncode, 0, fail + res.stdout + res.stderr)
            self.assertEqual(res.stdout.count("already done"), step - 1, fail)
            self.assertEqual(server.snapshot(), before, fail)

    def test_remove_goes_on_when_a_unit_does_not_start_or_the_group_is_gone(self):
        self.apply_ok()
        server = Server(Path(self.tmp.name) / "no-start", of=self.s)
        res = server.run("remove", STUB_FAIL="systemctl:start")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for unit in (APPORT, KDUMP):
            self.assertIn(f"{unit} did not start: systemctl status {unit}", res.stdout)
            self.assertEqual(server.st()["units"][unit], {"enabled": True, "active": "inactive"})
        self.assertFalse((server.root / STATE_DIR).exists())
        self.s.edit(lambda st: st.update({"group_exists": False}))             # the lxd stub's package was removed
        self.s.log.write_text("")
        res = self.s.run("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("there is no lxd group any more: nothing to put back", res.stdout)
        self.assertEqual([c for c in self.s.calls() if c.startswith("gpasswd")], [])
        self.assertFalse((self.s.root / STATE_DIR).exists())

    def test_apply_after_remove_is_a_first_apply_again(self):
        self.apply_ok()
        first = self.s.snapshot()
        self.assertEqual(self.s.run("remove").returncode, 0)
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), 0)
        self.assertEqual(self.s.snapshot(), first)

    # ---------- status ----------
    def test_status_reports_every_step_and_what_it_read(self):
        self.apply_ok()
        res = self.s.run("status")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.count("[done]"), STEPS)
        for line in ("  passwordauthentication no", "  kbdinteractiveauthentication no", "  permitrootlogin no",
                     "  x11forwarding no", "  allowusers roberto", "  maxauthtries 3", "  pubkeyauthentication yes",
                     "Groups of roberto: adm docker ollama roberto sudo", "kdump-tools.service: disabled, inactive",
                     "apport.service: disabled, inactive", "Crash kernel: not loaded",
                     "Memory reserved for a crash kernel since the last boot: 512 MB",
                     "This boot's command line: has crashkernel= (until the next reboot)",
                     "The next boot's command line: no crashkernel=", "kernel.core_pattern: |/bin/false", "fs.suid_dumpable: 0"):
            self.assertIn(line + "\n", res.stdout)
        (self.s.root / GRUB_CFG).rename(self.s.root / (GRUB_CFG + ".away"))
        res = self.s.run("status")
        self.assertIn("The next boot's command line: cannot read /boot/grub/grub.cfg\n", res.stdout)
        self.assertNotIn("The next boot's command line: no crashkernel=", res.stdout)
        (self.s.root / (GRUB_CFG + ".away")).rename(self.s.root / GRUB_CFG)
        res = self.s.run("status", STUB_UID="1000")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("not root: sshd's values", res.stdout)
        self.assertNotIn("sshd would use", res.stdout)
        self.assertNotIn("The next boot's command line", res.stdout)
        self.assertIn("kernel.core_pattern: |/bin/false", res.stdout)


def load_tests(loader, tests, pattern):
    """Side by side: each test has its own folder and spends its time in child processes."""
    return parallel.Suite(tests)


if __name__ == "__main__":
    unittest.main()
