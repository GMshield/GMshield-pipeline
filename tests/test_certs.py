"""Tests for deploy/certs.sh with the real openssl in a temporary GMSHIELD_HOME.

Run: python3 -m unittest tests.test_certs -v
"""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "deploy" / "certs.sh"
SERVERS = ("postgres", "redis", "qdrant")
APPS = ("backend",)                 # a leaf named gmshield-<app>, its key readable by the container's user
CLIENTS = ("worker", "frontend")
STDIN_OK = {"GMSHIELD_CERTS_PASTE_FROM_STDIN": "1"}   # the tests' paste comes from a pipe, not a terminal


def openssl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True, text=True)


class CertsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "gmshield-ci"
        self.ca, self.certs = self.home / "ca", self.home / "certs"

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args):
        env = {**os.environ, "GMSHIELD_HOME": str(self.home), "LC_ALL": "C"}
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=120)

    def issue(self, *extra):
        res = self.run_script("issue", *extra)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def digests(self) -> dict:
        return {str(f.relative_to(self.home)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in sorted(self.home.rglob("*")) if f.is_file()}

    def mode(self, p: Path) -> int:
        return p.stat().st_mode & 0o777

    def tree(self) -> dict:
        """Every folder and file under the home, with its mode and, for a file, its digest."""
        files = self.digests()
        return {name: (self.mode(self.home / name), files.get(name))
                for name in sorted(str(f.relative_to(self.home)) for f in self.home.rglob("*"))}

    def pending(self, code: int) -> list[str]:
        """The lines of `pending`, which must leave the home as it found it."""
        before = self.tree()
        res = self.run_script("pending")
        self.assertEqual(res.returncode, code, res.stdout + res.stderr)
        self.assertEqual(self.tree(), before)
        return res.stdout.splitlines()

    def named_by(self, lines: list[str]) -> set:
        """The files the lines of `pending` name, relative to the home."""
        files = set()
        for line in lines:
            first, _, second = line.split(": ")[-1].removeprefix("would write ").partition(" and ")
            first = Path(first).relative_to(self.home)
            files.add(str(first))
            if second:
                files.add(str(first.with_name(second)))
        return files

    def test_issue_creates_the_authority_and_one_folder_per_service(self):
        self.issue()
        self.assertEqual(self.mode(self.ca), 0o700)
        self.assertEqual(self.mode(self.ca / "ca.key"), 0o600)
        for svc in SERVERS:
            d = self.certs / svc
            self.assertEqual(sorted(f.name for f in d.iterdir()), ["ca.crt", "tls.crt", "tls.key"])
            self.assertEqual(self.mode(d / "tls.key"), 0o600)
            self.assertEqual(self.mode(d / "tls.crt"), 0o644)
            self.assertEqual(self.mode(d / "ca.crt"), 0o644)
            # the chain and the host name verify; another name does not
            res = openssl("verify", "-CAfile", str(self.ca / "ca.crt"), "-verify_hostname", svc, str(d / "tls.crt"))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            res = openssl("verify", "-CAfile", str(self.ca / "ca.crt"), "-verify_hostname", "elsewhere", str(d / "tls.crt"))
            self.assertNotEqual(res.returncode, 0)
            days = openssl("x509", "-in", str(d / "tls.crt"), "-noout", "-checkend", str(364 * 86400))
            self.assertEqual(days.returncode, 0)
            days = openssl("x509", "-in", str(d / "tls.crt"), "-noout", "-checkend", str(366 * 86400))
            self.assertNotEqual(days.returncode, 0)                       # valid 365 days
        for svc in APPS:
            d = self.certs / svc
            self.assertEqual(sorted(f.name for f in d.iterdir()), ["ca.crt", "tls.crt", "tls.key"])
            # uid 10001 reads the key as it is mounted; on the host the folder above is roberto's alone
            self.assertEqual(self.mode(d / "tls.key"), 0o644)
            self.assertEqual(self.mode(self.certs), 0o700)
            for name, verifies in ((f"gmshield-{svc}", True), (svc, False), ("localhost", False)):
                res = openssl("verify", "-CAfile", str(self.ca / "ca.crt"), "-verify_hostname", name, str(d / "tls.crt"))
                self.assertEqual(res.returncode == 0, verifies, name + res.stdout + res.stderr)
            usage = openssl("x509", "-in", str(d / "tls.crt"), "-noout", "-ext", "extendedKeyUsage").stdout
            self.assertIn("TLS Web Server Authentication", usage)
            self.assertNotIn("Client", usage)
        for svc in CLIENTS:
            self.assertEqual(sorted(f.name for f in (self.certs / svc).iterdir()), ["ca.crt"])
            self.assertEqual(self.mode(self.certs / svc), 0o755)
        # the authority's key is in no service folder
        for f in self.certs.rglob("*"):
            if f.is_file():
                self.assertNotEqual(f.read_bytes(), (self.ca / "ca.key").read_bytes())
        self.assertNotIn("PRIVATE KEY", self.issue().stdout)

    def test_rerun_keeps_everything_and_says_already_done(self):
        self.issue()
        before = self.digests()
        res = self.issue()
        self.assertEqual(res.stdout.count("already done"), 1 + len(SERVERS) + len(APPS) + len(CLIENTS))
        self.assertEqual(self.digests(), before)

    def test_renew_replaces_the_leaves_only(self):
        self.issue()
        before = self.digests()
        self.issue("--renew")
        after = self.digests()
        self.assertEqual(after["ca/ca.key"], before["ca/ca.key"])
        self.assertEqual(after["ca/ca.crt"], before["ca/ca.crt"])
        for svc in SERVERS + APPS:
            self.assertNotEqual(after[f"certs/{svc}/tls.key"], before[f"certs/{svc}/tls.key"])
            self.assertNotEqual(after[f"certs/{svc}/tls.crt"], before[f"certs/{svc}/tls.crt"])
        for svc in CLIENTS:
            self.assertEqual(after[f"certs/{svc}/ca.crt"], before[f"certs/{svc}/ca.crt"])

    def test_a_missing_or_foreign_leaf_is_issued_again(self):
        self.issue()
        (self.certs / "redis" / "tls.key").unlink()
        res = self.issue()
        self.assertIn("issued", res.stdout)
        self.assertTrue((self.certs / "redis" / "tls.key").exists())

    def test_a_backend_folder_that_held_the_authority_alone_gets_its_leaf(self):
        # roberto-server before L9 part A: certs/backend/ with ca.crt only
        self.issue()
        for name in ("tls.crt", "tls.key"):
            (self.certs / "backend" / name).unlink()
        before = self.digests()
        res = self.issue()
        self.assertIn("named gmshield-backend", res.stdout)
        after = self.digests()
        self.assertEqual({k for k in after if k not in before}, {"certs/backend/tls.crt", "certs/backend/tls.key"})
        self.assertEqual({k: v for k, v in after.items() if k in before}, before)

    def test_a_backend_leaf_under_another_name_or_with_a_closed_key_is_put_right(self):
        self.issue()
        d = self.certs / "backend"
        (d / "tls.key").chmod(0o600)
        self.issue()
        self.assertEqual(self.mode(d / "tls.key"), 0o644)
        for name in ("tls.crt", "tls.key"):                                # a valid leaf of the authority, wrong name
            (d / name).write_bytes((self.certs / "redis" / name).read_bytes())
        self.assertIn("issued", self.issue().stdout)
        res = openssl("verify", "-CAfile", str(self.ca / "ca.crt"), "-verify_hostname", "gmshield-backend",
                      str(d / "tls.crt"))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_pending_on_an_empty_home_names_everything_and_creates_nothing(self):
        lines = self.pending(1)
        self.assertEqual(len(lines), 1 + 2 * len(SERVERS) + 2 * len(APPS) + len(CLIENTS))
        self.assertEqual(lines[0], f"would create the authority: {self.ca}/ca.key and ca.crt")
        self.assertFalse(self.home.exists())

    def test_pending_after_issue_says_nothing_is_pending(self):
        self.issue()
        (self.certs / "backend" / "tls.key").chmod(0o600)                  # a mode is not its business
        self.assertEqual(self.pending(0), ["nothing is pending: issue would change nothing"])

    def test_pending_names_exactly_what_issue_then_writes(self):
        def no_backend_leaf():             # roberto-server on 2026-12-05: the check itself issued these
            for name in ("backend/tls.crt", "backend/tls.key", "frontend/ca.crt"):
                (self.certs / name).unlink()

        def backend_leaf_under_another_name():
            for name in ("tls.crt", "tls.key"):
                (self.certs / "backend" / name).write_bytes((self.certs / "redis" / name).read_bytes())

        cases = {
            "no backend leaf, no frontend ca.crt": no_backend_leaf,
            "backend leaf under another name": backend_leaf_under_another_name,
            "a key is gone": lambda: (self.certs / "redis" / "tls.key").unlink(),
            "another authority's ca.crt": lambda: (self.certs / "worker" / "ca.crt").write_text("another\n"),
            "no service folder": lambda: shutil.rmtree(self.certs / "qdrant"),
        }
        self.issue()
        for name, breaks in cases.items():
            with self.subTest(name):
                breaks()
                before = self.digests()
                lines = self.pending(1)
                self.issue()
                after = self.digests()
                self.assertEqual({k for k, v in after.items() if before.get(k) != v}, self.named_by(lines), lines)
                self.assertEqual(self.pending(0), ["nothing is pending: issue would change nothing"])

    def test_pending_refuses_half_an_authority_as_issue_does(self):
        self.ca.mkdir(parents=True)
        (self.ca / "ca.crt").write_text("left over\n")
        before = self.tree()
        res = self.run_script("pending")
        self.assertEqual(res.returncode, 1)
        self.assertIn("half an authority", res.stderr)
        self.assertEqual(self.tree(), before)

    def test_check_is_quiet_when_every_certificate_is_far_from_expiry(self):
        self.issue()
        res = self.run_script("check")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("WARNING", res.stdout)
        self.assertIn("ok: 5 certificates", res.stdout)

    def test_check_warns_about_a_leaf_with_20_days_left_and_still_exits_0(self):
        self.issue()
        d = self.certs / "qdrant"
        work = Path(self.tmp.name)
        (work / "ext").write_text("subjectAltName=DNS:qdrant\n")
        res = openssl("req", "-new", "-key", str(d / "tls.key"), "-subj", "/CN=qdrant", "-out", str(work / "csr"))
        self.assertEqual(res.returncode, 0, res.stderr)
        res = openssl("x509", "-req", "-in", str(work / "csr"), "-CA", str(self.ca / "ca.crt"), "-CAkey",
                      str(self.ca / "ca.key"), "-set_serial", "7", "-days", "20", "-extfile", str(work / "ext"),
                      "-out", str(d / "tls.crt"))
        self.assertEqual(res.returncode, 0, res.stderr)
        res = self.run_script("check")
        self.assertEqual(res.returncode, 0)
        self.assertIn(f"WARNING: {d / 'tls.crt'} expires on", res.stdout)
        self.assertIn("issue --renew", res.stdout)
        self.assertEqual(res.stdout.count("WARNING"), 1)

    def test_check_without_certificates_warns_and_exits_0(self):
        res = self.run_script("check")
        self.assertEqual(res.returncode, 0)
        self.assertIn("WARNING: no certificates", res.stdout)

    def test_half_an_authority_is_refused(self):
        self.ca.mkdir(parents=True)
        (self.ca / "ca.crt").write_text("left over\n")
        res = self.run_script("issue")
        self.assertEqual(res.returncode, 1)
        self.assertIn("half an authority", res.stderr)

    def test_usage(self):
        for args in ([], ["renew"], ["issue", "--now"], ["check", "x"], ["pending", "--renew"],
                     ["authority-off", "x"], ["authority-on", "--renew"]):
            self.assertEqual(self.run_script(*args).returncode, 2, args)

    # ---------------------------------------------------------------- the key off the server (security report F10)

    def paste(self, command: str, text: str, tty_only: bool = False):
        """`authority-off` or `authority-on` with `text` pasted on standard input; nothing of it may be printed."""
        env = {**os.environ, "GMSHIELD_HOME": str(self.home), "LC_ALL": "C", **({} if tty_only else STDIN_OK)}
        res = subprocess.run(["bash", str(SCRIPT), command], input=text, capture_output=True, text=True, env=env,
                             timeout=60)
        for line in text.splitlines():
            if line.strip() and "-----" not in line:
                self.assertNotIn(line.strip(), res.stdout + res.stderr)
        return res

    def other_key(self) -> str:
        res = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def key_away(self) -> str:
        """Issues everything, then takes the key off with the right paste; answers the stored copy."""
        self.issue()
        stored = (self.ca / "ca.key").read_text()
        res = self.paste("authority-off", stored)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return stored

    def test_authority_off_with_the_stored_copy_removes_the_key_and_says_renewals_need_it_back(self):
        self.issue()
        stored = (self.ca / "ca.key").read_text()
        crt = (self.ca / "ca.crt").read_bytes()
        res = self.paste("authority-off", stored.replace("\n", "\r\n"))   # a copy with CRLF line ends: the same key
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse((self.ca / "ca.key").exists())
        self.assertEqual((self.ca / "ca.crt").read_bytes(), crt)
        self.assertIn("removed", res.stdout)
        self.assertIn("authority-on", res.stdout)
        self.assertNotIn("PRIVATE KEY", res.stdout + res.stderr)
        again = self.paste("authority-off", "")
        self.assertEqual(again.returncode, 0)
        self.assertIn("already done", again.stdout)

    def test_authority_off_refuses_another_key_or_part_of_it_and_keeps_the_key(self):
        self.issue()
        stored = (self.ca / "ca.key").read_text()
        lines = stored.splitlines()
        for name, paste in (("another key", self.other_key()),
                            ("a line missing", "\n".join(lines[:1] + lines[2:]) + "\n"),
                            ("nothing", ""), ("text", "not a key\n")):
            with self.subTest(name):
                before = self.tree()
                res = self.paste("authority-off", paste)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("the key stays on the server", res.stderr)
                self.assertEqual(self.tree(), before)
                self.assertEqual((self.ca / "ca.key").read_text(), stored)

    def test_a_renewal_or_a_missing_leaf_without_the_key_writes_nothing_and_names_authority_on(self):
        self.key_away()
        (self.certs / "redis" / "tls.key").unlink()
        for args in (("issue", "--renew"), ("issue",)):
            with self.subTest(args):
                before = self.tree()
                res = self.run_script(*args)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("authority-on", res.stderr)
                self.assertEqual(res.stdout, "")                     # stopped before its first step
                self.assertEqual(self.tree(), before)
                self.assertFalse((self.ca / "ca.key").exists())  # never a new authority
        lines = self.pending(1)
        self.assertIn(f"would issue the redis certificate: {self.certs}/redis/tls.crt and tls.key", lines)
        self.assertIn("authority-on", lines[-1])

    def test_with_the_key_away_and_nothing_to_sign_issue_pending_and_check_work_as_before(self):
        self.key_away()
        before = self.digests()
        res = self.issue()
        self.assertEqual(res.stdout.count("already done"), 1 + len(SERVERS) + len(APPS) + len(CLIENTS))
        self.assertNotIn("issued", res.stdout)
        self.assertEqual(self.digests(), before)
        self.assertEqual(self.pending(0), ["nothing is pending: issue would change nothing"])
        res = self.run_script("check")
        self.assertEqual(res.returncode, 0)
        self.assertIn("ok: 5 certificates", res.stdout)
        # a client's ca.crt needs no signature: written again with the key away
        (self.certs / "worker" / "ca.crt").unlink()
        self.issue()
        self.assertEqual((self.certs / "worker" / "ca.crt").read_bytes(), (self.ca / "ca.crt").read_bytes())

    def test_authority_off_refuses_a_paste_that_is_not_from_a_terminal(self):
        self.issue()
        before = self.tree()
        res = self.paste("authority-off", (self.ca / "ca.key").read_text(), tty_only=True)   # `< ca.key` proves nothing
        self.assertEqual(res.returncode, 1)
        self.assertIn("from a terminal only", res.stderr)
        self.assertEqual(self.tree(), before)

    def test_a_paste_without_its_end_line_is_refused_and_the_prompt_says_ctrl_d(self):
        self.issue()
        stored = (self.ca / "ca.key").read_text()
        lines = stored.splitlines()
        for command in ("authority-off", "authority-on"):
            with self.subTest(command):
                if command == "authority-on":
                    self.paste("authority-off", stored)
                before = self.tree()
                res = self.paste(command, "\n".join(lines[:-1]) + "\n")     # everything but the END line
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("Ctrl-D", res.stderr)
                self.assertEqual(self.tree(), before)

    def test_authority_on_puts_the_key_back_mode_600_and_a_renewal_then_works(self):
        stored = self.key_away()
        res = self.paste("authority-on", stored)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((self.ca / "ca.key").read_text(), stored)
        self.assertEqual(self.mode(self.ca / "ca.key"), 0o600)
        self.assertEqual(self.mode(self.ca), 0o700)
        self.assertIn("authority-off", res.stdout)
        self.issue("--renew")
        res = openssl("verify", "-CAfile", str(self.ca / "ca.crt"), str(self.certs / "redis" / "tls.crt"))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        again = self.paste("authority-on", "")
        self.assertEqual(again.returncode, 0)
        self.assertIn("already done", again.stdout)

    def test_authority_on_refuses_a_key_that_is_not_ca_crt_s_and_writes_nothing(self):
        self.key_away()
        for name, paste in (("another key", self.other_key()), ("text", "not a key\n"), ("nothing", "")):
            with self.subTest(name):
                before = self.tree()
                res = self.paste("authority-on", paste)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("nothing was written", res.stderr)
                self.assertEqual(self.tree(), before)

    def test_authority_off_and_on_refuse_without_an_authority(self):
        res = self.paste("authority-off", self.other_key())
        self.assertEqual(res.returncode, 1)
        res = self.paste("authority-on", self.other_key())
        self.assertEqual(res.returncode, 1)
        self.assertFalse(self.home.exists())

    def test_a_ca_crt_that_is_no_certificate_without_a_key_is_still_half_an_authority(self):
        self.ca.mkdir(parents=True)
        (self.ca / "ca.crt").write_text("left over\n")
        for args in (("issue",), ("pending",)):
            res = self.run_script(*args)
            self.assertEqual(res.returncode, 1)
            self.assertIn("half an authority", res.stderr)
        self.assertFalse((self.ca / "ca.key").exists())

    # ---------------------------------------------------------------- a new authority (security report F5 part C)

    def public_key(self, crt: Path) -> str:
        res = openssl("x509", "-in", str(crt), "-noout", "-pubkey")
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def chains_to(self, ca: Path, leaf: Path) -> bool:
        return openssl("verify", "-CAfile", str(ca), str(leaf)).returncode == 0

    def assert_replaced(self, old_crt: Path, old_key: bytes | None):
        """The authority is new, every leaf chains to it alone, every ca.crt copy is it, nothing holds the old key."""
        new_crt = self.ca / "ca.crt"
        self.assertTrue((self.ca / "ca.key").exists())
        self.assertNotEqual(self.public_key(new_crt), self.public_key(old_crt))
        for svc in SERVERS + APPS:
            leaf = self.certs / svc / "tls.crt"
            self.assertTrue(self.chains_to(new_crt, leaf), svc)
            self.assertFalse(self.chains_to(old_crt, leaf), svc)
        for svc in SERVERS + APPS + CLIENTS:
            self.assertEqual((self.certs / svc / "ca.crt").read_bytes(), new_crt.read_bytes(), svc)
        if old_key is not None:
            for f in self.home.rglob("*"):
                if f.is_file():
                    self.assertNotIn(old_key.strip(), f.read_bytes(), f)
        self.assertFalse((self.home / ".authority-new").exists())
        self.assertEqual(self.pending(0), ["nothing is pending: issue would change nothing"])

    def keep_old(self) -> tuple[Path, bytes]:
        """A copy of the old ca.crt outside the home, and the old key's bytes."""
        old_crt = Path(self.tmp.name) / "old-ca.crt"
        old_crt.write_bytes((self.ca / "ca.crt").read_bytes())
        return old_crt, (self.ca / "ca.key").read_bytes()

    def new_authority(self, *args, **kw):
        env = {**os.environ, "GMSHIELD_HOME": str(self.home), "LC_ALL": "C", **kw.pop("env", {})}
        return subprocess.run(["bash", str(SCRIPT), "authority-new", *args], capture_output=True, text=True, env=env,
                              stdin=subprocess.DEVNULL, timeout=120)

    def in_terminal(self, word: str):
        """authority-new with a terminal on standard input, where `word` is typed."""
        import pty
        master, slave = pty.openpty()
        try:
            env = {**os.environ, "GMSHIELD_HOME": str(self.home), "LC_ALL": "C"}
            proc = subprocess.Popen(["bash", str(SCRIPT), "authority-new"], stdin=slave, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, env=env)
            os.write(master, (word + "\n").encode())
            out, err = proc.communicate(timeout=120)
        finally:
            os.close(master)
            os.close(slave)
        return proc.returncode, out, err

    def test_authority_new_with_the_key_on_the_server_replaces_everything(self):
        self.issue()
        old_crt, old_key = self.keep_old()
        res = self.new_authority("--yes")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assert_replaced(old_crt, old_key)
        self.assertNotIn("PRIVATE KEY", res.stdout + res.stderr)
        steps = [l.strip() for l in res.stdout.splitlines() if l.startswith("    ") and l.strip()[:2] in
                 {f"{n}." for n in range(1, 9)}]
        self.assertEqual(steps[0], f"3. bash {REPO}/deploy/stack.sh up")          # the step numbers of docs/certificates.md
        for app in ("backend", "worker", "frontend"):
            self.assertIn(f"redeploy {app}", res.stdout)
        self.assertIn(f"bash {SCRIPT} authority-off", res.stdout)
        check = self.run_script("check")
        self.assertEqual(check.returncode, 0)
        self.assertNotIn("WARNING", check.stdout)
        self.assertIn("ok: 5 certificates", check.stdout)

    def test_authority_new_with_the_key_off_the_server_needs_no_old_key(self):
        self.key_away()
        old_crt = Path(self.tmp.name) / "old-ca.crt"
        old_crt.write_bytes((self.ca / "ca.crt").read_bytes())
        res = self.new_authority("--yes")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assert_replaced(old_crt, None)

    def test_authority_new_sets_the_modes_issue_sets(self):
        self.issue()
        modes = {k: v[0] for k, v in self.tree().items()}
        self.assertEqual(self.new_authority("--yes").returncode, 0)
        self.assertEqual({k: v[0] for k, v in self.tree().items()}, modes)

    def test_authority_new_without_a_terminal_or_yes_changes_nothing(self):
        self.issue()
        before = self.tree()
        res = self.new_authority()
        self.assertEqual(res.returncode, 1)
        self.assertIn("--yes", res.stderr)
        self.assertEqual(self.tree(), before)

    def test_authority_new_from_a_terminal_needs_the_word_replace(self):
        self.issue()
        before = self.tree()
        for word in ("yes", "Replace", ""):
            with self.subTest(word):
                code, out, err = self.in_terminal(word)
                self.assertEqual(code, 1, out + err)
                self.assertIn("not confirmed", err)
                self.assertEqual(self.tree(), before)
        old_crt, old_key = self.keep_old()
        code, out, err = self.in_terminal("replace")
        self.assertEqual(code, 0, out + err)
        self.assert_replaced(old_crt, old_key)

    def test_authority_new_without_an_authority_points_to_issue(self):
        res = self.new_authority("--yes")
        self.assertEqual(res.returncode, 1)
        self.assertIn("issue", res.stderr)
        self.assertFalse(self.home.exists())

    def fake_tool(self, name: str, body: str) -> dict:
        """A PATH whose `name` runs `body` (bash) before the real one; answers the environment to use."""
        bin_dir = Path(self.tmp.name) / "bin"
        bin_dir.mkdir(exist_ok=True)
        real = shutil.which(name)
        (bin_dir / name).write_text(f"#!/bin/bash\n{body}\nexec {real} \"$@\"\n")
        (bin_dir / name).chmod(0o755)
        return {"PATH": f"{bin_dir}:{os.environ['PATH']}"}

    def test_authority_new_that_fails_while_staging_leaves_everything_as_it_was(self):
        self.issue()
        before = self.tree()
        env = self.fake_tool("openssl", 'for a in "$@"; do [ "$a" = /CN=qdrant ] && exit 1; done')
        res = self.new_authority("--yes", env=env)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("FAILED:", res.stderr)
        self.assertEqual(self.tree(), before)
        self.assertFalse((self.home / ".authority-new").exists())

    def test_an_interrupted_swap_is_reported_and_finished_by_a_rerun(self):
        self.issue()
        old_crt, old_key = self.keep_old()
        stage = self.home / ".authority-new"
        # killed before it moves the file it interrupts
        env = self.fake_tool("mv", f'[ "$1" = -f ] && [ "$2" = "{stage}/certs/redis/tls.crt" ] && {{ kill -9 $PPID; exit 1; }}')
        res = self.new_authority("--yes", env=env)
        self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue((stage / "ready").exists())
        # leaves from two authorities: pending says so, issue refuses and writes nothing
        lines = self.pending(1)
        self.assertIn("authority-new", lines[0])
        self.assertTrue(any("redis certificate" in l for l in lines), lines)
        before = self.tree()
        res = self.run_script("issue")
        self.assertEqual(res.returncode, 1)
        self.assertIn("authority-new", res.stderr)
        self.assertEqual(self.tree(), before)
        staged_crt = (stage / "ca" / "ca.crt").read_bytes()
        res = self.new_authority("--yes")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((self.ca / "ca.crt").read_bytes(), staged_crt)        # the staged set, not another one
        self.assert_replaced(old_crt, old_key)

    def interrupted(self) -> Path:
        """A swap killed half-way; answers the staging folder."""
        stage = self.home / ".authority-new"
        env = self.fake_tool("mv", f'[ "$1" = -f ] && [ "$2" = "{stage}/certs/redis/tls.crt" ] && {{ kill -9 $PPID; exit 1; }}')
        self.assertNotEqual(self.new_authority("--yes", env=env).returncode, 0)
        self.assertTrue((stage / "ready").exists())
        return stage

    def test_a_staged_rerun_without_a_terminal_or_yes_changes_nothing(self):
        self.issue()
        self.interrupted()
        before = self.tree()
        res = self.new_authority()
        self.assertEqual(res.returncode, 1)
        self.assertIn("--yes", res.stderr)
        self.assertEqual(self.tree(), before)

    def test_authority_new_refuses_half_an_authority(self):
        self.ca.mkdir(parents=True)
        (self.ca / "ca.crt").write_text("left over\n")
        before = self.tree()
        res = self.new_authority("--yes")
        self.assertEqual(res.returncode, 1)
        self.assertIn("half an authority", res.stderr)
        self.assertEqual(self.tree(), before)

    def test_a_copy_of_the_old_key_left_by_authority_on_is_removed(self):
        self.issue()
        old_crt, old_key = self.keep_old()
        (self.ca / ".ca.key.abc123").write_bytes(old_key)
        self.assertEqual(self.new_authority("--yes").returncode, 0)
        self.assert_replaced(old_crt, old_key)
        self.assertEqual(list(self.ca.glob(".ca.key.*")), [])

    def test_the_swap_ignores_int_and_hup(self):
        for sig in ("INT", "HUP"):
            with self.subTest(sig):
                shutil.rmtree(self.home, ignore_errors=True)
                self.issue()
                old_crt, old_key = self.keep_old()
                stage = self.home / ".authority-new"
                env = self.fake_tool("mv", f'[ "$1" = -f ] && [ "$2" = "{stage}/certs/postgres/tls.key" ] && kill -{sig} $PPID')
                res = self.new_authority("--yes", env=env)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assert_replaced(old_crt, old_key)
                self.assertFalse(stage.exists())

    def test_check_does_not_call_an_expired_leaf_or_authority_foreign(self):
        self.issue()
        work = Path(self.tmp.name)
        past = ("-not_before", "20200101000000Z", "-not_after", "20210101000000Z")
        d = self.certs / "redis"
        (work / "ext").write_text("subjectAltName=DNS:redis\nauthorityKeyIdentifier=keyid\n")
        res = openssl("req", "-new", "-key", str(d / "tls.key"), "-subj", "/CN=redis", "-out", str(work / "csr"))
        self.assertEqual(res.returncode, 0, res.stderr)
        res = openssl("x509", "-req", "-in", str(work / "csr"), "-CA", str(self.ca / "ca.crt"), "-CAkey",
                      str(self.ca / "ca.key"), "-set_serial", "8", *past, "-extfile", str(work / "ext"),
                      "-out", str(d / "tls.crt"))
        self.assertEqual(res.returncode, 0, res.stderr)
        res = self.run_script("check")
        self.assertIn(f"{d / 'tls.crt'} expires on", res.stdout)
        self.assertNotIn("not signed", res.stdout)
        res = openssl("req", "-x509", "-key", str(self.ca / "ca.key"), "-out", str(self.ca / "ca.crt"), *past,
                      "-subj", "/CN=GMshield private authority",
                      "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
        self.assertEqual(res.returncode, 0, res.stderr)
        for svc in SERVERS + APPS + CLIENTS:
            shutil.copy(self.ca / "ca.crt", self.certs / svc / "ca.crt")
        res = self.run_script("check")
        self.assertIn("a new authority is needed", res.stdout)
        self.assertNotIn("not signed", res.stdout)
        self.assertNotIn("not the authority's certificate", res.stdout)

    def test_authority_off_and_on_work_with_the_new_key(self):
        self.issue()
        self.assertEqual(self.new_authority("--yes").returncode, 0)
        new_key = (self.ca / "ca.key").read_text()
        res = self.paste("authority-off", new_key)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse((self.ca / "ca.key").exists())
        res = self.paste("authority-on", new_key)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.issue("--renew")
        self.assertTrue(self.chains_to(self.ca / "ca.crt", self.certs / "redis" / "tls.crt"))

    def test_check_names_authority_new_for_an_expiring_authority_and_flags_a_foreign_leaf(self):
        self.issue()
        res = openssl("req", "-x509", "-key", str(self.ca / "ca.key"), "-out", str(self.ca / "ca.crt"), "-days", "20",
                      "-subj", "/CN=GMshield private authority",
                      "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
        self.assertEqual(res.returncode, 0, res.stderr)
        for svc in SERVERS + APPS + CLIENTS:
            shutil.copy(self.ca / "ca.crt", self.certs / svc / "ca.crt")
        res = self.run_script("check")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.count("WARNING"), 1, res.stdout)
        self.assertIn("a new authority is needed", res.stdout)
        self.assertIn("authority-new", res.stdout)
        other = Path(self.tmp.name) / "other"                   # a leaf and a copy of another authority
        env = {**os.environ, "GMSHIELD_HOME": str(other), "LC_ALL": "C"}
        subprocess.run(["bash", str(SCRIPT), "issue"], capture_output=True, env=env, check=True)
        shutil.copy(other / "certs" / "redis" / "tls.crt", self.certs / "redis" / "tls.crt")
        shutil.copy(other / "ca" / "ca.crt", self.certs / "worker" / "ca.crt")
        res = self.run_script("check")
        self.assertIn(f"{self.certs / 'redis' / 'tls.crt'} is not signed by the authority", res.stdout)
        self.assertIn(f"{self.certs / 'worker' / 'ca.crt'} is not the authority's certificate", res.stdout)

    def test_authority_new_usage(self):
        for args in (["authority-new", "--renew"], ["authority-new", "--yes", "x"]):
            self.assertEqual(self.run_script(*args).returncode, 2, args)


if __name__ == "__main__":
    unittest.main()
