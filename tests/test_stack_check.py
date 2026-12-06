"""Tests for the rows of replaced credentials in tests/stack_check.sh (`stack_check.sh replaced`, security report
F5) against a stand-in for docker: what each app's container was created with, what the files hold, and what each
service answers to a value. The rest of the check needs the real stack (tests/stack_trial.sh runs it).

Run: python3 -m unittest tests.test_stack_check -v
"""
import getpass
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import parallel

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tests" / "stack_check.sh"
CERTS = REPO / "deploy" / "certs.sh"
REDEPLOY = f"(cd {REPO} && python3 -m gmshield_ci redeploy %s)"
UP = f"bash {REPO}/deploy/stack.sh up"
# A stand-in for docker, as `stack_check.sh replaced` meets it:
#   $FAKE/containers/<name>  the env lines the container was created with (absent: no such container)
#   $FAKE/accepts/<kind>     the one value that service takes now (postgres, redis-backend, redis-worker, qdrant;
#                            frontend and worker: the backend's check of that service credential)
#   $FAKE/down/<kind>        present: that service gives no answer
# Every command line it is given goes to $FAKE/argv.log. The values reach it as they reach the real probes:
# through the environment.
DOCKER = r'''#!/bin/sh
printf '%s\n' "$*" >> "$FAKE/argv.log"
case $1 in
  inspect)
    [ -f "$FAKE/containers/$2" ] || exit 1
    case " $* " in *" --format "*) cat "$FAKE/containers/$2" ;; esac
    exit 0 ;;
  run) ;;
  *) exit 0 ;;
esac
answer() {   # answer <kind> <the value given>: 0 accepted, 1 refused, 2 no answer
  if [ -e "$FAKE/down/$1" ]; then return 2; fi
  if [ "$2" = "$(cat "$FAKE/accepts/$1")" ]; then return 0; fi
  return 1
}
case " $* " in
  *" psql "*)
    answer postgres "${PGPASSWORD:-}"
    case $? in
      0) echo 1 ;;
      1) echo 'psql: error: connection to server at "postgres" (172.30.2.2), port 5432 failed: FATAL:  password authentication failed for user "gmshield_backend"' >&2; exit 2 ;;
      *) echo 'psql: error: could not translate host name "postgres" to address: Name or service not known' >&2; exit 2 ;;
    esac ;;
  *" redis-cli "*)
    case " $* " in *" --user backend "*) kind=redis-backend ;; *) kind=redis-worker ;; esac
    answer "$kind" "${REDISCLI_AUTH:-}"
    case $? in
      0) echo PONG ;;
      1) echo 'AUTH failed: WRONGPASS invalid username-password pair or user is disabled.' >&2; exit 1 ;;
      *) echo 'Could not connect to Redis at redis:6379: Name or service not known' >&2; exit 1 ;;
    esac ;;
  *curl*)
    case "$*" in
      *qdrant:6333*) kind=qdrant ;;
      */api/v1/version*) kind=frontend ;;
      */internal/v1/version*) kind=worker ;;
      *) exit 9 ;;
    esac
    answer "$kind" "${QAPI:-}"
    case $? in
      0) printf 200 ;;
      1) printf 401 ;;
      *) printf 000; exit 7 ;;
    esac ;;
esac
'''
# The value of each credential in the files, by name. Each is told apart in the output, where none may appear.
NOW = {"db": "db-now-" + "1" * 24, "redis-backend": "rb-now-" + "2" * 24, "redis-worker": "rw-now-" + "3" * 24,
       "qdrant": "q-now-" + "4" * 24, "frontend": "fc-now-" + "5" * 24, "worker": "wc-now-" + "6" * 24}
OLD = "replaced-" + "9" * 24            # what a container still holds after a rotation
BACKEND_URL = "GMSHIELD_BACKEND_URL=https://gmshield-backend:8443"
FILES = {
    "backend": f"GMSHIELD_DB_USER=gmshield_backend\nGMSHIELD_DB_PASSWORD={NOW['db']}\n"
               f"GMSHIELD_REDIS_PASSWORD={NOW['redis-backend']}\nGMSHIELD_FRONTEND_CREDENTIAL={NOW['frontend']}\n"
               f"GMSHIELD_WORKER_CREDENTIAL={NOW['worker']}\n",
    "worker": f"{BACKEND_URL}\nGMSHIELD_REDIS_PASSWORD={NOW['redis-worker']}\n"
              f"GMSHIELD_QDRANT_API_KEY={NOW['qdrant']}\nGMSHIELD_WORKER_CREDENTIAL={NOW['worker']}\n",
    "frontend": f"{BACKEND_URL}\nGMSHIELD_FRONTEND_CREDENTIAL={NOW['frontend']}\n",
}
ACCEPTS = {"postgres": NOW["db"], "redis-backend": NOW["redis-backend"], "redis-worker": NOW["redis-worker"],
           "qdrant": NOW["qdrant"], "frontend": NOW["frontend"], "worker": NOW["worker"]}
# A container holds more than its env file: what its image and the pipeline gave it.
IMAGE_ENV = "PATH=/usr/local/bin:/usr/bin\nJAVA_HOME=/opt/java\n"


class StackCheckCase(unittest.TestCase):
    """A temporary home and stack, and the stand-in for docker."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.home, self.stack, self.fake, self.bin = base / "ci", base / "stack", base / "fake", base / "bin"
        for d in (self.home / "secrets", self.stack, self.fake / "containers", self.fake / "accepts",
                  self.fake / "down", self.bin):
            d.mkdir(parents=True)
        (self.bin / "docker").write_text(DOCKER)
        (self.bin / "docker").chmod(0o755)
        (self.stack / "compose.yaml").write_text(
            "services:\n  postgres:\n    image: postgres:18@sha256:" + "a" * 64 + "\n"
            "  redis:\n    image: redis:8@sha256:" + "b" * 64 + "\n")
        (self.stack / ".env").write_text(f"POSTGRES_PASSWORD=super\nQDRANT_API_KEY={NOW['qdrant']}\n")
        for app, text in FILES.items():                      # each container as created from today's file
            (self.home / "secrets" / f"{app}.env").write_text(text)
            (self.fake / "containers" / f"gmshield-{app}").write_text(IMAGE_ENV + text)
        for kind, value in ACCEPTS.items():
            (self.fake / "accepts" / kind).write_text(value + "\n")

    def holds(self, app, key, value):
        """The container of `app` was created with another value of `key` (its env file was changed since)."""
        f = self.fake / "containers" / f"gmshield-{app}"
        lines = [f"{key}={value}" if l.startswith(f"{key}=") else l for l in f.read_text().splitlines()]
        f.write_text("\n".join(lines) + "\n")

    def check(self, *args, **extra):
        env = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "GMSHIELD_HOME": str(self.home),
               "GMSHIELD_STACK": str(self.stack), "FAKE": str(self.fake), "LC_ALL": "C", **extra}
        for name in ("STACK_CHECK_PREFIX", "STACK_CHECK_NETS", "STACK_CHECK_BACKEND"):
            env.pop(name, None)
        res = subprocess.run(["bash", str(SCRIPT), *(args or ["replaced"])], capture_output=True, text=True, env=env,
                             timeout=120)
        argv = (self.fake / "argv.log").read_text() if (self.fake / "argv.log").exists() else ""
        for value in (*NOW.values(), OLD, "super"):          # never printed, never on a command line
            self.assertNotIn(value, res.stdout + res.stderr + argv)
        return res, [l for l in res.stdout.splitlines() if l[:4] in ("PASS", "FAIL", "SKIP", "NOTE")]


class ReplacedRowsTest(StackCheckCase):
    def test_equal_values_one_accepts_row_each_and_exit_0(self):
        res, rows = self.check()
        self.assertEqual(rows, [
            "PASS  postgres accepts the GMSHIELD_DB_PASSWORD that gmshield-backend and backend.env hold",
            "PASS  redis accepts the GMSHIELD_REDIS_PASSWORD that gmshield-backend and backend.env hold",
            "PASS  redis accepts the GMSHIELD_REDIS_PASSWORD that gmshield-worker and worker.env hold",
            "PASS  qdrant accepts the GMSHIELD_QDRANT_API_KEY that gmshield-worker and worker.env hold",
            "PASS  gmshield-backend holds the GMSHIELD_FRONTEND_CREDENTIAL of backend.env",
            "PASS  the backend accepts the GMSHIELD_FRONTEND_CREDENTIAL that gmshield-frontend and frontend.env hold",
            "PASS  gmshield-backend holds the GMSHIELD_WORKER_CREDENTIAL of backend.env",
            "PASS  the backend accepts the GMSHIELD_WORKER_CREDENTIAL that gmshield-worker and worker.env hold"])
        self.assertEqual(res.returncode, 0, res.stdout)
        self.assertIn("8 passed, 0 failed, 0 skipped", res.stdout)
        self.assertNotIn("== Right client", res.stdout)      # `replaced` runs these rows alone

    def test_a_replaced_value_refused_and_the_new_one_accepted_and_the_container_to_redeploy(self):
        """After the rotation and `stack.sh up`: the worker's container still holds the old Redis password."""
        self.holds("worker", "GMSHIELD_REDIS_PASSWORD", OLD)
        res, rows = self.check()
        self.assertEqual(rows[2:5], [
            "PASS  redis refuses the replaced GMSHIELD_REDIS_PASSWORD that gmshield-worker still holds",
            "PASS  redis accepts the new GMSHIELD_REDIS_PASSWORD of worker.env",
            "FAIL  gmshield-worker still holds a replaced GMSHIELD_REDIS_PASSWORD: " + REDEPLOY % "worker"])
        self.assertEqual(rows[-1], "NOTE  creating gmshield-worker again (a redeploy or a release) gives it, from "
                                   "worker.env, a value it was not created with: GMSHIELD_REDIS_PASSWORD")
        self.assertEqual([r for r in rows if r.startswith("FAIL")], [rows[4]])     # the only failure
        self.assertEqual(res.returncode, 1)
        self.assertIn("9 passed, 1 failed, 0 skipped", res.stdout)

    def test_every_kind_of_credential_has_the_three_rows(self):
        cases = [("backend", "GMSHIELD_DB_PASSWORD", "postgres", "backend.env", "backend"),
                 ("backend", "GMSHIELD_REDIS_PASSWORD", "redis", "backend.env", "backend"),
                 ("worker", "GMSHIELD_QDRANT_API_KEY", "qdrant", "worker.env", "worker"),
                 ("frontend", "GMSHIELD_FRONTEND_CREDENTIAL", "the backend", "frontend.env", "frontend"),
                 ("worker", "GMSHIELD_WORKER_CREDENTIAL", "the backend", "worker.env", "worker")]
        for app, key, svc, name, redeploy in cases:
            self.holds(app, key, OLD)
        res, rows = self.check()
        for app, key, svc, name, redeploy in cases:
            with self.subTest(key=key, app=app):
                at = rows.index(f"PASS  {svc} refuses the replaced {key} that gmshield-{app} still holds")
                self.assertEqual(rows[at + 1:at + 3], [
                    f"PASS  {svc} accepts the new {key} of {name}",
                    f"FAIL  gmshield-{app} still holds a replaced {key}: " + REDEPLOY % redeploy])
        self.assertEqual(res.returncode, 1)

    def test_the_backend_s_own_copy_of_a_service_credential_is_only_compared(self):
        """Between the rotation and the backend's redeploy: nothing asks a service about the backend's own copy."""
        self.holds("backend", "GMSHIELD_FRONTEND_CREDENTIAL", OLD)
        res, rows = self.check()
        self.assertIn("FAIL  gmshield-backend still holds a replaced GMSHIELD_FRONTEND_CREDENTIAL: "
                      + REDEPLOY % "backend", rows)
        self.assertEqual(sum("GMSHIELD_FRONTEND_CREDENTIAL" in r and r.startswith("PASS") for r in rows), 1)
        self.assertEqual(res.returncode, 1)

    def test_a_replaced_value_the_service_still_accepts_is_a_failure(self):
        """After the rotation, before `stack.sh up`: Redis still has the old account list."""
        self.holds("worker", "GMSHIELD_REDIS_PASSWORD", OLD)
        (self.fake / "accepts" / "redis-worker").write_text(OLD + "\n")
        res, rows = self.check()
        self.assertEqual(rows[2:5], [
            "FAIL  redis still accepts the replaced GMSHIELD_REDIS_PASSWORD that gmshield-worker holds: " + UP,
            "FAIL  redis does not accept the new GMSHIELD_REDIS_PASSWORD of worker.env yet: " + UP,
            "FAIL  gmshield-worker still holds a replaced GMSHIELD_REDIS_PASSWORD: " + REDEPLOY % "worker"])
        self.assertFalse([r for r in rows if "refuses the replaced" in r])
        self.assertEqual(res.returncode, 1)
        # The same for a service credential: the backend was not created again yet.
        self.holds("frontend", "GMSHIELD_FRONTEND_CREDENTIAL", OLD)
        (self.fake / "accepts" / "frontend").write_text(OLD + "\n")
        res, rows = self.check()
        self.assertIn("FAIL  the backend still accepts the replaced GMSHIELD_FRONTEND_CREDENTIAL that "
                      "gmshield-frontend holds: " + REDEPLOY % "backend", rows)

    def test_a_service_that_gives_no_answer_is_a_failure_and_never_a_refusal(self):
        for kind, key, app, svc in (("postgres", "GMSHIELD_DB_PASSWORD", "backend", "postgres"),
                                    ("redis-worker", "GMSHIELD_REDIS_PASSWORD", "worker", "redis"),
                                    ("qdrant", "GMSHIELD_QDRANT_API_KEY", "worker", "qdrant"),
                                    ("frontend", "GMSHIELD_FRONTEND_CREDENTIAL", "frontend", "the backend")):
            with self.subTest(kind):
                (self.fake / "down" / kind).touch()
                res, rows = self.check()                     # equal values: one row, a failure
                self.assertIn(f"FAIL  {svc} cannot be asked about the {key} that gmshield-{app} and {app}.env hold "
                              "(is it running?)", rows)
                self.assertEqual(res.returncode, 1)
                self.holds(app, key, OLD)                    # a replaced value: neither refused nor accepted
                res, rows = self.check()
                self.assertIn(f"FAIL  {svc} cannot be asked about the replaced {key} that gmshield-{app} holds "
                              "(is it running?)", rows)
                self.assertIn(f"FAIL  {svc} cannot be asked about the new {key} of {app}.env (is it running?)", rows)
                self.assertFalse([r for r in rows if "refuses the replaced" in r or "accepts the new" in r])
                self.assertEqual(res.returncode, 1)
                (self.fake / "down" / kind).unlink()
                self.holds(app, key, dict(l.split("=", 1) for l in FILES[app].splitlines())[key])

    def test_an_app_that_is_not_deployed_and_a_key_missing_in_a_file(self):
        (self.fake / "containers" / "gmshield-frontend").unlink()
        res, rows = self.check()
        self.assertIn("SKIP  gmshield-frontend is not deployed here: its GMSHIELD_FRONTEND_CREDENTIAL", rows)
        self.assertEqual(res.returncode, 0)                  # a skip is no failure
        self.assertIn("7 passed, 0 failed, 1 skipped", res.stdout)
        worker = self.home / "secrets" / "worker.env"
        worker.write_text(worker.read_text().replace(f"GMSHIELD_QDRANT_API_KEY={NOW['qdrant']}\n", ""))
        res, rows = self.check()
        self.assertIn("FAIL  GMSHIELD_QDRANT_API_KEY is missing in worker.env", rows)
        self.assertEqual(res.returncode, 1)

    def test_the_note_names_the_lines_of_the_file_the_container_was_not_created_with(self):
        """Names only, whatever the locale: a value changed since, and a key added since. Not a key removed."""
        self.holds("worker", "GMSHIELD_BACKEND_URL", "http://gmshield-backend:8080")
        worker = self.home / "secrets" / "worker.env"
        worker.write_text(worker.read_text() + "gmshield_lower=added\nGMSHIELD_ADDED=since\n")
        container = self.fake / "containers" / "gmshield-backend"
        container.write_text(container.read_text() + "GMSHIELD_REMOVED_FROM_THE_FILE=x\n")
        # The two lists are sorted with LC_ALL=C; `comm` must read them in that locale too, or lines misalign
        # where the server's locale orders them otherwise. A wrapper writes down the locale comm was given (the
        # machine that runs this test may have no other locale installed to show the misalignment itself).
        real, seen = shutil.which("comm"), self.fake / "comm.locale"
        (self.bin / "comm").write_text(f'#!/bin/sh\nprintf \'%s\\n\' "$LC_ALL" >> "{seen}"\nexec "{real}" "$@"\n')
        (self.bin / "comm").chmod(0o755)
        for locale in ("C", "en_US.UTF-8"):
            with self.subTest(locale):
                res, rows = self.check(LC_ALL=locale)
                self.assertEqual([r for r in rows if r.startswith("NOTE")], [
                    "NOTE  creating gmshield-worker again (a redeploy or a release) gives it, from worker.env, a "
                    "value it was not created with: GMSHIELD_ADDED GMSHIELD_BACKEND_URL gmshield_lower"])
                self.assertEqual(res.returncode, 0)          # a note is judged by no row
        self.assertEqual(set(seen.read_text().split()), {"C"})

    def test_the_credential_goes_to_curl_on_its_standard_input(self):
        """Not into curl's arguments, which the host's process list shows while the probe runs."""
        self.check()
        curls = [l for l in (self.fake / "argv.log").read_text().splitlines() if "curl " in l]
        self.assertEqual(len(curls), 3)                      # qdrant, and the backend for its two callers
        for line in curls:
            self.assertRegex(line, r"printf '(api-key:|Authorization: Bearer) %s\\n' \"\$QAPI\" \| curl ")
            self.assertIn(" -H @- ", line)
            self.assertNotRegex(line, r"-H [\"']")           # no header among the arguments
            self.assertEqual(line.count("QAPI"), 2)          # `-e QAPI` and the printf: the name, never the value

    def test_usage(self):
        res, _ = self.check("everything")
        self.assertEqual(res.returncode, 2)
        self.assertIn("[replaced|left|approvals]", res.stderr)
        self.assertFalse((self.fake / "argv.log").exists())  # nothing was asked


class LeftBehindRowsTest(StackCheckCase):
    """`stack_check.sh left` (security report F10): the authority's key and old copies of the env files, by name."""

    def setUp(self):
        super().setUp()
        env = {**os.environ, "GMSHIELD_HOME": str(self.home), "LC_ALL": "C"}
        res = subprocess.run(["bash", str(CERTS), "issue"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.key = self.home / "ca" / "ca.key"

    def key_off(self):
        env = {**os.environ, "GMSHIELD_HOME": str(self.home), "LC_ALL": "C", "GMSHIELD_CERTS_PASTE_FROM_STDIN": "1"}
        res = subprocess.run(["bash", str(CERTS), "authority-off"], input=self.key.read_text(), capture_output=True,
                             text=True, env=env, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def clean(self) -> list[str]:
        return [f"PASS  no copy of the authority's key beside it in {self.home}/ca",
                f"PASS  no old copy (*.bak, *.old, *.orig, *.save, *~) in {self.home}/secrets",
                f"PASS  no old copy (*.bak, *.old, *.orig, *.save, *~) in {self.stack}"]

    def test_the_key_on_the_server_is_a_failure_that_names_authority_off(self):
        res, rows = self.check("left")
        self.assertEqual(rows, [
            f"FAIL  the authority's key is on the server ({self.key}): once its copy is stored, "
            f"bash {REPO}/deploy/certs.sh authority-off", *self.clean()])
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("== Replaced", res.stdout)            # `left` runs these rows alone
        self.assertEqual((self.fake / "argv.log").exists(), False)   # and asks Docker nothing

    def test_the_key_away_and_no_copy_pass(self):
        self.key_off()
        res, rows = self.check("left")
        self.assertEqual(rows, ["PASS  the authority's key is off the server (ca.crt stays)", *self.clean()])
        self.assertEqual(res.returncode, 0, res.stdout)

    def test_every_old_copy_is_named_and_none_of_its_values_printed(self):
        self.key_off()
        secrets = self.home / "secrets"
        (secrets / "worker.env.bak").write_text(FILES["worker"].replace(NOW["qdrant"], OLD))
        (secrets / "backend.env.orig").write_text(FILES["backend"])
        (secrets / "old").mkdir()
        (secrets / "old" / "frontend.env.save").write_text(FILES["frontend"])
        (secrets / "it's.old").write_text(FILES["frontend"])          # a quote in a name: still listed
        (self.stack / ".env~").write_text("POSTGRES_PASSWORD=super\n")
        (self.stack / "redis-users.acl.bak").write_text("user\n")
        res, rows = self.check("left")
        self.assertEqual(rows[2], f"FAIL  old copies in {secrets}: backend.env.orig it's.old old/frontend.env.save "
                                  "worker.env.bak (compare each with its live file, then delete it: README, "
                                  "\"Secrets left behind\")")
        self.assertEqual(rows[3], f"FAIL  old copies in {self.stack}: .env~ redis-users.acl.bak (compare each with its "
                                  "live file, then delete it: README, \"Secrets left behind\")")
        self.assertEqual(res.returncode, 1)

    def test_a_folder_that_cannot_be_read_is_a_failure(self):
        self.key_off()
        secrets = self.home / "secrets"
        secrets.chmod(0)
        self.addCleanup(secrets.chmod, 0o700)
        res, rows = self.check("left")
        self.assertIn(f"FAIL  cannot read {secrets} for old copies of its files", rows)
        self.assertEqual(res.returncode, 1)
        secrets.chmod(0o700)
        (secrets / "sub").mkdir()
        (secrets / "sub").chmod(0)                        # a folder inside it that cannot be read
        self.addCleanup((secrets / "sub").chmod, 0o700)
        res, rows = self.check("left")
        self.assertIn(f"FAIL  cannot read {secrets} for old copies of its files", rows)

    def test_a_copy_an_interrupted_authority_on_left_is_a_row_of_its_own_even_with_the_key_there(self):
        (self.home / "ca" / ".ca.key.Ab12Cd").write_text("left over\n")
        res, rows = self.check("left")
        self.assertTrue(rows[0].startswith("FAIL  the authority's key is on the server"))
        self.assertEqual(rows[1], "FAIL  a copy of the authority's key that certs.sh authority-on left behind is in "
                                  f"{self.home}/ca: .ca.key.Ab12Cd (delete it)")
        self.assertEqual(res.returncode, 1)

    def test_no_authority_at_all_is_a_failure(self):
        for f in (self.home / "ca").iterdir():
            f.unlink()
        res, rows = self.check("left")
        self.assertEqual(rows[0], f"FAIL  there is no authority: {self.home}/ca/ca.crt is missing")
        self.assertEqual(res.returncode, 1)


class ApproversRowTest(StackCheckCase):
    """`stack_check.sh approvals` (security report F18): the approvers of main, ~/gmshield-ci/allowed_signers."""
    LINE = "dalton@gmshield ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotARealKeyxxxxxxxxxxxxxxxxxxxx\n"

    def test_a_missing_file_is_a_failure_that_says_main_is_not_enforced(self):
        res, rows = self.check("approvals")
        self.assertEqual(rows, [f"FAIL  no {self.home}/allowed_signers: the runner runs any commit merged into main, "
                                "approved or not (README, \"Approving main\")"])
        self.assertEqual(res.returncode, 1)
        self.assertEqual((self.fake / "argv.log").exists(), False)   # asks Docker nothing

    def test_a_file_with_a_key_passes(self):
        f = self.home / "allowed_signers"
        f.write_text("# Dalton, made 2026-12-06\n\n" + self.LINE)
        f.chmod(0o600)
        res, rows = self.check("approvals")
        self.assertEqual(rows, [f"PASS  {f} lists 1 approver key(s): a commit of main runs only with its signed "
                                "approval tag"])
        self.assertEqual(res.returncode, 0)

    def test_an_empty_file_or_one_others_can_write_is_a_failure(self):
        f = self.home / "allowed_signers"
        f.write_text("# no key yet\n")
        f.chmod(0o600)
        self.assertEqual(self.check("approvals")[1], [f"FAIL  {f} lists no key: every run of main is blocked"])
        f.write_text(self.LINE)
        f.chmod(0o620)
        bad = [f"FAIL  {f} can be written by group or others, or is not {getpass.getuser()}'s: the runner refuses "
               f"every tag (chmod 600 {f})"]
        self.assertEqual(self.check("approvals")[1], bad)
        f.chmod(0o600)
        link = self.home / "real_signers"
        f.rename(link)
        f.symlink_to(link)                               # a link's own bits (777) are not the file's
        self.assertEqual(self.check("approvals")[1][0][:4], "PASS")


def load_tests(loader, tests, pattern):
    return parallel.Suite(tests)                 # each test runs the script in its own temporary folder


if __name__ == "__main__":
    unittest.main()
