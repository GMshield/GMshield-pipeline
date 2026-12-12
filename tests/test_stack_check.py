"""Tests for the rows of replaced credentials in tests/stack_check.sh (`stack_check.sh replaced`, security report
F5) against a stand-in for docker: what each app's container was created with, what the files hold, and what each
service answers to a value. The rest of the check needs the real stack (tests/stack_trial.sh runs it).

Run: python3 -m unittest tests.test_stack_check -v
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from gmshield_ci.config import SECRET_FILES
from tests import parallel

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tests" / "stack_check.sh"
CERTS = REPO / "deploy" / "certs.sh"
REDEPLOY = f"(cd {REPO} && python3 -m gmshield_ci redeploy %s)"
UP = f"bash {REPO}/deploy/stack.sh up"
# A stand-in for docker, as `stack_check.sh replaced` meets it:
#   $FAKE/containers/<name>  the env lines the container was created with (absent: no such container)
#   $FAKE/mounts/<name>      its secrets folder (F17 part B): the host folder, then "false" (read-only) or "true"
#                            (absent: none mounted)
#   $FAKE/accepts/<kind>     the one value that service takes now (postgres, redis-backend, redis-worker, qdrant;
#                            frontend and worker: the backend's check of that service credential)
#   $FAKE/down/<kind>        present: that service gives no answer
#   $FAKE/stopped            present: `docker inspect -f {{.State.Running}}` says no container runs
#   $FAKE/http8080, tls12    present: the backend still answers plain HTTP on 8080, or accepts TLS 1.2
#   $FAKE/tls12-unchecked    present: the TLS 1.2 probe never reaches a handshake (curl exit 6)
#   $FAKE/environ/<name>     the environment of a data container's server process, NAME=value lines (F17 part C);
#                            absent: no such process runs; holding the one line UNREADABLE: it cannot be read
#                            (`docker exec ... sh -c` prints its names, as the script run in the container does)
# Every command line it is given goes to $FAKE/argv.log. The values reach it as they reach the real probes:
# through the environment.
DOCKER = r'''#!/bin/sh
printf '%s\n' "$*" >> "$FAKE/argv.log"
case $1 in
  inspect)
    if [ "$2" = -f ]; then [ -f "$FAKE/containers/$4" ] && [ ! -e "$FAKE/stopped" ] && echo true; exit 0; fi
    [ -f "$FAKE/containers/$2" ] || exit 1
    case " $* " in
      *.Mounts*.Source*) sed -n 1p "$FAKE/mounts/$2" 2>/dev/null ;;
      *.Mounts*.RW*) sed -n 2p "$FAKE/mounts/$2" 2>/dev/null ;;
      *" --format "*) cat "$FAKE/containers/$2" ;;
    esac
    exit 0 ;;
  exec)                     # exec -u <user> <container> <command...>
    [ -f "$FAKE/containers/$4" ] || exit 1
    case " $* " in
      *" /proc/1/status "*) printf 'Name:\tserver\nUid:\t70\t70\t70\t70\nGid:\t71\t71\t71\t71\n' ;;
      *" sh -c "*)
        [ -f "$FAKE/environ/$4" ] || exit 3
        [ "$(cat "$FAKE/environ/$4")" = UNREADABLE ] && exit 4
        sed 's/=.*//' "$FAKE/environ/$4" ;;
    esac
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
      *--tls-max*) [ -e "$FAKE/tls12" ] && exit 0; [ -e "$FAKE/tls12-unchecked" ] && exit 6; exit 35 ;;
      *http://gmshield-backend:8080*) [ -e "$FAKE/http8080" ] && exit 0; exit 7 ;;
      *https://gmshield-backend:8443/actuator/health*)
        case "$*" in *other.crt*) printf 000; exit 60 ;; esac
        printf 200; exit 0 ;;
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
PROBE = "probe-now-" + "8" * 24          # Redis's health check account, in ~/stack/.env
SUPER = "super-now-" + "7" * 24          # Postgres's superuser, in ~/stack/.env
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
# The rows of security report F17 part B when every app's container holds its secrets as files.
FILE_ROWS = [row for app in ("backend", "worker", "frontend") for row in (
    f"PASS  gmshield-{app} holds no secret of its list in its environment",
    f"PASS  gmshield-{app} mounts its secrets folder read-only at /run/gmshield/secrets")]
# The rows of security report F17 part C when no data service holds a secret of the stack in its environment.
SERVERS = {"postgres": "postgres", "redis": "redis-server", "qdrant": "qdrant"}
DATA_ROWS = [row for svc, server in SERVERS.items() for row in (
    f"PASS  {svc} holds none of the data stack's secrets in its environment",
    f"PASS  {svc}: its server process ({server}) holds none of the three names in its environment")]
# What a data container holds besides (its image's and compose.yaml's own variables): no secret.
DATA_ENV = {"postgres": "POSTGRES_USER=rpg\nPOSTGRES_DB=rpg\nPGDATA=/var/lib/postgresql/18/docker\n",
            "redis": "REDIS_VERSION=8.10.4\n",
            "qdrant": "QDRANT__SERVICE__ENABLE_TLS=true\nQDRANT__TLS__CERT=/certs/tls.crt\n"}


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
        (self.stack / ".env").write_text(f"POSTGRES_PASSWORD={SUPER}\nREDIS_PROBE_PASSWORD={PROBE}\n"
                                         f"QDRANT_API_KEY={NOW['qdrant']}\n")
        (self.fake / "environ").mkdir()
        for svc, text in DATA_ENV.items():                   # each data container as compose.yaml creates it now
            (self.fake / "containers" / svc).write_text("PATH=/usr/bin\n" + text)
            (self.fake / "environ" / svc).write_text("PATH=/usr/bin\n" + text)
        (self.fake / "mounts").mkdir()
        for app, text in FILES.items():                      # each container as the pipeline creates it from today's
            (self.home / "secrets" / f"{app}.env").write_text(text)           # file: its secrets as files (F17)
            self.create(app)
        for kind, value in ACCEPTS.items():
            (self.fake / "accepts" / kind).write_text(value + "\n")

    def create(self, app, as_files=True, writable=False):
        """The container of `app` as created from its env file now: as the pipeline does since security report F17
        part B (the secrets of the app's list as files in a folder of its own), or before it (all of it in the
        environment)."""
        name = f"gmshield-{app}"
        lines = (self.home / "secrets" / f"{app}.env").read_text().splitlines()
        mount = self.fake / "mounts" / name
        mount.unlink(missing_ok=True)
        if as_files:
            folder = self.home / "run-secrets" / f"{app}-1"
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir(parents=True)
            for line in lines:
                key, value = line.split("=", 1)
                if key in SECRET_FILES[app] and value:
                    (folder / key).write_text(value + "\n")
            lines = [l for l in lines if l.split("=", 1)[0] not in SECRET_FILES[app]]
            mount.write_text(f"{folder}\n{'true' if writable else 'false'}\n")
        (self.fake / "containers" / name).write_text(IMAGE_ENV + "".join(l + "\n" for l in lines))

    def holds(self, app, key, value):
        """The container of `app` was created with another value of `key` (its env file was changed since)."""
        mount = self.fake / "mounts" / f"gmshield-{app}"
        if mount.exists() and key in SECRET_FILES[app]:
            (Path(mount.read_text().splitlines()[0]) / key).write_text(value + "\n")
            return
        f = self.fake / "containers" / f"gmshield-{app}"
        lines = [f"{key}={value}" if l.startswith(f"{key}=") else l for l in f.read_text().splitlines()]
        f.write_text("\n".join(lines) + "\n")

    def check(self, *args, **extra):
        env = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "GMSHIELD_HOME": str(self.home),
               "GMSHIELD_STACK": str(self.stack), "FAKE": str(self.fake), "LC_ALL": "C"}
        for name in ("STACK_CHECK_PREFIX", "STACK_CHECK_NETS", "STACK_CHECK_BACKEND"):
            env.pop(name, None)
        env.update(extra)
        res = subprocess.run(["bash", str(SCRIPT), *(args or ["replaced"])], capture_output=True, text=True, env=env,
                             timeout=120)
        argv = (self.fake / "argv.log").read_text() if (self.fake / "argv.log").exists() else ""
        for value in (*NOW.values(), OLD, SUPER, PROBE):   # never printed, never on a command line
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
            "PASS  the backend accepts the GMSHIELD_WORKER_CREDENTIAL that gmshield-worker and worker.env hold",
            *FILE_ROWS, *DATA_ROWS])
        self.assertEqual(res.returncode, 0, res.stdout)
        self.assertIn("20 passed, 0 failed, 0 skipped", res.stdout)
        self.assertNotIn("== Right client", res.stdout)      # `replaced` runs these rows alone

    def test_a_replaced_value_refused_and_the_new_one_accepted_and_the_container_to_redeploy(self):
        """After the rotation and `stack.sh up`: the worker's container still holds the old Redis password."""
        self.holds("worker", "GMSHIELD_REDIS_PASSWORD", OLD)
        res, rows = self.check()
        self.assertEqual(rows[2:5], [
            "PASS  redis refuses the replaced GMSHIELD_REDIS_PASSWORD that gmshield-worker still holds",
            "PASS  redis accepts the new GMSHIELD_REDIS_PASSWORD of worker.env",
            "FAIL  gmshield-worker still holds a replaced GMSHIELD_REDIS_PASSWORD: " + REDEPLOY % "worker"])
        self.assertEqual(rows[-1 - len(FILE_ROWS) - len(DATA_ROWS)], "NOTE  creating gmshield-worker again (a redeploy or a release) "
                         "gives it, from worker.env, a value it was not created with: GMSHIELD_REDIS_PASSWORD")
        self.assertEqual([r for r in rows if r.startswith("FAIL")], [rows[4]])     # the only failure
        self.assertEqual(res.returncode, 1)
        self.assertIn("21 passed, 1 failed, 0 skipped", res.stdout)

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
        self.assertIn("SKIP  gmshield-frontend is not deployed here: its secrets folder", rows)
        self.assertIn("17 passed, 0 failed, 2 skipped", res.stdout)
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

    def test_a_container_created_before_secrets_as_files_is_read_from_its_environment_and_named(self):
        """Security report F17 part B, before the one-time redeploys: the same rows of replaced credentials, read from
        the environment; the two rows of each app fail and name its redeploy."""
        for app in FILES:
            self.create(app, as_files=False)
        self.holds("worker", "GMSHIELD_REDIS_PASSWORD", OLD)
        res, rows = self.check()
        self.assertEqual(rows[2:5], [
            "PASS  redis refuses the replaced GMSHIELD_REDIS_PASSWORD that gmshield-worker still holds",
            "PASS  redis accepts the new GMSHIELD_REDIS_PASSWORD of worker.env",
            "FAIL  gmshield-worker still holds a replaced GMSHIELD_REDIS_PASSWORD: " + REDEPLOY % "worker"])
        self.assertEqual(rows[-6 - len(DATA_ROWS):-len(DATA_ROWS)], [
            "FAIL  gmshield-backend holds secrets in its environment (GMSHIELD_DB_PASSWORD GMSHIELD_FRONTEND_CREDENTIAL "
            "GMSHIELD_REDIS_PASSWORD GMSHIELD_WORKER_CREDENTIAL): " + REDEPLOY % "backend",
            "FAIL  gmshield-backend has no secrets folder at /run/gmshield/secrets: " + REDEPLOY % "backend",
            "FAIL  gmshield-worker holds secrets in its environment (GMSHIELD_QDRANT_API_KEY GMSHIELD_REDIS_PASSWORD "
            "GMSHIELD_WORKER_CREDENTIAL): " + REDEPLOY % "worker",
            "FAIL  gmshield-worker has no secrets folder at /run/gmshield/secrets: " + REDEPLOY % "worker",
            "FAIL  gmshield-frontend holds secrets in its environment (GMSHIELD_FRONTEND_CREDENTIAL): "
            + REDEPLOY % "frontend",
            "FAIL  gmshield-frontend has no secrets folder at /run/gmshield/secrets: " + REDEPLOY % "frontend"])
        self.assertEqual(res.returncode, 1)

    def test_a_writable_secrets_folder_is_a_failure(self):
        self.create("frontend", writable=True)
        res, rows = self.check()
        self.assertIn("FAIL  gmshield-frontend mounts its secrets folder writable at /run/gmshield/secrets: "
                      + REDEPLOY % "frontend", rows)
        self.assertEqual(res.returncode, 1)

    def test_files_and_settings_compared_with_the_env_file_name_only_what_changed(self):
        """An empty secret has no file, as the app reads it; a secret changed in the file since is named, from its
        file in the container's folder; the file's values are never printed."""
        backend = self.home / "secrets" / "backend.env"
        backend.write_text(backend.read_text() + "GMSHIELD_MAIL_APP_PASSWORD=\nGMSHIELD_PUBLIC_URL=https://x\n")
        self.create("backend")
        self.assertFalse((self.home / "run-secrets" / "backend-1" / "GMSHIELD_MAIL_APP_PASSWORD").exists())
        res, rows = self.check()
        self.assertEqual([r for r in rows if r.startswith(("NOTE", "FAIL"))], [])
        self.assertEqual(res.returncode, 0, res.stdout)
        backend.write_text(backend.read_text().replace("GMSHIELD_MAIL_APP_PASSWORD=\n",
                                                       "GMSHIELD_MAIL_APP_PASSWORD=" + "7" * 16 + "\n"))
        res, rows = self.check()
        self.assertEqual([r for r in rows if r.startswith("NOTE")], [
            "NOTE  creating gmshield-backend again (a redeploy or a release) gives it, from backend.env, a value it was "
            "not created with: GMSHIELD_MAIL_APP_PASSWORD"])
        self.assertNotIn("7" * 16, res.stdout + res.stderr)

    def test_lists_that_cannot_be_read_are_one_failure_before_both_uses(self):
        (self.bin / "python3").write_text("#!/bin/sh\necho 'ModuleNotFoundError' >&2\nexit 1\n")
        (self.bin / "python3").chmod(0o755)
        res, rows = self.check()
        failures = [r for r in rows if r.startswith("FAIL")]
        self.assertEqual(len(failures), 1, rows)
        self.assertTrue(failures[0].startswith("FAIL  cannot read the apps' secret lists from "))
        self.assertEqual(rows[0], failures[0])                      # before the comparison and the F17 rows
        self.assertFalse([r for r in rows if "secrets folder" in r])
        self.assertNotIn("ModuleNotFoundError", res.stdout)
        self.assertEqual(res.returncode, 1)

    def test_a_trial_copy_skips_the_secrets_folder_rows(self):
        res, rows = self.check(STACK_CHECK_PREFIX="trial-")
        self.assertIn("SKIP  the apps' secrets folders: this run checks a copy of the stack (containers 'trial-*', "
                      "networks 'gmshield-*'), not production", rows)
        self.assertFalse([r for r in rows if "secrets folder read-only" in r])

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

    # ---------- the data stack's secrets (security report F17 part C) ----------
    def test_containers_created_before_part_c_fail_with_the_names_and_the_command(self):
        """The compose.yaml before F17 part C passed the three as variables: until `stack.sh up` creates the three
        again, each fails and names its variable (never its value) and the command."""
        before = {"postgres": f"POSTGRES_PASSWORD={SUPER}\n", "redis": f"REDISCLI_AUTH={PROBE}\n",
                  "qdrant": f"QDRANT__SERVICE__API_KEY={NOW['qdrant']}\n"}
        for svc, line in before.items():
            # Postgres's server never holds it: the image's entrypoint unsets every POSTGRES_ variable first.
            for folder in ("containers",) if svc == "postgres" else ("containers", "environ"):
                with (self.fake / folder / svc).open("a") as f:
                    f.write(line)
        res, rows = self.check()
        self.assertEqual(rows[-len(DATA_ROWS):], [
            f"FAIL  postgres holds the data stack's secrets in its environment (POSTGRES_PASSWORD): {UP}",
            "PASS  postgres: its server process (postgres) holds none of the three names in its environment",
            f"FAIL  redis holds the data stack's secrets in its environment (REDISCLI_AUTH): {UP}",
            f"FAIL  redis: its server process (redis-server) holds REDISCLI_AUTH in its environment: {UP}",
            f"FAIL  qdrant holds the data stack's secrets in its environment (QDRANT__SERVICE__API_KEY): {UP}",
            f"FAIL  qdrant: its server process (qdrant) holds QDRANT__SERVICE__API_KEY in its environment: {UP}"])
        self.assertEqual(res.returncode, 1)

    def test_a_value_of_the_stack_under_another_name_is_named(self):
        """Compared by value too: a value that holds a secret, under any other name, is found; only its name is printed."""
        with (self.fake / "containers" / "qdrant").open("a") as f:
            f.write(f"SOME_KEY={NOW['qdrant']}\nOTHER=prefix-{PROBE}-suffix\n")
        with (self.fake / "containers" / "redis").open("a") as f:
            f.write("UNRELATED=super-now\n")                   # a part of a value, not the value
        res, rows = self.check()
        self.assertIn(f"FAIL  qdrant holds the data stack's secrets in its environment (OTHER SOME_KEY): {UP}", rows)
        self.assertIn("PASS  redis holds none of the data stack's secrets in its environment", rows)
        self.assertEqual(res.returncode, 1)

    def test_a_server_that_does_not_run_or_cannot_be_read_and_a_missing_container(self):
        (self.fake / "environ" / "qdrant").unlink()
        (self.fake / "environ" / "redis").write_text("UNREADABLE\n")
        (self.fake / "containers" / "postgres").unlink()
        res, rows = self.check()
        self.assertEqual(rows[-len(DATA_ROWS) + 1:], [
            f"FAIL  postgres does not exist: {UP}",
            "PASS  redis holds none of the data stack's secrets in its environment",
            "FAIL  redis: cannot read the environment of its server process (redis-server)",
            "PASS  qdrant holds none of the data stack's secrets in its environment",
            "FAIL  qdrant: no process named qdrant runs in it (is it running?)"])
        self.assertEqual(res.returncode, 1)

    def test_the_server_s_environment_is_read_as_the_server_s_user_and_only_names_leave_the_container(self):
        self.check()
        log = (self.fake / "argv.log").read_text()
        self.assertEqual(re.findall(r"(?m)^exec -u (\S+) (\S+) cat /proc/1/status$", log),
                         [("0", svc) for svc in SERVERS])
        scripts = re.findall(r"(?ms)^exec -u (\S+) (\S+) sh -c (.*?)\bexit 3 (\S+)$", log)   # the script spans lines
        self.assertEqual([(user, c, server) for user, c, _, server in scripts],
                         [("70:71", svc, server) for svc, server in SERVERS.items()])
        for *_, script, _ in scripts:
            self.assertIn('sed "s/=.*//"', script)           # inside the container: names only come out

    def test_a_trial_copy_checks_its_own_data_containers(self):
        for svc in SERVERS:
            for folder in ("containers", "environ"):
                (self.fake / folder / svc).rename(self.fake / folder / f"trial-{svc}")
        res, rows = self.check(STACK_CHECK_PREFIX="trial-", STACK_CHECK_NETS="gmtrial-")
        self.assertEqual(rows[-len(DATA_ROWS):], [r.replace(f"  {svc}", f"  trial-{svc}", 1)
                                                  for svc in SERVERS for r in DATA_ROWS if f"  {svc}" in r])

    def test_usage(self):
        res, _ = self.check("everything")
        self.assertEqual(res.returncode, 2)
        self.assertIn("[replaced|left|https]", res.stderr)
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
                                  "worker.env.bak (compare each with its live file, then delete it: docs/secrets.md, "
                                  "\"Secrets left behind\")")
        self.assertEqual(rows[3], f"FAIL  old copies in {self.stack}: .env~ redis-users.acl.bak (compare each with its "
                                  "live file, then delete it: docs/secrets.md, \"Secrets left behind\")")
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


class HttpsRowsTest(StackCheckCase):
    """`stack_check.sh https` (L9 part B): the backend over verified HTTPS from both callers' networks, and nothing
    on 8080."""

    HTTPS_ROWS = [
        "PASS  backend: HTTPS health with the frontend's authority file, from gmshield-app",
        "PASS  backend: another authority is refused, from gmshield-app",
        "PASS  backend: HTTPS health with the worker's authority file, from gmshield-work",
        "PASS  backend: another authority is refused, from gmshield-work",
        "PASS  backend: TLS 1.2 is refused",
        "PASS  backend: /api/v1 over HTTPS needs the frontend's credential",
        "PASS  backend: /internal/v1 over HTTPS needs the worker's credential"]

    def setUp(self):
        super().setUp()
        for client in ("frontend", "worker"):                # each caller's copy of the authority's certificate
            (self.home / "certs" / client).mkdir(parents=True)
            (self.home / "certs" / client / "ca.crt").write_text("authority")

    def test_a_backend_with_https_only_passes_every_row(self):
        res, rows = self.check("https")
        self.assertEqual(rows, self.HTTPS_ROWS + [
            "PASS  backend: nothing answers on gmshield-backend:8080, from gmshield-app",
            "PASS  backend: nothing answers on gmshield-backend:8080, from gmshield-work",
            "PASS  frontend.env: the backend's address is HTTPS",
            "PASS  gmshield-frontend calls the backend over HTTPS",
            "PASS  worker.env: the backend's address is HTTPS",
            "PASS  gmshield-worker calls the backend over HTTPS"])
        self.assertEqual(res.returncode, 0)
        argv = (self.fake / "argv.log").read_text()
        self.assertNotIn(" -k ", argv)
        self.assertNotIn("--insecure", argv)

    def test_a_backend_released_before_part_b_fails_only_the_8080_rows_with_their_message(self):
        (self.fake / "http8080").touch()
        res, rows = self.check("https")
        self.assertEqual([r for r in rows if r.startswith("FAIL")], [
            f"FAIL  backend: gmshield-backend:8080 still answers from gmshield-{n} (expected until the backend "
            "release with L9 part B)" for n in ("app", "work")])
        self.assertEqual(rows[:7], self.HTTPS_ROWS)
        self.assertEqual(res.returncode, 1)

    def test_a_caller_created_before_the_move_must_be_redeployed_before_the_backend_release(self):
        self.holds("worker", "GMSHIELD_BACKEND_URL", "http://gmshield-backend:8080")
        (self.fake / "containers" / "gmshield-frontend").unlink()
        res, rows = self.check("https")
        self.assertIn("FAIL  gmshield-worker does not call https://gmshield-backend:8443: redeploy worker before the "
                      "backend release", rows)
        self.assertIn("SKIP  gmshield-frontend is not deployed here: its backend address", rows)
        self.assertEqual(res.returncode, 1)

    def test_a_missing_authority_file_is_named_and_never_mounted(self):
        (self.home / "certs" / "worker" / "ca.crt").unlink()
        res, rows = self.check("https")
        self.assertIn(f"FAIL  backend: HTTPS health from gmshield-work: {self.home}/certs/worker/ca.crt missing", rows)
        self.assertNotIn(f"{self.home}/certs/worker/ca.crt:", (self.fake / "argv.log").read_text())
        self.assertEqual(res.returncode, 1)

    def test_tls_12_an_http_address_and_a_stopped_backend(self):
        (self.fake / "tls12").touch()
        worker = self.home / "secrets" / "worker.env"
        worker.write_text(worker.read_text().replace("https://gmshield-backend:8443", "http://gmshield-backend:8080"))
        res, rows = self.check("https")
        self.assertIn("FAIL  backend: TLS 1.2 was accepted", rows)
        self.assertIn("FAIL  worker.env: the backend's address is not HTTPS (rerun deploy/data-credentials.sh)", rows)
        self.assertEqual(res.returncode, 1)
        (self.fake / "tls12").unlink()
        (self.fake / "tls12-unchecked").touch()                 # no handshake at all: not a refusal
        res, rows = self.check("https")
        self.assertIn("FAIL  backend: TLS 1.2 could not be checked (curl exit 6)", rows)
        (self.fake / "stopped").touch()
        res, rows = self.check("https")
        self.assertEqual(rows, ["SKIP  gmshield-backend is not running here: the backend's HTTPS rows"])
        self.assertEqual(res.returncode, 0)


def load_tests(loader, tests, pattern):
    return parallel.Suite(tests)                 # each test runs the script in its own temporary folder


if __name__ == "__main__":
    unittest.main()
