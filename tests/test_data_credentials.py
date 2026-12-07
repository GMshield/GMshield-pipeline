"""Tests for deploy/data-credentials.sh in a temporary GMSHIELD_HOME and GMSHIELD_STACK.

Run: python3 -m unittest tests.test_data_credentials -v
"""
import base64
import fcntl
import hashlib
import json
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
HTTP = "http://gmshield-backend:8080"
HTTPS = "https://gmshield-backend:8443"
SCRIPT = REPO / "deploy" / "data-credentials.sh"
SECRET_KEYS = {
    "stack/.env": ["POSTGRES_PASSWORD", "REDIS_PROBE_PASSWORD", "QDRANT_API_KEY"],
    "gmshield-ci/secrets/backend.env": ["GMSHIELD_DB_PASSWORD", "GMSHIELD_REDIS_PASSWORD", "GMSHIELD_FRONTEND_CREDENTIAL",
                                        "GMSHIELD_WORKER_CREDENTIAL"],
    "gmshield-ci/secrets/worker.env": ["GMSHIELD_REDIS_PASSWORD", "GMSHIELD_QDRANT_API_KEY", "GMSHIELD_WORKER_CREDENTIAL"],
}
BACKEND, WORKER, FRONTEND = (f"gmshield-ci/secrets/{n}.env" for n in ("backend", "worker", "frontend"))
STACK_ENV, ACL = "stack/.env", "stack/redis-users.acl"
# rotate <name>: the files and keys that hold the credential, its Redis account, and the commands it must print
ROTATIONS = {
    "frontend-credential": ([(BACKEND, "GMSHIELD_FRONTEND_CREDENTIAL"), (FRONTEND, "GMSHIELD_FRONTEND_CREDENTIAL")],
                            None, ["redeploy backend)", "stack_check.sh replaced", "redeploy frontend)"]),
    "worker-credential": ([(BACKEND, "GMSHIELD_WORKER_CREDENTIAL"), (WORKER, "GMSHIELD_WORKER_CREDENTIAL")],
                          None, ["redeploy backend)", "stack_check.sh replaced", "redeploy worker)"]),
    "db-password": ([(BACKEND, "GMSHIELD_DB_PASSWORD")], None,
                    ["stack.sh up", "stack_check.sh replaced", "redeploy backend)"]),
    "redis-backend": ([(BACKEND, "GMSHIELD_REDIS_PASSWORD")], "backend",
                      ["stack.sh up", "stack_check.sh replaced", "redeploy backend)"]),
    "redis-worker": ([(WORKER, "GMSHIELD_REDIS_PASSWORD")], "worker",
                     ["stack.sh up", "stack_check.sh replaced", "redeploy worker)"]),
    "redis-probe": ([(STACK_ENV, "REDIS_PROBE_PASSWORD")], "probe", ["stack.sh up", "stack_check.sh"]),
    "qdrant-key": ([(STACK_ENV, "QDRANT_API_KEY"), (WORKER, "GMSHIELD_QDRANT_API_KEY")], None,
                   ["stack.sh up", "stack_check.sh replaced", "redeploy worker)"]),
}
# What is down meanwhile, in the words the rotation prints and the README's table uses.
DOWN = {
    "frontend-credential": ["the backend restarts, then refuses the frontend until it is created again"],
    "worker-credential": ["questions and ingestion fail until the worker is back: the backend refuses its calls"],
    "db-password": ["Postgres refuses every new connection of the running backend"],
    "redis-backend": ["creates Redis again and restarts the backend, which Redis refuses until it is created again"],
    "redis-worker": ["restarts the backend (Redis is created again)",
                     "questions and ingestion wait until the worker is back: Redis refuses it"],
    "redis-probe": ["restarts the backend (Redis is created again)",
                    "No app holds this one: Redis's own health check does"],
    "qdrant-key": ["restarts the backend (Qdrant is created again)",
                   "indexing and search fail until the worker is back: Qdrant refuses it"],
}
README = " ".join((Path(__file__).resolve().parent.parent / "README.md").read_text().split())
# Every program the script starts. A test that wraps them sees each command line the script ever built.
TOOLS = ["openssl", "sha256sum", "sed", "tail", "install", "chmod", "dirname", "mktemp", "mv", "cat", "cut", "grep",
         "rm", "id", "flock", "sync", "python3", "date"]
MASTER, PREVIOUS, INDEX = "GMSHIELD_VAULT_MASTER_KEY", "GMSHIELD_VAULT_PREVIOUS_MASTER_KEY", "GMSHIELD_VAULT_INDEX_KEY"
STARTED = "2026-12-07T10:00:00.123456789Z"


def env_file(path: Path) -> dict:
    return dict(l.split("=", 1) for l in path.read_text().splitlines() if "=" in l)


class DataCredentialsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        # A stand-in for docker: `docker inspect gmshield-backend` prints the settings in backend-container.env (or,
        # asked for its state, the line in backend-state, "true <STARTED>" by default; asked for its mounts, the
        # folder named in backend-mount, its secrets folder of F17 part B, if any), `docker logs --since <time>
        # gmshield-backend` prints backend.log; both fail as for a container that does not exist when there is no
        # backend-container.env. Every call's arguments go to docker.args. The real docker is never asked.
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.deployed = self.base / "backend-container.env"
        self.state = self.base / "backend-state"
        self.backend_log = self.base / "backend.log"
        self.docker_args = self.base / "docker.args"
        self.mounted = self.base / "backend-mount"
        stub = self.bin / "docker"
        stub.write_text(
            '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$DOCKER_ARGS"\n[ -f "$DEPLOYED" ] || exit 1\n'
            'case "$1" in\n'
            '  inspect) [ "$2" = gmshield-backend ] || exit 1\n'
            f'    case "$*" in *State.Running*) cat "$STATE" 2>/dev/null || echo "true {STARTED}"; exit 0 ;;\n'
            '      *Mounts*) cat "$MOUNTED" 2>/dev/null; exit 0 ;; esac\n'
            '    cat "$DEPLOYED"; exit 0 ;;\n'
            '  logs) [ "$2" = --since ] && [ "$4" = gmshield-backend ] || exit 1\n'
            '    cat "$BACKEND_LOG" 2>/dev/null; echo "docker says: on standard error" >&2; exit 0 ;;\n'
            'esac\nexit 1\n')
        stub.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args, **extra):
        env = {**os.environ, "GMSHIELD_HOME": str(self.base / "gmshield-ci"),
               "GMSHIELD_STACK": str(self.base / "stack"), "LC_ALL": "C",
               "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "DEPLOYED": str(self.deployed),
               "STATE": str(self.state), "BACKEND_LOG": str(self.backend_log), "DOCKER_ARGS": str(self.docker_args),
               "MOUNTED": str(self.mounted), **extra}
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=60)

    def ok(self):
        res = self.run_script()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def digests(self) -> dict:
        return {str(f.relative_to(self.base)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in sorted(self.base.rglob("*")) if f.is_file() and f != self.docker_args}   # docker's calls

    def addresses(self) -> dict:
        return {name: env_file(self.base / f"gmshield-ci/secrets/{name}.env")["GMSHIELD_BACKEND_URL"]
                for name in ("frontend", "worker")}

    def serve_https(self, port="8443"):
        self.deployed.write_text(f"GMSHIELD_PUBLIC_URL=https://app.example\nGMSHIELD_VAULT_MASTER_KEY=deployed-secret\n"
                                 f"GMSHIELD_HTTPS_PORT={port}\n")

    def test_the_backend_address_is_http_until_the_deployed_backend_serves_https(self):
        res = self.ok()                                                     # no backend container at all
        self.assertEqual(self.addresses(), {"frontend": HTTP, "worker": HTTP})
        self.assertIn("GMSHIELD_BACKEND_URL: written (HTTP: the deployed backend does not serve HTTPS yet)", res.stdout)
        self.deployed.write_text("GMSHIELD_PUBLIC_URL=http://localhost:3000\n")   # a backend without the port
        before = self.digests()
        self.ok()
        self.assertEqual({k: v for k, v in self.digests().items() if k != "backend-container.env"},
                         {k: v for k, v in before.items() if k != "backend-container.env"})
        self.serve_https("8444")                                            # another port is not the address written
        self.ok()
        self.assertEqual(self.addresses(), {"frontend": HTTP, "worker": HTTP})

    def test_a_rerun_moves_both_addresses_to_https_once_the_deployed_backend_serves_it(self):
        self.ok()
        frontend = self.base / "gmshield-ci/secrets/frontend.env"
        worker = self.base / "gmshield-ci/secrets/worker.env"
        kept = {f: {k: v for k, v in env_file(f).items() if k != "GMSHIELD_BACKEND_URL"} for f in (frontend, worker)}
        self.serve_https()
        res = self.ok()
        self.assertEqual(self.addresses(), {"frontend": HTTPS, "worker": HTTPS})
        self.assertEqual(res.stdout.count("GMSHIELD_BACKEND_URL: moved to HTTPS"), 2)
        for f in (frontend, worker):                                        # nothing else changed, one line, mode 600
            self.assertEqual({k: v for k, v in env_file(f).items() if k != "GMSHIELD_BACKEND_URL"}, kept[f])
            self.assertEqual(f.read_text().count("GMSHIELD_BACKEND_URL="), 1)
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            self.assertEqual([x.name for x in f.parent.iterdir() if x.name.startswith(f.name + ".")], [])
        self.assertNotIn("deployed-secret", res.stdout + res.stderr)        # the container's settings are never printed
        before = self.digests()
        res = self.ok()
        self.assertEqual(self.digests(), before)
        self.assertEqual(res.stdout.count("GMSHIELD_BACKEND_URL: already done (HTTPS)"), 2)

    def test_a_new_server_whose_backend_serves_https_writes_https_at_once(self):
        self.serve_https()
        self.ok()
        self.assertEqual(self.addresses(), {"frontend": HTTPS, "worker": HTTPS})

    def test_an_address_edited_by_hand_is_kept(self):
        self.ok()
        worker = self.base / "gmshield-ci/secrets/worker.env"
        worker.write_text(worker.read_text().replace(HTTP, "http://gm27-backend:8080"))
        self.serve_https()
        res = self.ok()
        self.assertEqual(self.addresses(), {"frontend": HTTPS, "worker": "http://gm27-backend:8080"})
        self.assertIn("GMSHIELD_BACKEND_URL: kept (edited by hand)", res.stdout)

    def test_an_https_address_is_kept_and_named_when_the_deployed_backend_stopped_serving_it(self):
        self.serve_https()
        self.ok()
        self.deployed.unlink()                                              # the backend rolled back, or is gone
        before = self.digests()
        res = self.ok()
        self.assertEqual(self.digests(), before)
        self.assertEqual(res.stdout.count("kept (HTTPS), but the deployed backend does not serve HTTPS"), 2)

    def test_every_secret_is_random_32_bytes_mode_600_and_never_printed(self):
        res = self.ok()
        seen = set()
        for rel, keys in SECRET_KEYS.items():
            f = self.base / rel
            self.assertEqual(f.stat().st_mode & 0o777, 0o600, rel)
            values = env_file(f)
            for k in keys:
                self.assertRegex(values[k], r"^[0-9a-f]{64}$", k)
                self.assertNotIn(values[k], res.stdout + res.stderr)
                seen.add(values[k])
        # one credential per client: only the Qdrant key (Qdrant and the worker), the worker's credential (backend
        # and worker) and the frontend's service credential (backend and frontend, the latter outside this list)
        # are shared
        self.assertEqual(len(seen), 8)
        self.assertEqual(env_file(self.base / "stack/.env")["QDRANT_API_KEY"],
                         env_file(self.base / "gmshield-ci/secrets/worker.env")["GMSHIELD_QDRANT_API_KEY"])
        self.assertEqual((self.base / "gmshield-ci/secrets").stat().st_mode & 0o777, 0o700)

    def test_vault_keys_are_32_random_bytes_in_base64_distinct_and_never_printed(self):
        res = self.ok()
        b = env_file(self.base / "gmshield-ci/secrets/backend.env")
        keys = [b["GMSHIELD_VAULT_MASTER_KEY"], b["GMSHIELD_VAULT_INDEX_KEY"]]
        for k in keys:
            self.assertEqual(len(base64.b64decode(k, validate=True)), 32)
            self.assertNotIn(k, res.stdout + res.stderr)
        self.assertNotEqual(keys[0], keys[1])
        self.assertIn("GMSHIELD_VAULT_MASTER_KEY: generated", res.stdout)

    def test_an_existing_vault_key_is_never_replaced(self):
        b = self.base / "gmshield-ci/secrets/backend.env"
        b.parent.mkdir(parents=True)
        kept = base64.b64encode(bytes(range(32))).decode()
        b.write_text(f"GMSHIELD_VAULT_MASTER_KEY={kept}\n")
        res = self.ok()
        self.assertEqual(env_file(b)["GMSHIELD_VAULT_MASTER_KEY"], kept)
        self.assertIn("GMSHIELD_VAULT_MASTER_KEY: already done", res.stdout)

    def test_the_azure_openai_key_and_url_are_named_until_both_are_entered_by_hand(self):
        res = self.ok()
        self.assertIn("note: GMSHIELD_AZURE_OPENAI_API_KEY and GMSHIELD_AZURE_OPENAI_BASE_URL", res.stdout)
        self.assertNotIn("GMSHIELD_ANTHROPIC_API_KEY", res.stdout)
        w = self.base / "gmshield-ci/secrets/worker.env"
        self.assertNotIn("GMSHIELD_AZURE_OPENAI_API_KEY", env_file(w))
        w.write_text(w.read_text() + "GMSHIELD_AZURE_OPENAI_API_KEY=azure-key-entered-by-hand\n")
        self.assertIn("GMSHIELD_AZURE_OPENAI_BASE_URL", self.ok().stdout)
        w.write_text(w.read_text() + "GMSHIELD_AZURE_OPENAI_BASE_URL=https://res.openai.azure.com/openai/v1/\n")
        res = self.ok()
        self.assertNotIn("GMSHIELD_AZURE_OPENAI", res.stdout)
        self.assertNotIn("azure-key-entered-by-hand", res.stdout + res.stderr)

    def test_google_client_gets_empty_placeholders_that_are_never_overwritten(self):
        b = self.base / "gmshield-ci/secrets/backend.env"
        res = self.ok()
        values = env_file(b)
        for key in ("GMSHIELD_GOOGLE_CLIENT_ID", "GMSHIELD_GOOGLE_CLIENT_SECRET"):
            self.assertEqual(values[key], "", key)
            self.assertIn(f"{key}: placeholder added; enter it by hand", res.stdout)
        # Still empty on a rerun: said again, and no second line.
        res = self.ok()
        self.assertIn("GMSHIELD_GOOGLE_CLIENT_ID: still empty; enter it by hand", res.stdout)
        self.assertEqual(b.read_text().count("GMSHIELD_GOOGLE_CLIENT_ID="), 1)
        # Entered by hand: kept as it is, never printed.
        text = b.read_text().replace("GMSHIELD_GOOGLE_CLIENT_ID=\n", "GMSHIELD_GOOGLE_CLIENT_ID=123-abc.apps.googleusercontent.com\n")
        text = text.replace("GMSHIELD_GOOGLE_CLIENT_SECRET=\n", "GMSHIELD_GOOGLE_CLIENT_SECRET=secret-entered-by-hand\n")
        b.write_text(text)
        before = self.digests()
        res = self.ok()
        self.assertEqual(self.digests(), before)
        self.assertEqual(env_file(b)["GMSHIELD_GOOGLE_CLIENT_SECRET"], "secret-entered-by-hand")
        self.assertIn("GMSHIELD_GOOGLE_CLIENT_SECRET: already done (entered by hand)", res.stdout)
        self.assertNotIn("secret-entered-by-hand", res.stdout + res.stderr)
        self.assertNotIn("123-abc", res.stdout + res.stderr)
        self.assertEqual(b.stat().st_mode & 0o777, 0o600)

    def test_mail_app_password_gets_an_empty_placeholder_that_is_never_overwritten(self):
        b = self.base / "gmshield-ci/secrets/backend.env"
        res = self.ok()
        self.assertEqual(env_file(b)["GMSHIELD_MAIL_APP_PASSWORD"], "")
        self.assertIn("GMSHIELD_MAIL_APP_PASSWORD: placeholder added; enter it by hand "
                      "(needed before GMSHIELD_PASSWORD_SIGN_UP=true)", res.stdout)
        res = self.ok()
        self.assertIn("GMSHIELD_MAIL_APP_PASSWORD: still empty; enter it by hand", res.stdout)
        self.assertEqual(b.read_text().count("GMSHIELD_MAIL_APP_PASSWORD="), 1)
        # Entered by hand (Gmail shows it in four groups): kept as it is, never printed.
        b.write_text(b.read_text().replace("GMSHIELD_MAIL_APP_PASSWORD=\n",
                                           "GMSHIELD_MAIL_APP_PASSWORD=wxyz wxyz wxyz wxyz\n"))
        before = self.digests()
        res = self.ok()
        self.assertEqual(self.digests(), before)
        self.assertEqual(env_file(b)["GMSHIELD_MAIL_APP_PASSWORD"], "wxyz wxyz wxyz wxyz")
        self.assertIn("GMSHIELD_MAIL_APP_PASSWORD: already done (entered by hand)", res.stdout)
        self.assertNotIn("wxyz", res.stdout + res.stderr)
        self.assertEqual(b.stat().st_mode & 0o777, 0o600)

    def test_backend_settings_use_its_own_accounts_and_verified_tls(self):
        self.ok()
        b = env_file(self.base / "gmshield-ci/secrets/backend.env")
        self.assertEqual(b["GMSHIELD_DB_URL"], "jdbc:postgresql://postgres:5432/gmshield"
                                               "?sslmode=verify-full&sslrootcert=/run/gmshield/certs/ca.crt")
        self.assertEqual(b["GMSHIELD_DB_USER"], "gmshield_backend")
        self.assertEqual(b["GMSHIELD_REDIS_USERNAME"], "backend")
        self.assertEqual(env_file(self.base / "gmshield-ci/secrets/worker.env")["GMSHIELD_REDIS_USERNAME"], "worker")
        self.assertEqual(env_file(self.base / "gmshield-ci/secrets/frontend.env")["GMSHIELD_BACKEND_URL"],
                         "http://gmshield-backend:8080")

    def test_redis_accounts_hold_hashes_and_least_privilege(self):
        self.ok()
        acl = (self.base / "stack/redis-users.acl").read_text()
        self.assertEqual((self.base / "stack/redis-users.acl").stat().st_mode & 0o777, 0o600)
        users = {l.split()[1]: l for l in acl.splitlines()}
        self.assertEqual(sorted(users), ["backend", "default", "probe", "worker"])
        self.assertIn(" off ", users["default"] + " ")
        for name, (rel, key) in {"backend": ("gmshield-ci/secrets/backend.env", "GMSHIELD_REDIS_PASSWORD"),
                                 "worker": ("gmshield-ci/secrets/worker.env", "GMSHIELD_REDIS_PASSWORD"),
                                 "probe": ("stack/.env", "REDIS_PROBE_PASSWORD")}.items():
            pw = env_file(self.base / rel)[key]
            self.assertIn("#" + hashlib.sha256(pw.encode()).hexdigest(), users[name])
            self.assertNotIn(pw, acl)
        self.assertIn("~gmshield:*", users["backend"])
        worker = users["worker"].split()
        self.assertEqual([w for w in worker if w.startswith("~")],
                         ["~gmshield:work:interactive", "~gmshield:work:ingestion"])
        self.assertEqual([w for w in worker if w[0] in "+-"],
                         ["-@all", "+auth", "+hello", "+ping", "+xreadgroup", "+xack", "+xautoclaim", "+xclaim",
                          "+xpending"])
        self.assertEqual([w for w in users["probe"].split() if w[0] in "+-"], ["-@all", "+ping"])

    def test_rerun_keeps_every_value_and_says_already_done(self):
        self.ok()
        before = self.digests()
        res = self.ok()
        self.assertEqual(self.digests(), before)
        self.assertNotIn("generated", res.stdout)
        self.assertNotIn("written", res.stdout)
        self.assertGreaterEqual(res.stdout.count("already done"), 19)

    def test_an_existing_secret_is_kept(self):
        stack = self.base / "stack"
        stack.mkdir()
        (stack / ".env").write_text("POSTGRES_PASSWORD=kept-from-before\n")
        self.ok()
        values = env_file(stack / ".env")
        self.assertEqual(values["POSTGRES_PASSWORD"], "kept-from-before")
        self.assertRegex(values["REDIS_PROBE_PASSWORD"], r"^[0-9a-f]{64}$")

    def test_a_qdrant_key_that_differs_between_server_and_worker_is_refused(self):
        self.ok()
        w = self.base / "gmshield-ci/secrets/worker.env"
        w.write_text(re.sub(r"GMSHIELD_QDRANT_API_KEY=.*", "GMSHIELD_QDRANT_API_KEY=other", w.read_text()))
        res = self.run_script()
        self.assertEqual(res.returncode, 1)
        self.assertIn("differs", res.stderr)
        self.assertNotIn("other", res.stdout + res.stderr)

    def test_the_frontend_credential_is_one_secret_in_backend_and_frontend_env(self):
        res = self.ok()
        backend = env_file(self.base / "gmshield-ci/secrets/backend.env")["GMSHIELD_FRONTEND_CREDENTIAL"]
        frontend_env = self.base / "gmshield-ci/secrets/frontend.env"
        self.assertRegex(backend, r"^[0-9a-f]{64}$")
        self.assertEqual(env_file(frontend_env)["GMSHIELD_FRONTEND_CREDENTIAL"], backend)
        self.assertEqual(frontend_env.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(backend, res.stdout + res.stderr)
        self.assertIn("GMSHIELD_FRONTEND_CREDENTIAL: generated", res.stdout)
        self.assertIn("GMSHIELD_FRONTEND_CREDENTIAL: copied from", res.stdout)
        # A rerun keeps it; a frontend.env whose credential differs is refused without printing either.
        self.ok()
        self.assertEqual(env_file(frontend_env)["GMSHIELD_FRONTEND_CREDENTIAL"], backend)
        frontend_env.write_text(re.sub(r"GMSHIELD_FRONTEND_CREDENTIAL=.*", "GMSHIELD_FRONTEND_CREDENTIAL=other-value",
                                       frontend_env.read_text()))
        res = self.run_script()
        self.assertEqual(res.returncode, 1)
        self.assertIn("GMSHIELD_FRONTEND_CREDENTIAL", res.stderr)
        self.assertIn("differs", res.stderr)
        self.assertNotIn("other-value", res.stdout + res.stderr)
        self.assertNotIn(backend, res.stdout + res.stderr)

    def test_the_worker_credential_is_one_secret_in_backend_and_worker_env(self):
        res = self.ok()
        backend = env_file(self.base / "gmshield-ci/secrets/backend.env")["GMSHIELD_WORKER_CREDENTIAL"]
        worker_env = self.base / "gmshield-ci/secrets/worker.env"
        self.assertRegex(backend, r"^[0-9a-f]{64}$")
        self.assertEqual(env_file(worker_env)["GMSHIELD_WORKER_CREDENTIAL"], backend)
        self.assertNotEqual(backend, env_file(self.base / "gmshield-ci/secrets/backend.env")["GMSHIELD_FRONTEND_CREDENTIAL"])
        self.assertNotIn(backend, res.stdout + res.stderr)
        self.assertIn("GMSHIELD_WORKER_CREDENTIAL: generated", res.stdout)
        self.assertIn("GMSHIELD_WORKER_CREDENTIAL: copied from", res.stdout)
        # A rerun keeps it; a worker.env whose credential differs is refused without printing either.
        self.ok()
        self.assertEqual(env_file(worker_env)["GMSHIELD_WORKER_CREDENTIAL"], backend)
        worker_env.write_text(re.sub(r"GMSHIELD_WORKER_CREDENTIAL=.*", "GMSHIELD_WORKER_CREDENTIAL=other-value",
                                     worker_env.read_text()))
        res = self.run_script()
        self.assertEqual(res.returncode, 1)
        self.assertIn("GMSHIELD_WORKER_CREDENTIAL", res.stderr)
        self.assertIn("differs", res.stderr)
        self.assertNotIn("other-value", res.stdout + res.stderr)
        self.assertNotIn(backend, res.stdout + res.stderr)

    def test_usage(self):
        self.assertEqual(self.run_script("--force").returncode, 2)

    # ---------- rotate <name> (security report F5) ----------

    def rotate(self, name, **extra):
        res = self.run_script("rotate", name, **extra)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def secrets(self) -> set:
        """Every secret value the files hold now."""
        found = set()
        for rel in (BACKEND, WORKER, FRONTEND, STACK_ENV):
            f = self.base / rel
            if f.exists():
                found |= {v for k, v in env_file(f).items() if v and re.search("PASSWORD|CREDENTIAL|KEY|SECRET", k)}
        return found

    def staged(self) -> list:
        return sorted(str(f.relative_to(self.base)) for f in self.base.rglob("*.rotating"))

    def wrap_tools(self) -> Path:
        """Each program the script starts, behind a wrapper that writes its arguments down first."""
        log = self.base / "argv.log"
        for tool in TOOLS:
            real = shutil.which(tool)
            self.assertTrue(real, tool)
            w = self.bin / tool
            w.write_text(f'#!/bin/sh\nprintf \'%s\\n\' "{tool} $*" >> "{log}"\nexec "{real}" "$@"\n')
            w.chmod(0o755)
        return log

    def kill_at(self, tool: str, call: int, signal: str) -> dict:
        """A stand-in for `tool` that sends the script a signal instead of running, at its call number `call`."""
        real, count = shutil.which(tool), self.base / f"{tool}.count"
        (self.bin / tool).write_text(
            f'#!/bin/sh\nn=$(($(cat "{count}" 2>/dev/null || echo 0) + 1)); echo "$n" > "{count}"\n'
            f'if [ "$n" = "$KILL_AT" ]; then kill -{signal} "$PPID"; exit 1; fi\nexec "{real}" "$@"\n')
        (self.bin / tool).chmod(0o755)
        return {"KILL_AT": str(call)}

    def signal_at(self, tool: str, call: int, signal: str) -> dict:
        """A stand-in for `tool` that sends the script a signal at its call number `call`, and then runs."""
        real, count = shutil.which(tool), self.base / f"{tool}.count"
        (self.bin / tool).write_text(
            f'#!/bin/sh\nn=$(($(cat "{count}" 2>/dev/null || echo 0) + 1)); echo "$n" > "{count}"\n'
            f'if [ "$n" = "$KILL_AT" ]; then kill -{signal} "$PPID"; sleep 0.2; fi\nexec "{real}" "$@"\n')
        (self.bin / tool).chmod(0o755)
        return {"KILL_AT": str(call)}

    def test_a_signal_between_the_renames_does_not_stop_them(self):
        """From the first rename to the last, INT, TERM and HUP are ignored: no file is left behind the others."""
        for signal in ("TERM", "HUP", "INT"):
            for call in (1, 2):
                with self.subTest(signal=signal, call=call):
                    shutil.rmtree(self.base / "gmshield-ci", ignore_errors=True)
                    shutil.rmtree(self.base / "stack", ignore_errors=True)
                    (self.base / "mv.count").unlink(missing_ok=True)
                    (self.bin / "mv").unlink(missing_ok=True)
                    self.ok()
                    old = env_file(self.base / BACKEND)["GMSHIELD_FRONTEND_CREDENTIAL"]
                    res = self.run_script("rotate", "frontend-credential", **self.signal_at("mv", call, signal))
                    self.assertEqual(res.returncode, 0, res.stderr)
                    both = {env_file(self.base / rel)["GMSHIELD_FRONTEND_CREDENTIAL"] for rel in (BACKEND, FRONTEND)}
                    self.assertEqual(len(both), 1)                       # both renamed
                    self.assertNotIn(old, both)
                    self.assertEqual(self.staged(), [])
                    self.assertIn("NEXT, in this order", res.stdout)

    def test_a_rename_that_fails_after_another_says_the_files_differ_and_names_the_rotation(self):
        self.ok()
        res = self.run_script("rotate", "frontend-credential", **self.kill_at("mv", 2, "0"))   # fails, signals nothing
        self.assertEqual(res.returncode, 1)
        self.assertIn("1 file(s) hold the new value already: the files of frontend-credential now differ", res.stderr)
        self.assertIn(f"run the same rotation again: bash {SCRIPT} rotate frontend-credential", res.stderr)
        self.assertNotIn("NEXT", res.stdout)
        self.assertEqual(self.staged(), [])
        (self.base / "mv.count").unlink()
        res = self.run_script("rotate", "frontend-credential", **self.kill_at("mv", 1, "0"))   # the first one fails
        self.assertEqual(res.returncode, 1)
        self.assertIn("nothing was changed", res.stderr)
        self.assertNotIn("now differ", res.stderr)

    def test_one_run_at_a_time(self):
        """Every run holds a lock on the secrets folder: a second one, plain or rotate, stops and changes nothing."""
        self.ok()
        before = self.digests()
        fd = os.open(self.base / "gmshield-ci" / "secrets", os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)                       # as a run in progress holds it
        for args in (["rotate", "frontend-credential"], []):
            with self.subTest(args):
                res = self.run_script(*args)
                self.assertEqual(res.returncode, 1)
                self.assertIn("another run of this script is in progress; nothing was changed", res.stderr)
                self.assertEqual(self.digests(), before)
                self.assertEqual(self.staged(), [])
        fcntl.flock(fd, fcntl.LOCK_UN)
        self.rotate("frontend-credential")                   # the lock is free again
        self.assertEqual(sorted(f.name for f in (self.base / "gmshield-ci" / "secrets").iterdir()),
                         ["backend.env", "frontend.env", "worker.env"])       # and it added no file

    def test_root_is_refused(self):
        """Root's files would be closed to roberto, who runs the pipeline. `id` is replaced: no test runs as root."""
        (self.bin / "id").write_text("#!/bin/sh\necho 0\n")
        (self.bin / "id").chmod(0o755)
        for args in ([], ["rotate", "db-password"]):
            with self.subTest(args):
                res = self.run_script(*args)
                self.assertEqual(res.returncode, 1)
                self.assertIn("run as roberto, not as root", res.stderr)
                self.assertFalse((self.base / "gmshield-ci").exists())

    def test_the_staged_files_are_flushed_before_the_first_rename(self):
        self.ok()
        log = self.wrap_tools()
        self.rotate("frontend-credential")
        calls = [l.split()[0] for l in log.read_text().splitlines() if l.split()[0] in ("sync", "mv")]
        self.assertEqual(calls, ["sync", "mv", "mv"])
        [flushed] = [l for l in log.read_text().splitlines() if l.startswith("sync ")]
        self.assertEqual(flushed.split()[1:], [str(self.base / BACKEND) + ".rotating", str(self.base / FRONTEND) + ".rotating"])

    def test_rotate_writes_one_new_value_into_every_file_that_holds_it_and_prints_the_next_steps(self):
        self.ok()
        log = self.wrap_tools()
        for name, (places, account, steps) in ROTATIONS.items():
            with self.subTest(name):
                before = {rel: (self.base / rel).read_text() for rel in (BACKEND, WORKER, FRONTEND, STACK_ENV, ACL)}
                old = {env_file(self.base / rel)[key] for rel, key in places}
                known = self.secrets()
                res = self.rotate(name)
                new = {env_file(self.base / rel)[key] for rel, key in places}
                self.assertEqual(len(new), 1, "the copies differ")                 # equal in every file
                [value] = new
                self.assertRegex(value, r"^[0-9a-f]{64}$")                          # letters and digits: Postgres too
                self.assertNotIn(value, known)                                     # new, and no other secret's value
                # Nothing else changed: every other line of every file is what it was, in its place.
                changed = {rel for rel, _ in places} | ({ACL} if account else set())
                for rel, text in before.items():
                    now = (self.base / rel).read_text()
                    if rel not in changed:
                        self.assertEqual(now, text, rel)
                        continue
                    self.assertEqual((self.base / rel).stat().st_mode & 0o777, 0o600, rel)
                    key = dict(places).get(rel)
                    differ = [(a, b) for a, b in zip(text.splitlines(), now.splitlines(), strict=True) if a != b]
                    self.assertEqual(len(differ), 1, rel)
                    if key:
                        self.assertEqual(differ[0][1], f"{key}={value}")
                    else:                                                          # the account list: a hash, one line
                        digest = hashlib.sha256(value.encode()).hexdigest()
                        self.assertEqual(differ[0][1].split()[:4], ["user", account, "on", f"#{digest}"])
                        for o in old:
                            self.assertNotIn(hashlib.sha256(o.encode()).hexdigest(), now)
                self.assertEqual(self.staged(), [])
                # The next steps, in order, with the full path of this checkout.
                at = [res.stdout.find(s) for s in steps]
                self.assertTrue(all(i >= 0 for i in at) and at == sorted(at), res.stdout)
                self.assertIn(str(REPO / "deploy" / "stack.sh") if "stack.sh up" in steps else str(REPO), res.stdout)
                self.assertEqual("gmshield_ci redeploy" in res.stdout, any("redeploy" in s for s in steps))
                self.assertIn("A rollback is no way back", res.stdout)
                paused = str(self.base / "gmshield-ci" / "PAUSED")
                first, last = res.stdout.find(f"0. touch {paused}"), res.stdout.find(f". rm {paused}")
                self.assertTrue(0 <= first < at[0] and last > at[-1], res.stdout)   # CI paused first, resumed last
                for words in DOWN[name]:
                    self.assertIn(words, res.stdout)
                    self.assertIn(words, README)                                   # one wording, in both places
                # No value, old or new, in the output or on any command line.
                shown = res.stdout + res.stderr + log.read_text()
                for secret in known | self.secrets():
                    self.assertNotIn(secret, shown)
        self.assertGreater(len(log.read_text().splitlines()), 50)                  # the wrappers did see the commands

    def test_rotate_leaves_everything_it_does_not_cover_alone(self):
        self.ok()
        kept = {rel: {k: v for k, v in env_file(self.base / rel).items()
                      if k not in {key for places, _, _ in ROTATIONS.values() for r, key in places if r == rel}}
                for rel in (BACKEND, WORKER, FRONTEND, STACK_ENV)}
        for name in ROTATIONS:
            self.rotate(name)
        for rel, values in kept.items():
            now = env_file(self.base / rel)
            self.assertEqual({k: now[k] for k in values}, values, rel)
        for key in ("GMSHIELD_VAULT_MASTER_KEY", "GMSHIELD_VAULT_INDEX_KEY"):       # never replaced
            self.assertIn(key, kept[BACKEND])
        self.assertIn("POSTGRES_PASSWORD", kept[STACK_ENV])                         # the superuser's: no network login

    def test_a_plain_rerun_after_a_rotation_replaces_nothing(self):
        self.ok()
        for name in ROTATIONS:
            self.rotate(name)
        before = self.digests()
        res = self.ok()
        self.assertEqual(self.digests(), before)
        self.assertNotIn("generated", res.stdout)
        self.assertNotIn("written", res.stdout)
        self.assertNotIn("copied", res.stdout)

    def test_rotate_keeps_comments_hand_entered_values_and_a_last_line_without_a_newline(self):
        self.ok()
        b = self.base / BACKEND
        text = b.read_text().replace("GMSHIELD_MAIL_APP_PASSWORD=\n", "GMSHIELD_MAIL_APP_PASSWORD=wxyz wxyz wxyz wxyz\n")
        b.write_text("# entered by Dalton\n\n" + text + "GMSHIELD_DB_PASSWORD=an-older-line\nGMSHIELD_LAST=no newline")
        lines = b.read_text().split("\n")
        res = self.rotate("db-password")
        now = b.read_text()
        self.assertEqual(now.count("GMSHIELD_DB_PASSWORD="), 1)                    # the repeated line is gone
        self.assertNotIn("an-older-line", now)
        value = env_file(b)["GMSHIELD_DB_PASSWORD"]
        expected = [l if not l.startswith("GMSHIELD_DB_PASSWORD=") else f"GMSHIELD_DB_PASSWORD={value}"
                    for l in lines if l != "GMSHIELD_DB_PASSWORD=an-older-line"]
        self.assertEqual(now, "\n".join(expected) + "\n")
        self.assertNotIn("wxyz", res.stdout + res.stderr)
        self.assertNotIn("an-older-line", res.stdout + res.stderr)

    def test_rotate_an_unknown_name_changes_nothing_and_lists_the_names(self):
        self.ok()
        before = self.digests()
        for args in (["rotate", "nonsense-typed-by-mistake"], ["rotate"], ["rotate", ""], ["rotate", "db-password", "x"],
                     ["db-password"], ["rotate", "DB-PASSWORD"]):
            with self.subTest(args):
                res = self.run_script(*args)
                self.assertEqual(res.returncode, 2)
                for name in ROTATIONS:
                    self.assertIn(name, res.stderr)
                self.assertNotIn("nonsense-typed-by-mistake", res.stdout + res.stderr)   # an argument is never repeated
                self.assertEqual(self.digests(), before)

    def test_rotate_before_the_first_run_or_with_a_file_missing_is_refused_and_creates_nothing(self):
        before = self.digests()
        res = self.run_script("rotate", "db-password")
        self.assertEqual(res.returncode, 1)
        self.assertIn("without arguments first; nothing was changed", res.stderr)
        self.assertEqual(self.digests(), before)
        self.assertFalse((self.base / "gmshield-ci").exists())
        self.ok()
        (self.base / FRONTEND).unlink()
        (self.base / WORKER).write_text(re.sub(r"GMSHIELD_REDIS_PASSWORD=.*\n", "", (self.base / WORKER).read_text()))
        before = self.digests()
        for name, missing in (("frontend-credential", "GMSHIELD_FRONTEND_CREDENTIAL is missing"),
                              ("redis-worker", "GMSHIELD_REDIS_PASSWORD is missing"),
                              ("redis-probe", "a Redis password is missing")):       # the list needs all three
            with self.subTest(name):
                res = self.run_script("rotate", name)
                self.assertEqual(res.returncode, 1)
                self.assertIn(missing, res.stderr)
                self.assertEqual(self.digests(), before)
                self.assertEqual(self.staged(), [])

    def test_a_rotation_stopped_before_its_first_rename_changes_nothing(self):
        self.ok()
        before = self.digests()
        res = self.run_script("rotate", "worker-credential", **self.kill_at("install", 3, "TERM"))
        self.assertEqual(res.returncode, 143)                # stopped while the second copy was being staged
        after = {k: v for k, v in self.digests().items() if not k.endswith(".count") and not k.startswith("bin/")}
        self.assertEqual(after, {k: v for k, v in before.items() if not k.startswith("bin/")})
        self.assertEqual(self.staged(), [])                  # nothing staged is left behind

    def test_a_rotation_killed_between_two_files_is_finished_by_running_it_again(self):
        self.ok()
        old = env_file(self.base / BACKEND)["GMSHIELD_FRONTEND_CREDENTIAL"]
        others = {rel: {k: v for k, v in env_file(self.base / rel).items() if k != "GMSHIELD_FRONTEND_CREDENTIAL"}
                  for rel in (BACKEND, FRONTEND)}
        res = self.run_script("rotate", "frontend-credential", **self.kill_at("mv", 2, "KILL"))
        self.assertEqual(res.returncode, -9)                 # killed after the first rename, before the second
        (self.bin / "mv").unlink()
        half = env_file(self.base / BACKEND)["GMSHIELD_FRONTEND_CREDENTIAL"]
        self.assertNotEqual(half, old)
        self.assertEqual(env_file(self.base / FRONTEND)["GMSHIELD_FRONTEND_CREDENTIAL"], old)
        # Never half a file: each one is whole, with every key it had, either as before or as rotated.
        for rel, kept in others.items():
            now = env_file(self.base / rel)
            self.assertRegex(now.pop("GMSHIELD_FRONTEND_CREDENTIAL"), r"^[0-9a-f]{64}$")
            self.assertEqual(now, kept, rel)
            self.assertTrue((self.base / rel).read_text().endswith("\n"))
        self.assertEqual(self.staged(), [FRONTEND + ".rotating"])     # staged, never in use; the next run removes it
        # A plain run does not guess which value is right: it names the way out, and prints neither.
        res = self.run_script()
        self.assertEqual(res.returncode, 1)
        self.assertIn("GMSHIELD_FRONTEND_CREDENTIAL in", res.stderr)        # the key, and the rotation to run again
        self.assertIn(f"after an interrupted rotation, run it again: bash {SCRIPT} rotate frontend-credential",
                      res.stderr)
        res = self.rotate("frontend-credential")
        both = {env_file(self.base / rel)["GMSHIELD_FRONTEND_CREDENTIAL"] for rel in (BACKEND, FRONTEND)}
        self.assertEqual(len(both), 1)                       # equal copies again
        self.assertFalse(both & {old, half})
        self.assertEqual(self.staged(), [])                  # what the killed run had staged is gone
        for value in (old, half, *both):
            self.assertNotIn(value, res.stdout + res.stderr)
        self.assertIn("already done", self.ok().stdout)

    def test_a_redis_rotation_killed_before_the_account_list_is_finished_by_either_command(self):
        for finish in (["rotate", "redis-worker"], []):
            with self.subTest(finish):
                shutil.rmtree(self.base / "gmshield-ci", ignore_errors=True)
                shutil.rmtree(self.base / "stack", ignore_errors=True)
                self.ok()
                res = self.run_script("rotate", "redis-worker", **self.kill_at("mv", 2, "KILL"))
                self.assertEqual(res.returncode, -9)
                (self.bin / "mv").unlink()
                (self.base / "mv.count").unlink()
                acl = (self.base / ACL).read_text()
                half = hashlib.sha256(env_file(self.base / WORKER)["GMSHIELD_REDIS_PASSWORD"].encode()).hexdigest()
                self.assertNotIn(half, acl)                  # worker.env is new, the list still has the old hash
                self.assertEqual(len(acl.splitlines()), 4)   # and is whole
                res = self.run_script(*finish)
                self.assertEqual(res.returncode, 0, res.stderr)
                now = hashlib.sha256(env_file(self.base / WORKER)["GMSHIELD_REDIS_PASSWORD"].encode()).hexdigest()
                self.assertIn(f"user worker on #{now} ", (self.base / ACL).read_text())
                self.assertEqual(self.staged(), [])

    # ---------- rotate and finish vault-master-key (security report F6 part B) ----------

    def keys(self) -> dict:
        return {k: v for k, v in env_file(self.base / BACKEND).items() if k in (MASTER, PREVIOUS, INDEX)}

    def deploy(self, master=None, previous=None, as_files=False):
        """The backend container as a redeploy creates it from backend.env (or with the keys given). `as_files`: as
        the pipeline creates it since security report F17 part B, its secrets as files in a folder of its own."""
        held = env_file(self.base / BACKEND)
        held[MASTER] = master if master is not None else held[MASTER]
        if previous is not None:
            held[PREVIOUS] = previous
        self.mounted.unlink(missing_ok=True)
        if as_files:
            folder = Path(tempfile.mkdtemp(dir=self.base, prefix="run-secrets-"))
            for k, v in held.items():
                if k in SECRET_FILES["backend"] and v:
                    (folder / k).write_text(v + "\n")
            held = {k: v for k, v in held.items() if k not in SECRET_FILES["backend"]}
            self.mounted.write_text(f"{folder}\n")
        self.deployed.write_text("".join(f"{k}={v}\n" for k, v in held.items() if v))

    def log_lines(self, *records):
        """The backend's log: framework text, then one JSON line per record (as JsonLineLogFormatter writes it)."""
        text = "  .   ____          _\nStarted GmshieldApplication\n"
        for event, fields in records:
            text += json.dumps({"timestamp": "2026-12-07T10:00:05Z", "level": "INFO", "traceId": "none",
                                "unit": "vault.service", "event": event, **fields}) + "\n"
        self.backend_log.write_text(text + "{not json\n")

    def rewrapped(self, left=0, unreadable=0, previous=True, rewrapped=12):
        return ("vault.master_rewrapped", {"rewrapped": rewrapped, "current": 3, "left": left, "unreadable": unreadable,
                                           "gone": 0, "previousKey": previous, "write": True, "failedLinesOmitted": 0})

    def rotate_master(self):
        """rotate vault-master-key beside a running part A backend created from backend.env."""
        self.deploy()
        self.log_lines(self.rewrapped(previous=False, rewrapped=0))
        return self.rotate("vault-master-key")

    def test_rotate_vault_master_key_needs_a_running_part_a_backend_holding_the_files_master_key(self):
        self.ok()
        old = self.keys()[MASTER]
        part_a = [self.rewrapped(previous=False, rewrapped=0)]
        cases = {
            "not deployed": (lambda: self.deployed.unlink(missing_ok=True), part_a, "is not deployed"),
            "stopped": (lambda: (self.deploy(), self.state.write_text(f"false {STARTED}\n")), part_a, "is not running"),
            "another master": (lambda: self.deploy(master=base64.b64encode(bytes(32)).decode()), part_a,
                               f"does not hold the {MASTER} of {self.base / BACKEND}"),
            "no master held": (lambda: self.deployed.write_text("GMSHIELD_DB_USER=gmshield_backend\n"), part_a,
                               f"does not hold the {MASTER}"),
            "before part A": (self.deploy, [], "its release cannot read a previous key"),
        }
        for name, (arrange, records, said) in cases.items():
            with self.subTest(name):
                self.state.unlink(missing_ok=True)
                arrange()
                self.log_lines(*records)
                before = self.digests()
                res = self.run_script("rotate", "vault-master-key")
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn(said, res.stderr)
                self.assertIn("nothing was changed", res.stderr)
                self.assertEqual(self.digests(), before)
                self.assertEqual(self.staged(), [])
                self.assertNotIn(old, res.stdout + res.stderr)
        self.state.unlink(missing_ok=True)
        self.rotate_master()                                          # and with all of it, it rotates

    def test_rotate_vault_master_key_drops_a_repeated_key_line(self):
        self.ok()
        b = self.base / BACKEND
        old = self.keys()[MASTER]
        b.write_text(b.read_text() + f"{MASTER}={old}\n# kept\n")
        self.rotate_master()
        text = b.read_text()
        self.assertEqual(text.count(f"{MASTER}="), 1)
        self.assertEqual(text.count(f"{PREVIOUS}="), 1)
        self.assertIn("# kept\n", text)
        b.write_text(text + f"{PREVIOUS}={old}\n")                       # finish drops every previous line
        self.deploy()
        self.log_lines(self.rewrapped())
        res = self.run_script("finish", "vault-master-key")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn(PREVIOUS, b.read_text())
        self.assertIn("# kept\n", b.read_text())

    def test_rotate_vault_master_key_moves_the_old_key_to_previous_and_prints_the_next_steps(self):
        self.ok()
        log = self.wrap_tools()
        b = self.base / BACKEND
        for placeholder in (False, True):
            with self.subTest(placeholder=placeholder):
                if placeholder:                                       # an empty previous line is replaced in place
                    b.write_text(re.sub(f"{PREVIOUS}=.*\n", "", b.read_text()) + f"{PREVIOUS}=\n# a comment\n")
                before = b.read_text().splitlines()
                old, known = self.keys(), self.secrets()
                res = self.rotate_master()
                now = b.read_text().splitlines()
                keys = self.keys()
                self.assertEqual(len(base64.b64decode(keys[MASTER], validate=True)), 32)
                self.assertNotIn(keys[MASTER], known)
                self.assertEqual(keys[PREVIOUS], old[MASTER])
                self.assertEqual(keys[INDEX], old[INDEX])
                expected = [f"{MASTER}={keys[MASTER]}" if l.startswith(MASTER + "=")
                            else f"{PREVIOUS}={old[MASTER]}" if l.startswith(PREVIOUS + "=") else l for l in before]
                if not placeholder:
                    expected.append(f"{PREVIOUS}={old[MASTER]}")      # added at the end; every other line as it was
                self.assertEqual(now, expected)
                self.assertEqual(b.stat().st_mode & 0o777, 0o600)
                self.assertEqual(self.staged(), [])
                steps = [f"step 1, the CI pause, comes before this command:\nif {self.base / 'gmshield-ci' / 'PAUSED'}",
                         "3. Store the new", f"4. (cd {REPO} && python3 -m gmshield_ci redeploy backend)",
                         f"5. bash {REPO}/deploy/data-credentials.sh finish vault-master-key", "run step 4 again"]
                at = [res.stdout.find(s) for s in steps]
                self.assertTrue(all(i >= 0 for i in at) and at == sorted(at), res.stdout)
                self.assertIn("before the next nightly backup", res.stdout)
                shown = res.stdout + res.stderr + log.read_text()
                for secret in known | self.secrets():
                    self.assertNotIn(secret, shown)
                # finish, so that the next round can rotate again
                self.deploy()
                self.log_lines(self.rewrapped())
                self.assertEqual(self.run_script("finish", "vault-master-key").returncode, 0)
                self.deployed.unlink()
        for k in (MASTER, INDEX):                                     # a plain rerun keeps both keys
            self.assertIn(f"{k}: already done", self.ok().stdout)

    def test_rotate_vault_master_key_twice_is_refused_and_names_finish(self):
        self.ok()
        self.rotate_master()
        before = self.digests()
        res = self.run_script("rotate", "vault-master-key")
        self.assertEqual(res.returncode, 1)
        self.assertIn("a rotation is unfinished", res.stderr)
        self.assertIn(f"bash {SCRIPT} finish vault-master-key; nothing was changed", res.stderr)
        self.assertEqual(self.digests(), before)
        self.assertEqual(self.staged(), [])

    def test_rotate_vault_master_key_without_a_master_key_is_refused_and_names_the_plain_run(self):
        res = self.run_script("rotate", "vault-master-key")
        self.assertEqual(res.returncode, 1)
        self.assertFalse((self.base / "gmshield-ci").exists())
        self.ok()
        b = self.base / BACKEND
        for text in (re.sub(f"{MASTER}=.*\n", "", b.read_text()), re.sub(f"{MASTER}=.*\n", f"{MASTER}=\n", b.read_text())):
            with self.subTest(text=text.count(MASTER)):
                b.write_text(text)
                before = self.digests()
                res = self.run_script("rotate", "vault-master-key")
                self.assertEqual(res.returncode, 1)
                self.assertIn(f"{MASTER} is missing in {b}: run {SCRIPT} without arguments first; nothing was changed",
                              res.stderr)
                self.assertEqual(self.digests(), before)
        b.unlink()
        self.assertIn(f"there is no {b}", self.run_script("rotate", "vault-master-key").stderr)

    def test_finish_vault_master_key_removes_the_previous_key_once_the_backend_left_nothing_under_it(self):
        self.ok()
        old = self.keys()[MASTER]
        self.rotate_master()
        rotated = (self.base / BACKEND).read_text()
        known = self.secrets() | {old}
        self.deploy()
        self.log_lines(("vault.master_rewrapped", {"rewrapped": 0, "left": 5, "unreadable": 0, "previousKey": True}),
                       self.rewrapped())                              # an earlier start of this container: the last counts
        log = self.wrap_tools()
        res = self.run_script("finish", "vault-master-key")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((self.base / BACKEND).read_text(),
                         "".join(l for l in rotated.splitlines(keepends=True) if not l.startswith(PREVIOUS + "=")))
        self.assertNotIn(PREVIOUS, (self.base / BACKEND).read_text())
        self.assertEqual((self.base / BACKEND).stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.staged(), [])
        self.assertIn(f"logs --since {STARTED} gmshield-backend", self.docker_args.read_text())
        steps = [f"6. (cd {REPO} && python3 -m gmshield_ci redeploy backend)", '"previousKey":false',
                 "run finish again once its checks pass", f"7. rm {self.base / 'gmshield-ci' / 'PAUSED'}",
                 "8. Keep the old key's entry", "30 days", "no backup snapshot older than step 4"]
        at = [res.stdout.find(s) for s in steps]
        self.assertTrue(all(i >= 0 for i in at) and at == sorted(at), res.stdout)
        shown = res.stdout + res.stderr + log.read_text() + self.docker_args.read_text()
        for secret in known:
            self.assertNotIn(secret, shown)
        # Run again: nothing left to finish
        before = self.digests()
        res = self.run_script("finish", "vault-master-key")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("already done", res.stdout)
        self.assertEqual({k: v for k, v in self.digests().items() if k != "argv.log"},
                         {k: v for k, v in before.items() if k != "argv.log"})

    def test_rotate_and_finish_read_the_keys_of_a_backend_holding_them_as_files(self):
        """Security report F17 part B: the keys are in the container's mounted folder, not in its environment."""
        self.ok()
        old = self.keys()[MASTER]
        self.deploy(as_files=True)
        self.log_lines(self.rewrapped(previous=False, rewrapped=0))
        self.assertEqual(self.rotate("vault-master-key").returncode, 0)
        new = self.keys()[MASTER]
        self.deploy(master=old, as_files=True)                       # not created again since the rotation
        self.log_lines(self.rewrapped())
        res = self.run_script("finish", "vault-master-key")
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn(f"does not hold the {MASTER}", res.stderr)
        self.deploy(as_files=True)
        log = self.wrap_tools()
        res = self.run_script("finish", "vault-master-key")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn(PREVIOUS, (self.base / BACKEND).read_text())
        shown = res.stdout + res.stderr + log.read_text() + self.docker_args.read_text()
        for secret in (old, new):
            self.assertNotIn(secret, shown)

    def test_finish_vault_master_key_too_early_changes_nothing_and_names_the_condition(self):
        self.ok()
        old = self.keys()[MASTER]
        self.rotate_master()
        new = self.keys()[MASTER]
        ready = self.rewrapped()
        cases = {
            "not deployed": (lambda: self.deployed.unlink(missing_ok=True), [ready], "is not deployed"),
            "stopped": (lambda: (self.deploy(), self.state.write_text(f"false {STARTED}\n")), [ready], "is not running"),
            "not redeployed": (lambda: self.deploy(master=old), [ready],
                               f"does not hold the {MASTER} of {self.base / BACKEND}"),
            "no previous held": (lambda: self.deployed.write_text(f"{MASTER}={new}\n"), [ready],
                                 f"does not hold the {PREVIOUS}"),
            "another previous": (lambda: self.deploy(previous=base64.b64encode(bytes(32)).decode()), [ready],
                                 f"does not hold the {PREVIOUS}"),
            "no line yet": (self.deploy, [], "no vault.master_rewrapped line since it started"),
            "failed": (self.deploy, [("vault.master_rewrap_failed", {"errorType": "x.Boom"})],
                       "vault.master_rewrap_failed"),
            "left": (self.deploy, [self.rewrapped(left=4)], "left=4"),
            "unreadable": (self.deploy, [self.rewrapped(unreadable=2),
                                         ("vault.master_key_mismatch", {"unreadable": 2, "previousKey": True})],
                           "vault.master_key_mismatch"),
            "unreadable alone": (self.deploy, [self.rewrapped(unreadable=2)], "unreadable=2"),
            "mismatch earlier": (self.deploy, [("vault.master_key_mismatch", {"unreadable": 1, "previousKey": True}),
                                               ready], "vault.master_key_mismatch"),
            "started without": (self.deploy, [self.rewrapped(previous=False)], "previousKey=false"),
            "counts not numbers": (self.deploy, [("vault.master_rewrapped", {"left": "0", "unreadable": 0,
                                                                             "previousKey": True})], "counts that are not numbers"),
        }
        for name, (arrange, records, said) in cases.items():
            with self.subTest(name):
                self.state.unlink(missing_ok=True)
                arrange()
                self.log_lines(*records)
                before = self.digests()
                res = self.run_script("finish", "vault-master-key")
                self.assertEqual(res.returncode, 1, res.stdout)
                self.assertIn(said, res.stderr)
                self.assertIn("nothing was changed", res.stderr)
                self.assertNotIn("NEXT", res.stdout)
                self.assertEqual(self.digests(), before)
                self.assertEqual(self.keys()[PREVIOUS], old)
                for secret in (old, new):
                    self.assertNotIn(secret, res.stdout + res.stderr)
        # a text line that only mentions the event is not one
        self.deploy()
        self.backend_log.write_text('WARN vault.master_key_mismatch {"event": "vault.master_key_mismatch"}\n'
                                    + json.dumps({"event": self.rewrapped()[0], **self.rewrapped()[1]}) + "\n")
        self.assertEqual(self.run_script("finish", "vault-master-key").returncode, 0)

    def test_finish_with_nothing_to_finish_says_already_done(self):
        self.ok()
        self.docker_args.unlink(missing_ok=True)                       # the plain run asked whether it serves HTTPS
        b = self.base / BACKEND
        for text in (b.read_text(), b.read_text() + f"{PREVIOUS}=\n"):
            with self.subTest(text.count(PREVIOUS)):
                b.write_text(text)
                before = self.digests()
                res = self.run_script("finish", "vault-master-key")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(f"{PREVIOUS}: already done", res.stdout)
                self.assertEqual(self.digests(), before)
        self.assertFalse(self.docker_args.exists())                   # the backend is not even asked

    def test_finish_an_unknown_name_before_the_first_run_or_under_the_lock_changes_nothing(self):
        for args in (["finish", "db-password"], ["finish"], ["finish", "vault-master-key", "x"]):
            with self.subTest(args):
                res = self.run_script(*args)
                self.assertEqual(res.returncode, 2)
                self.assertIn("finish names: vault-master-key", res.stderr)
        res = self.run_script("finish", "vault-master-key")
        self.assertEqual(res.returncode, 1)
        self.assertFalse((self.base / "gmshield-ci").exists())
        self.ok()
        self.rotate_master()
        self.deploy()
        self.log_lines(self.rewrapped())
        before = self.digests()
        fd = os.open(self.base / "gmshield-ci" / "secrets", os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        for args in (["finish", "vault-master-key"], ["rotate", "vault-master-key"]):
            res = self.run_script(*args)
            self.assertEqual(res.returncode, 1)
            self.assertIn("another run of this script is in progress", res.stderr)
        self.assertEqual(self.digests(), before)

    def test_the_vault_master_key_steps_name_the_readme_section(self):
        self.assertIn("### The vault's master key (F6 part B)", (REPO / "README.md").read_text())
        self.assertIn("### The vault's index key", (REPO / "README.md").read_text())

    # ---------- set <NAME> (security report F5 part B) ----------

    def set_value(self, name, typed: str, **extra):
        env = {**os.environ, "GMSHIELD_HOME": str(self.base / "gmshield-ci"),
               "GMSHIELD_STACK": str(self.base / "stack"), "LC_ALL": "C",
               "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "DEPLOYED": str(self.deployed),
               "DOCKER_ARGS": str(self.docker_args), **extra}
        return subprocess.run(["bash", str(SCRIPT), "set", name], input=typed, capture_output=True, text=True,
                              env=env, timeout=60)

    def test_set_puts_a_providers_new_value_into_its_file_and_prints_the_redeploy(self):
        self.ok()
        log = self.wrap_tools()
        for name, rel, app in (("GMSHIELD_AZURE_OPENAI_API_KEY", WORKER, "worker"),
                               ("GMSHIELD_GOOGLE_CLIENT_SECRET", BACKEND, "backend"),
                               ("GMSHIELD_MAIL_APP_PASSWORD", BACKEND, "backend")):
            with self.subTest(name):
                value = f"  {name.lower()}-NEW-value-0123456789 \n"
                others = {r: env_file(self.base / r) for r in (BACKEND, WORKER, FRONTEND)}
                res = self.set_value(name, value)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                held = env_file(self.base / rel)
                self.assertEqual(held[name], value.strip())
                self.assertEqual({k: v for k, v in held.items() if k != name},
                                 {k: v for k, v in others[rel].items() if k != name})
                self.assertEqual(list(env_file(self.base / rel)).count(name), 1)
                for r in (BACKEND, WORKER, FRONTEND):
                    if r != rel:
                        self.assertEqual(env_file(self.base / r), others[r])
                self.assertEqual((self.base / rel).stat().st_mode & 0o777, 0o600)
                self.assertIn(f"python3 -m gmshield_ci redeploy {app})", res.stdout)
                self.assertIn("revoke the old value at the provider", res.stdout)
                self.assertNotIn(value.strip(), res.stdout + res.stderr)
                self.assertNotIn(value.strip(), log.read_text())          # on no command line
                self.assertEqual(self.staged(), [])
        self.assertIn("redeploy worker)", self.set_value("GMSHIELD_AZURE_OPENAI_API_KEY", "x\n").stdout)

    def test_set_replaces_a_placeholder_and_a_value_and_keeps_comments_and_a_last_line_without_a_newline(self):
        self.ok()
        worker = self.base / WORKER
        worker.write_text(worker.read_text() + "# a comment\nGMSHIELD_AZURE_OPENAI_API_KEY=old-key\n"
                          "GMSHIELD_AZURE_OPENAI_BASE_URL=https://r.openai.azure.com/openai/v1/")
        self.assertEqual(self.set_value("GMSHIELD_AZURE_OPENAI_API_KEY", "new-key\n").returncode, 0)
        text = worker.read_text()
        self.assertIn("# a comment\nGMSHIELD_AZURE_OPENAI_API_KEY=new-key\n", text)
        self.assertTrue(text.endswith("GMSHIELD_AZURE_OPENAI_BASE_URL=https://r.openai.azure.com/openai/v1/\n"))
        self.assertNotIn("old-key", text)
        self.assertEqual(env_file(self.base / BACKEND)["GMSHIELD_MAIL_APP_PASSWORD"], "")     # the placeholder
        self.assertEqual(self.set_value("GMSHIELD_MAIL_APP_PASSWORD", "abcd efgh ijkl mnop\n").returncode, 0)
        self.assertEqual(env_file(self.base / BACKEND)["GMSHIELD_MAIL_APP_PASSWORD"], "abcd efgh ijkl mnop")
        res = self.set_value("GMSHIELD_MAIL_APP_PASSWORD", "abcd efgh ijkl mnop\n")
        self.assertIn("the same value as before", res.stdout)

    def test_set_refuses_an_empty_value_or_an_unknown_name_and_changes_nothing(self):
        self.ok()
        before = self.digests()
        for typed in ("", "\n", "   \n"):
            with self.subTest(typed=typed):
                res = self.set_value("GMSHIELD_GOOGLE_CLIENT_SECRET", typed)
                self.assertEqual(res.returncode, 1)
                self.assertIn("the value is empty", res.stderr)
                self.assertEqual(self.digests(), before)
        for name in ("GMSHIELD_VAULT_MASTER_KEY", "GMSHIELD_DB_PASSWORD", "pasted-SECRET-by-mistake", "frontend-credential"):
            with self.subTest(name=name):
                res = self.set_value(name, "x\n")
                self.assertEqual(res.returncode, 2)
                self.assertIn("Unknown name for set; nothing was changed.", res.stderr)
                if name.startswith("GMSHIELD") or "SECRET" in name:
                    self.assertNotIn(name, res.stderr)                  # an argument is never repeated
                self.assertEqual(self.digests(), before)
        self.assertEqual(self.staged(), [])

    def test_set_reads_no_argument_or_environment_value(self):
        self.ok()
        res = self.run_script("set", "GMSHIELD_AZURE_OPENAI_API_KEY", "the-value")    # a third argument: usage
        self.assertEqual(res.returncode, 2)
        res = self.set_value("GMSHIELD_AZURE_OPENAI_API_KEY", "", GMSHIELD_AZURE_OPENAI_API_KEY="from-env",
                             value="from-env", new="from-env")
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("from-env", (self.base / WORKER).read_text())

    def test_set_before_the_first_run_is_refused_and_creates_nothing(self):
        res = self.set_value("GMSHIELD_GOOGLE_CLIENT_SECRET", "x\n")
        self.assertEqual(res.returncode, 1)
        self.assertIn("nothing was changed", res.stderr)
        self.assertFalse((self.base / "gmshield-ci").exists())

    def test_set_stopped_before_its_rename_changes_nothing(self):
        self.ok()
        before = self.digests()
        res = self.set_value("GMSHIELD_GOOGLE_CLIENT_SECRET", "x\n", **self.kill_at("sync", 1, "TERM"))
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual({k: v for k, v in self.digests().items() if not k.startswith("bin/") and not k.endswith(".count")},
                         {k: v for k, v in before.items() if not k.startswith("bin/")})
        self.assertEqual(self.staged(), [])


def load_tests(loader, tests, pattern):
    return parallel.Suite(tests)                 # each test runs the script in its own temporary folder


if __name__ == "__main__":
    unittest.main()
