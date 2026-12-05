"""Tests for deploy/data-credentials.sh in a temporary GMSHIELD_HOME and GMSHIELD_STACK.

Run: python3 -m unittest tests.test_data_credentials -v
"""
import base64
import hashlib
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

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


def env_file(path: Path) -> dict:
    return dict(l.split("=", 1) for l in path.read_text().splitlines() if "=" in l)


class DataCredentialsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        # A stand-in for docker: `docker inspect gmshield-backend` prints the settings in backend-container.env,
        # or fails as for a container that does not exist. The real docker is never asked.
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.deployed = self.base / "backend-container.env"
        stub = self.bin / "docker"
        stub.write_text('#!/bin/sh\n[ "$1" = inspect ] && [ "$2" = gmshield-backend ] && [ -f "$DEPLOYED" ] '
                        '&& cat "$DEPLOYED" && exit 0\nexit 1\n')
        stub.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args):
        env = {**os.environ, "GMSHIELD_HOME": str(self.base / "gmshield-ci"),
               "GMSHIELD_STACK": str(self.base / "stack"), "LC_ALL": "C",
               "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "DEPLOYED": str(self.deployed)}
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=60)

    def ok(self):
        res = self.run_script()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def digests(self) -> dict:
        return {str(f.relative_to(self.base)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in sorted(self.base.rglob("*")) if f.is_file()}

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


if __name__ == "__main__":
    unittest.main()
