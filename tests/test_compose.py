"""infra/compose.yaml: what every service of the data stack must keep (security report F7), and its
networks (F2, F8).
No YAML library: the file is read by its indentation, which is all these checks need.
Run: python3 -m unittest tests.test_compose -v
"""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
COMPOSE = REPO / "infra" / "compose.yaml"
QDRANT_START = REPO / "infra" / "qdrant" / "start.sh"
SECURE_NETWORK = REPO / "deploy" / "secure-network.sh"
# What a start script may need as root before the server runs as its own user: hand files over, read a
# mode-600 key of another owner, change user. Nothing here reaches the network or the host.
START_ONLY = {"CHOWN", "DAC_READ_SEARCH", "SETGID", "SETUID"}
WITH_START_SCRIPT = {"postgres", "redis", "qdrant"}
# Security report F17 part C: the one Compose secret each data service mounts at /run/secrets/<name>.
SECRETS = {"postgres": "postgres_password", "redis": "redis_probe_password", "qdrant": "qdrant_api_key"}


def services(text: str, section: str = "services", until: str = "networks") -> dict[str, dict[str, str]]:
    """{service: {key: value as written}} for the one-line keys of each service (or of each network)."""
    block = text.split(f"\n{section}:\n", 1)[1].split(f"\n{until}:\n", 1)[0]
    out: dict[str, dict[str, str]] = {}
    name = ""
    for line in block.splitlines():
        if m := re.fullmatch(r"  ([a-z]+):(\s+#.*)?", line):
            name = m.group(1)
            out[name] = {}
        elif m := re.fullmatch(r"    ([a-z_]+): *(.*?)(\s+#.*)?", line):
            out[name][m.group(1)] = m.group(2)
    return out


def items(value: str) -> list[str]:
    """An inline list as written, e.g. `[CHOWN, SETUID]` or `["a:b"]`."""
    return [x.strip().strip('"') for x in value.strip("[]").split(",") if x.strip()]


class ComposeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.services = services(COMPOSE.read_text())

    def test_the_reader_sees_every_service(self):
        self.assertEqual(set(self.services), {"postgres", "redis", "qdrant", "registry", "cloudflared", "networks"})

    def test_every_service_drops_all_capabilities_and_cannot_gain_any(self):
        for name, svc in self.services.items():
            self.assertEqual(items(svc.get("cap_drop", "")), ["ALL"], name)
            self.assertEqual(items(svc.get("security_opt", "")), ["no-new-privileges:true"], name)
            for key in ("privileged", "pid", "network_mode", "userns_mode", "devices"):
                self.assertNotIn(key, svc, name)

    def test_the_checked_keys_are_written_on_one_line(self):
        """These tests read one-line values: a list written over several lines would be read as empty, and a
        capability added that way would go unseen."""
        for name, svc in self.services.items():
            for key in ("cap_drop", "cap_add", "security_opt", "pids_limit", "entrypoint", "user"):
                if key in svc:
                    self.assertTrue(svc[key], f"{name}.{key} must be written on one line")
        self.assertEqual(services("\nservices:\n  x:\n    cap_add:\n      - NET_RAW\nnetworks:\n")["x"]["cap_add"], "")

    def test_only_the_start_scripts_get_capabilities_back_and_never_a_network_one(self):
        for name, svc in self.services.items():
            added = set(items(svc.get("cap_add", "")))
            if name in WITH_START_SCRIPT:
                self.assertTrue(added, name)
                self.assertLessEqual(added, START_ONLY, name)
                self.assertEqual(items(svc["entrypoint"]), ["/bin/sh", "/gmshield/start.sh"], name)
            else:
                self.assertEqual(added, set(), name)

    def test_every_service_has_a_process_limit(self):
        for name, svc in self.services.items():
            self.assertRegex(svc.get("pids_limit", ""), r"^[0-9]+$", name)
            self.assertTrue(16 <= int(svc["pids_limit"]) <= 1024, name)

    def test_no_health_check_leaves_processes_behind_where_nothing_collects_them(self):
        """redis-server and the registry do not collect processes they did not start: a health check there is one
        process (no shell, no pipe), or each timed-out check would use up a part of pids_limit for good."""
        text = COMPOSE.read_text()
        for name in ("redis", "registry"):
            block = text.split(f"\n  {name}:", 1)[1].split("\n\n", 1)[0]
            self.assertNotIn("CMD-SHELL", block, name)
        redis = text.split("\n  redis:", 1)[1].split("\n\n", 1)[0]
        test = re.search(r'\n      test: (\[.*\])\n', redis).group(1)
        # Security report F17 part C: a shell that only opens the password file as redis-cli's input and replaces
        # itself with it; no pipe, no second command, no command substitution.
        self.assertTrue(test.startswith('["CMD", "sh", "-c", "exec redis-cli -e '), test)
        self.assertTrue(test.endswith(' --askpass ping < /run/secrets/redis_probe_password"]'), test)
        for c in ("|", ";", "&", "$", "`"):
            self.assertNotIn(c, test)

    def test_qdrant_starts_through_its_script_and_reads_the_copied_key(self):
        text = COMPOSE.read_text()
        qdrant = text.split("\n  qdrant:", 1)[1].split("\n  registry:", 1)[0]
        self.assertIn("- ./qdrant/start.sh:/gmshield/start.sh:ro", qdrant)
        self.assertIn('tmpfs: ["/run/gmshield-qdrant:size=1m"]', qdrant)
        self.assertRegex(qdrant, r"QDRANT__TLS__KEY: /run/gmshield-qdrant/tls\.key\b")
        self.assertNotRegex(qdrant, r"\n    user:")            # the script changes user: it must start as root

    def test_no_secret_is_in_an_environment_or_interpolated(self):
        """Security report F17 part C: what `environment:` holds shows in `docker inspect` and /proc/<pid>/environ."""
        text = COMPOSE.read_text()
        for name in ("POSTGRES_PASSWORD", "REDISCLI_AUTH", "QDRANT__SERVICE__API_KEY", "REDIS_PROBE_PASSWORD",
                     "QDRANT_API_KEY", "TUNNEL_TOKEN"):
            self.assertNotRegex(text, rf"(?m)^\s+{name}:", name)       # no variable of that name
            self.assertNotIn("${" + name, text)                        # no value of ~/stack/.env interpolated
        self.assertNotIn("env_file", text)
        # Interpolation reaches ~/stack/.env: only the certificates' folder may come from there.
        self.assertEqual(set(re.findall(r"\$\{[A-Za-z_]*", text)), {"${GMSHIELD_CERTS"})

    def test_each_data_service_mounts_its_own_secret_from_the_stack_s_secrets_folder(self):
        text = COMPOSE.read_text()
        declared = dict(re.findall(r"(?m)^  ([a-z_]+):\n    file: \./secrets/([a-z_]+)$", text.split("\nsecrets:", 1)[1]))
        self.assertEqual(declared, {name: name for name in SECRETS.values()})
        for name, svc in self.services.items():
            own = [SECRETS[name]] if name in SECRETS else ["cloudflared_token"] if name == "cloudflared" else []
            self.assertEqual(items(svc.get("secrets", "")), own, name)
        stack = (REPO / "deploy" / "stack.sh").read_text()             # the files stack.sh writes, from .env
        for name in SECRETS.values():
            self.assertRegex(stack, rf"\b{name}:[A-Z_]+\b")

    def test_cloudflared_reads_its_token_from_dalton_s_file_alone(self):
        """Launch step D3: the token is ~/stack/cloudflared.token (step D2, by hand), mounted as a Compose secret;
        it is never on the command line, in an environment value, or written by stack.sh."""
        text = COMPOSE.read_text()
        self.assertIn("\n  cloudflared_token:   # Dalton's, by hand (launch step D2); not from .env\n    file: ./cloudflared.token\n",
                      text.split("\nsecrets:", 1)[1])
        block = text.split("\n  cloudflared:", 1)[1].split("\n\n", 1)[0]
        self.assertIn("\n      TUNNEL_TOKEN_FILE: /run/secrets/cloudflared_token\n", block)
        self.assertNotIn("--token", block)
        self.assertNotIn("cloudflared_token", (REPO / "deploy" / "stack.sh").read_text())

    def test_cloudflared_is_pinned_hardened_and_never_updates_itself(self):
        svc = self.services["cloudflared"]
        self.assertRegex(svc["image"], r"^cloudflare/cloudflared:20[0-9]{2}\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$")
        self.assertEqual((svc["container_name"], svc["restart"], svc["read_only"]), ("cloudflared", "unless-stopped", "true"))
        self.assertNotIn("user", svc)                                  # the image's own user, 65532
        self.assertNotIn("cap_add", svc)
        self.assertNotIn("ports", svc)                                 # the tunnel only goes out
        self.assertEqual(items(svc["command"]), ["tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:20241", "run"])

    def test_what_the_script_hands_over_is_never_what_a_link_points_to(self):
        self.assertIn(" -exec chown -h ", QDRANT_START.read_text())


class NetworksTest(unittest.TestCase):
    """Seven networks for the apps and the data services, and the registry's own."""
    INTERNAL = {"edge", "app", "data", "work", "model"}
    ROUTED = {"outbound", "tunnel", "registry"}

    @classmethod
    def setUpClass(cls):
        text = COMPOSE.read_text()
        cls.services = services(text)
        cls.networks = services(text, "networks", "volumes")

    def subnet(self, name: str) -> str:
        return re.search(r"subnet: ([0-9./]+),", self.networks[name]["ipam"]).group(1)

    def bridge(self, name: str) -> str:
        return re.search(r"com\.docker\.network\.bridge\.name: ([a-z-]+)\}", self.networks[name]["driver_opts"]).group(1)

    def test_only_outbound_tunnel_and_the_registry_route_out(self):
        self.assertEqual(set(self.networks), self.INTERNAL | self.ROUTED)
        for name, net in self.networks.items():
            self.assertEqual(net.get("internal"), "true" if name in self.INTERNAL else None, name)
            self.assertNotIn("enable_ipv6", net, name)             # the rules of secure-network.sh are IPv4 rules

    def test_every_network_has_its_own_name_subnet_and_bridge(self):
        for key in (lambda n: self.networks[n]["name"], self.subnet, self.bridge):
            values = [key(n) for n in self.networks]
            self.assertEqual(len(set(values)), len(values), values)
        for name in self.networks:
            self.assertEqual(self.networks[name]["name"], f"gmshield-{name}")
            self.assertRegex(self.subnet(name), r"^172\.30\.[1-9]\.0/24$")
            self.assertLessEqual(len(self.bridge(name)), 15, name)   # Linux refuses a longer interface name

    def test_the_tunnel_network_is_cloudflareds_route_out_and_nothing_elses(self):
        tunnel = self.networks["tunnel"]
        self.assertEqual((tunnel["name"], self.subnet("tunnel"), self.bridge("tunnel")),
                         ("gmshield-tunnel", "172.30.8.0/24", "gmshield-tunnel"))
        joined = {name: items(svc["networks"]) for name, svc in self.services.items()}
        self.assertEqual(joined, {"postgres": ["data"], "redis": ["work"], "qdrant": ["work"], "registry": ["registry"],
                                  "cloudflared": ["edge", "tunnel"], "networks": ["app", "model", "outbound"]})

    def test_the_helper_creates_every_network_no_data_service_joins(self):
        used = {n for name, svc in self.services.items() if name != "networks" for n in items(svc["networks"])}
        self.assertEqual(set(items(self.services["networks"]["networks"])), set(self.networks) - used)
        self.assertEqual(items(self.services["networks"]["entrypoint"]), ["true"])   # it holds nothing, reaches nothing

    def test_the_firewall_script_filters_the_subnets_this_file_gives_the_two_networks(self):
        script = SECURE_NETWORK.read_text()
        for var, name in (("OUT", "outbound"), ("TUN", "tunnel")):
            self.assertRegex(script, rf"(?m)^{var}_NET={self.networks[name]['name']}\b")
            self.assertRegex(script, rf"(?m)^{var}_SUBNET={re.escape(self.subnet(name))}$")


class QdrantStartTest(unittest.TestCase):
    def setUp(self):
        self.lines = [x for x in QDRANT_START.read_text().splitlines() if x.strip() and not x.startswith("#")]

    def test_it_is_valid_shell_and_stops_at_the_first_failure(self):
        self.assertEqual(subprocess.run(["sh", "-n", str(QDRANT_START)], capture_output=True).returncode, 0)
        self.assertEqual(self.lines[0], "set -eu")

    def test_the_server_is_started_last_as_a_user_that_is_not_root(self):
        user = next(x.split("=", 1)[1] for x in self.lines if x.startswith("user="))
        self.assertRegex(user, r"^[1-9][0-9]{3,}$")
        self.assertNotEqual(user, "10001")                       # the apps' user: Qdrant has a number of its own
        self.assertEqual(self.lines[-1], 'exec setpriv --reuid "$user" --regid "$user" --clear-groups ./entrypoint.sh '
                                         '--config-path "$dir/secret.yaml"')

    def test_the_key_copy_gets_its_mode_before_its_owner(self):
        """Without FOWNER, root cannot change the mode of a file it has given away."""
        text = "\n".join(self.lines)
        self.assertLess(text.index('chmod 600 "$dir/tls.key"'), text.index('chown "$user:$user" "$dir/tls.key"'))
        self.assertLess(text.index('chmod 700 "$dir"'), text.index('chown "$user:$user"'))

    def test_the_api_key_goes_to_a_file_of_the_server_s_user_and_never_into_a_variable(self):
        """Security report F17 part C: written by cat into the tmpfs, mode 600 before it is handed over."""
        text = "\n".join(self.lines)
        self.assertIn("key=/run/secrets/qdrant_api_key", text)
        self.assertIn("{ printf \"service:\\n  api_key: '\"; tr -d '\\n' < \"$key\"; printf \"'\\n\"; } > \"$dir/secret.yaml\"", text)
        self.assertLess(text.index('chmod 600 "$dir/secret.yaml"'), text.index('chown "$user:$user" "$dir/tls.key" "$dir/secret.yaml"'))
        self.assertNotRegex(text, r"\$\(\s*(cat|<)[^)]*\$key")              # never read into the shell
        self.assertNotIn("export", text)
        self.assertNotIn("QDRANT__SERVICE__API_KEY", QDRANT_START.read_text())


    def test_the_server_must_read_the_file_before_it_starts(self):
        """Qdrant fails open: a --config-path file it cannot read is skipped and the server runs without a key."""
        text = "\n".join(self.lines)
        check = 'setpriv --reuid "$user" --regid "$user" --clear-groups test -r "$dir/secret.yaml"'
        self.assertIn(check, text)
        self.assertLess(text.index(check), text.index("exec setpriv"))

    def key_file(self, content: bytes):
        """Run start.sh's lines between key-file-begin and key-file-end on a key file holding `content`."""
        text = QDRANT_START.read_text()
        part = text.split("# key-file-begin", 1)[1].split("# key-file-end", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            key, out = Path(tmp) / "key", Path(tmp) / "out"
            out.mkdir()
            if content is not None:
                key.write_bytes(content)
            res = subprocess.run(["sh", "-c", f'set -eu\nkey="{key}"\ndir="{out}"\n' + part.split("\n", 1)[1]],
                                 capture_output=True, text=True)
            written = (out / "secret.yaml").read_text() if (out / "secret.yaml").exists() else None
        return res, written

    def test_the_key_guard_refuses_anything_but_one_line_of_letters_digits_dash_underscore(self):
        for name, content in (("missing", None), ("empty", b""), ("a line feed alone", b"\n"),
                              ("two lines", b"abc\ndef\n"), ("a colon and a space", b"abc: def\n"),
                              ("a quote", b"ab'c\n"), ("a blank line after", b"abc\n\n")):
            with self.subTest(name):
                res, written = self.key_file(content)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn("refused:", res.stderr)
                self.assertIsNone(written)

    def test_a_valid_key_is_written_single_quoted(self):
        for content in (b"0123456789abcdef\n", b"0123456789abcdef", b"null\n", b"true\n"):
            with self.subTest(content):
                res, written = self.key_file(content)
                self.assertEqual(res.returncode, 0, res.stderr)
                value = content.decode().strip()
                self.assertEqual(written, f"service:\n  api_key: '{value}'\n")


class PostgresStartTest(unittest.TestCase):
    def test_the_password_is_a_file_of_postgres_and_the_entrypoint_gets_its_path(self):
        text = (REPO / "infra" / "postgres" / "start.sh").read_text()
        self.assertEqual(subprocess.run(["sh", "-n", str(REPO / "infra" / "postgres" / "start.sh")]).returncode, 0)
        self.assertIn("put 600 /run/secrets/postgres_password postgres_password\n", text)
        self.assertIn('export POSTGRES_PASSWORD_FILE="$dir/postgres_password"\n', text)
        self.assertLess(text.index("export POSTGRES_PASSWORD_FILE"), text.index("exec docker-entrypoint.sh"))
        self.assertNotRegex(text, r"(?m)^[^#]*POSTGRES_PASSWORD=")


if __name__ == "__main__":
    unittest.main()
