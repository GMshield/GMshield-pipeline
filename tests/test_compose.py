"""infra/compose.yaml: what every service of the data stack must keep (security report F7), and its
networks (F2, F8).
No YAML library: the file is read by its indentation, which is all these checks need.
Run: python3 -m unittest tests.test_compose -v
"""
import re
import subprocess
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
        self.assertEqual(set(self.services), {"postgres", "redis", "qdrant", "registry", "networks"})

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
        self.assertIn('test: ["CMD", "redis-cli", "-e", ', redis)

    def test_qdrant_starts_through_its_script_and_reads_the_copied_key(self):
        text = COMPOSE.read_text()
        qdrant = text.split("\n  qdrant:", 1)[1].split("\n  registry:", 1)[0]
        self.assertIn("- ./qdrant/start.sh:/gmshield/start.sh:ro", qdrant)
        self.assertIn('tmpfs: ["/run/gmshield-qdrant:size=1m"]', qdrant)
        self.assertRegex(qdrant, r"QDRANT__TLS__KEY: /run/gmshield-qdrant/tls\.key\b")
        self.assertNotRegex(qdrant, r"\n    user:")            # the script changes user: it must start as root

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
                                  "networks": ["edge", "app", "model", "outbound", "tunnel"]})
        self.assertNotIn("cloudflared", self.services)               # launch step D3, not this file yet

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
        self.assertEqual(self.lines[-1], 'exec setpriv --reuid "$user" --regid "$user" --clear-groups ./entrypoint.sh')

    def test_the_key_copy_gets_its_mode_before_its_owner(self):
        """Without FOWNER, root cannot change the mode of a file it has given away."""
        text = "\n".join(self.lines)
        self.assertLess(text.index('chmod 600 "$dir/tls.key"'), text.index('chown "$user:$user" "$dir/tls.key"'))
        self.assertLess(text.index('chmod 700 "$dir"'), text.index('chown "$user:$user"'))


if __name__ == "__main__":
    unittest.main()
