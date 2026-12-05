"""Tests for deploy/secure-network.sh against a fake server (tests/fixtures/secure-network/stub.py).

The system tools are PATH stubs that log their arguments and keep a small state; every file the script
touches lives under a temporary GMSHIELD_ROOT, the processes above the script included (a fake /proc), so
the address of the SSH client is read the way it is under sudo. The same rules were rehearsed with the real
tools (Docker 29.7.2, iptables 1.8.11, ufw 0.36.2, systemd, sshd, sudo-rs) on 2026-12-05: the formats the
stub prints are the ones seen there. Run: python3 -m unittest tests.test_secure_network -v
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import parallel

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "deploy" / "secure-network.sh"
STUB = Path(__file__).resolve().parent / "fixtures" / "secure-network" / "stub.py"
TOOLS = ["id", "iptables", "iptables-restore", "ufw", "systemctl", "docker", "ip", "ss"]
STEPS, REMOVE_STEPS = 5, 4
UNIT = "gmshield-egress.service"
RULES = "usr/local/sbin/gmshield-egress-rules"
STATE_DIR = "var/lib/gmshield/secure-network"
LAN_RULE = "allow from 192.168.15.0/24 to any port 22 proto tcp comment 'GMshield SSH from the LAN'"
OLLAMA_RULES = ["deny 11434/tcp comment 'ollama closed to LAN'",
                "allow in on gmshield-model from 172.30.5.0/24 to 172.30.5.1 port 11434 proto tcp "
                "comment 'GMshield worker network to Ollama'"]
RESOLVED = "run/systemd/resolve/resolv.conf"       # the DNS servers systemd-resolved got from DHCP
REFUSE = "REJECT --reject-with icmp-admin-prohibited"
# The whole chain, in order: what the two networks may send to anything that is not the server itself.
CHAIN = [
    "-s 172.30.6.0/24 -d 172.30.6.0/24 -j RETURN",                       # two containers of one network
    "-s 172.30.8.0/24 -d 172.30.8.0/24 -j RETURN",
    "-d 192.168.15.1/32 -p udp -m udp --dport 53 -j RETURN",             # DNS to the router
    "-d 192.168.15.1/32 -p tcp -m tcp --dport 53 -j RETURN",
    f"-d 10.0.0.0/8 -j {REFUSE}",                                        # nothing else to a private range
    f"-d 172.16.0.0/12 -j {REFUSE}",
    f"-d 192.168.0.0/16 -j {REFUSE}",
    f"-d 169.254.0.0/16 -j {REFUSE}",
    f"-d 100.64.0.0/10 -j {REFUSE}",
    "-p udp -m udp --dport 53 -j RETURN",                                # DNS to a public address
    "-p tcp -m tcp --dport 53 -j RETURN",
    "-s 172.30.6.0/24 -p tcp -m multiport --dports 443,587 -j RETURN",   # outbound: HTTPS and mail submission
    "-s 172.30.8.0/24 -p tcp -m tcp --dport 7844 -j RETURN",             # tunnel: Cloudflare's port
    "-s 172.30.8.0/24 -p udp -m udp --dport 7844 -j RETURN",
    f"-j {REFUSE}",                                                      # and nothing else
]
JUMPS = ["-s 172.30.6.0/24 -j GMSHIELD-EGRESS", "-s 172.30.8.0/24 -j GMSHIELD-EGRESS"]
MUTATING = {"iptables": ("-N", "-I", "-A", "-D", "-F", "-X"), "iptables-restore": None,
            "ufw": ("allow", "limit", "deny", "delete", "insert", "prepend", "reset", "enable", "disable", "--force",
                    "default"),
            "systemctl": ("daemon-reload", "enable", "reenable", "disable", "restart", "start", "stop")}


class SecureNetworkTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root, self.bin = base / "root", base / "bin"
        self.state, self.log = base / "state.json", base / "calls.log"
        self.bin.mkdir()
        self.root.mkdir()
        for tool in TOOLS:
            (self.bin / tool).symlink_to(STUB)
        self.state.write_text(json.dumps({
            "networks": {"gmshield-outbound": "false false 172.30.6.0/24", "gmshield-tunnel": "false false 172.30.8.0/24"},
            "driver": "iptables",
            "addresses": ["127.0.0.1/8", "192.168.15.8/24", "172.30.6.1/24", "172.30.8.1/24"],
            "ufw": {"active": True, "default": "deny", "rules": ["allow 22/tcp", *OLLAMA_RULES]},
            "peers": [],                                 # the clients of the open SSH connections, as ss prints them
            # Docker runs: its DOCKER-USER chain is there, with a rule somebody else put in it.
            "chains": {"FORWARD": ["-j DOCKER-USER", "-j DOCKER-FORWARD"], "DOCKER-USER": ["-i eth9 -j DROP"]},
            "units": {}, "reloads": 0}))
        self.log.touch()
        self.resolv(RESOLVED, "nameserver 192.168.15.1\nnameserver fe80::1298:5fff:fea9:4e30%3\nsearch .\n")

    def resolv(self, path: str, text: str) -> None:
        f = self.root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args, **env):
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "GMSHIELD_ROOT": str(self.root), "STUB_STATE": str(self.state),
             "STUB_LOG": str(self.log), "LC_ALL": "C", **env}
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=e, timeout=120)

    def st(self) -> dict:
        return json.loads(self.state.read_text())

    def edit(self, change) -> None:
        st = self.st()
        change(st)
        self.state.write_text(json.dumps(st))

    def snapshot(self) -> dict:
        files = {str(f.relative_to(self.root)): os.readlink(f) if f.is_symlink() else hashlib.sha256(f.read_bytes()).hexdigest()
                 for f in sorted(self.root.rglob("*")) if f.is_file() or f.is_symlink()}
        return {"files": files, "state": self.st()}

    def mutating_calls(self) -> list[str]:
        out = []
        for call in self.log.read_text().splitlines():
            tool, *args = call.split()
            verbs = MUTATING.get(tool, ())
            if verbs is None or any(a in verbs for a in args):
                out.append(call)
        return out

    def ufw_status(self) -> str:
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "STUB_STATE": str(self.state), "STUB_LOG": str(self.log)}
        return subprocess.run(["ufw", "status"], capture_output=True, text=True, env=e, check=True).stdout

    def session(self, *connections) -> None:
        """The processes above the script, the nearest first: this test process (the script's parent), then
        its parent, and so on. Each has the SSH_CONNECTION given, or none for None. Under sudo the script's
        own environment has no SSH_CONNECTION, and the script reads it from the processes above it."""
        pids = [os.getpid(), *range(900001, 900001 + len(connections) - 1), 1]
        for pid, parent, connection in zip(pids, pids[1:], connections):
            d = self.root / "proc" / str(pid)
            d.mkdir(parents=True)
            (d / "status").write_text(f"Name:\tbash\nPPid:\t{parent}\n")
            ssh = f"SSH_CONNECTION={connection}\0" if connection else ""
            (d / "environ").write_bytes(f"HOME=/home/roberto\0{ssh}TERM=xterm\0".encode())

    def apply_ok(self, **env):
        res = self.run_script("apply", **env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    # ---------- plan and refusals ----------
    def test_plan_without_root_changes_nothing_and_says_the_firewall_checks_need_root(self):
        before = self.snapshot()
        res = self.run_script("plan", STUB_UID="1000")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("nothing is changed", res.stdout)
        self.assertIn("not root: the firewall checks need root", res.stdout)
        self.assertEqual(res.stdout.count("[  --]"), STEPS)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutating_calls(), [])

    def test_plan_as_root_changes_nothing(self):
        before = self.snapshot()
        res = self.run_script("plan")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("not root", res.stdout)
        self.assertNotIn("apply would refuse", res.stdout)
        self.assertEqual(res.stdout.count("[  --]"), STEPS)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutating_calls(), [])

    def test_apply_refuses_before_the_stack_created_either_network(self):
        for name, facts in list(self.st()["networks"].items()):
            self.edit(lambda st: st["networks"].pop(name))
            before = self.snapshot()
            res = self.run_script("apply")
            self.assertEqual(res.returncode, 1, name)
            self.assertIn(f"refused: the network {name}", res.stderr)
            self.assertIn("deploy/stack.sh up first", res.stderr)
            self.assertIn("FAILED at step 0", res.stderr)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(self.mutating_calls(), [])
            self.assertIn(f"apply would refuse: the network {name}", self.run_script("plan").stdout)
            self.edit(lambda st: st["networks"].update({name: facts}))

    def test_apply_refuses_a_network_these_rules_would_not_cover(self):
        for name, good in list(self.st()["networks"].items()):
            subnet = good.split()[-1]
            for facts in (f"true false {subnet}",            # internal: not the network of infra/compose.yaml
                          f"false true {subnet}",            # IPv6 on: the rules are IPv4 rules
                          "false false 172.31.8.0/24"):      # another subnet
                self.edit(lambda st: st["networks"].update({name: facts}))
                before = self.snapshot()
                res = self.run_script("apply")
                self.assertEqual(res.returncode, 1, facts)
                self.assertIn(f"refused: the network {name}", res.stderr)
                self.assertEqual(self.snapshot(), before)
            self.edit(lambda st: st["networks"].update({name: good}))

    def test_apply_refuses_when_a_tool_is_missing(self):
        # Only the stubs and what the preconditions call: this machine's own ss is out of reach.
        tools = Path(self.tmp.name) / "tools"
        tools.mkdir()
        for name in ("bash", "grep", "sed", "python3"):                   # python3 runs the stubs
            (tools / name).symlink_to(shutil.which(name))
        (self.bin / "ss").unlink()
        before = self.snapshot()
        res = self.run_script("apply", PATH=f"{self.bin}:{tools}")
        self.assertEqual(res.returncode, 1)
        self.assertIn("refused: missing tool: ss", res.stderr)
        self.assertIn("FAILED at step 0", res.stderr)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutating_calls(), [])

    def test_apply_refuses_when_ufw_lets_everything_in_by_default(self):
        self.edit(lambda st: st["ufw"].update({"default": "allow"}))
        before = self.snapshot()
        res = self.run_script("apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn("refused: ufw's default for incoming is not deny or reject", res.stderr)
        self.assertIn("FAILED at step 0", res.stderr)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutating_calls(), [])
        self.assertIn("apply would refuse: ufw's default for incoming", self.run_script("plan").stdout)
        self.edit(lambda st: st["ufw"].update({"default": "reject"}))
        self.apply_ok()

    def test_apply_refuses_while_the_dns_server_is_a_private_address_other_than_the_router(self):
        for server in ("192.168.15.254", "10.0.0.53", "172.16.0.1", "100.64.0.1"):
            self.resolv(RESOLVED, f"nameserver 192.168.15.1\nnameserver {server}\n")
            before = self.snapshot()
            res = self.run_script("apply")
            self.assertEqual(res.returncode, 1, server)
            self.assertIn(f"refused: this server's DNS server {server} is a private address other than the router "
                          "192.168.15.1", res.stderr)
            self.assertIn("FAILED at step 0", res.stderr)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(self.mutating_calls(), [])
            self.assertIn(f"apply would refuse: this server's DNS server {server}", self.run_script("plan").stdout)

    def test_the_router_a_public_dns_server_and_the_local_stub_let_apply_through(self):
        (self.root / RESOLVED).unlink()
        for text in ("nameserver 8.8.8.8\nnameserver 1.1.1.1\n", "nameserver 127.0.0.53\noptions edns0\n"):
            self.resolv("etc/resolv.conf", text)       # without systemd-resolved's list, the host's own file
            self.assertNotIn("apply would refuse", self.run_script("plan").stdout, text)
        self.resolv(RESOLVED, "nameserver 192.168.15.1\n")
        self.resolv("etc/resolv.conf", "nameserver 127.0.0.53\n")    # the stub: systemd-resolved's list decides
        self.apply_ok()

    def test_apply_refuses_when_it_cannot_read_the_dns_servers(self):
        (self.root / RESOLVED).unlink()
        res = self.run_script("apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn("refused: cannot read this server's DNS servers", res.stderr)
        self.assertEqual(self.mutating_calls(), [])

    def test_a_chain_that_let_dns_reach_any_private_address_is_replaced_whole(self):
        """The chain of GMshield-pipeline #79, which let DNS through to every address, LAN devices included."""
        self.apply_ok()
        old = [r for r in CHAIN if "192.168.15.1/32" not in r]
        old = [*old[:2], *old[-6:-4], *old[2:-6], *old[-4:]]
        self.assertEqual(old[2:4], ["-p udp -m udp --dport 53 -j RETURN", "-p tcp -m tcp --dport 53 -j RETURN"])
        self.edit(lambda st: st["chains"].update({"GMSHIELD-EGRESS": old}))
        self.assertIn("[  --] 3 Filter", self.run_script("plan").stdout)
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), STEPS - 1)
        self.assertEqual(self.st()["chains"]["GMSHIELD-EGRESS"], CHAIN)
        self.assertEqual(self.st()["chains"]["DOCKER-USER"], [*JUMPS, "-i eth9 -j DROP"])

    def test_with_ufw_inactive_no_ssh_step_reads_as_done(self):
        self.edit(lambda st: st["ufw"].update({"active": False, "rules": []}))
        for cmd in ("plan", "status"):
            out = self.run_script(cmd).stdout
            self.assertIn("[  --] 4 Allow SSH", out)
            self.assertIn("[  --] 5 Remove every other", out)
        self.assertIn("apply would refuse: ufw is not active", self.run_script("plan").stdout)

    def test_apply_refuses_when_docker_or_ufw_would_not_enforce_the_rules(self):
        self.edit(lambda st: st.update({"driver": "nftables"}))
        res = self.run_script("apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn("iptables driver", res.stderr)
        self.assertIn("apply would refuse: Docker does not use its iptables driver", self.run_script("plan").stdout)
        self.edit(lambda st: (st.update({"driver": "iptables"}), st["ufw"].update({"active": False})))
        before = self.snapshot()
        res = self.run_script("apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn("ufw is not active", res.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_plan_as_root_lists_what_step_5_would_remove_and_what_it_would_leave(self):
        self.edit(lambda st: st["ufw"].update({"rules": ["allow 22/tcp", "allow OpenSSH comment 'old'", "allow 22,80/tcp",
                                                         "allow to any proto tcp", *OLLAMA_RULES]}))
        before = self.snapshot()
        out = self.run_script("plan").stdout
        removed, left = out.split("Step 5 would remove these ufw rules")[1].split("remove them by hand:")
        self.assertEqual([x.strip() for x in removed.splitlines()[1:-1]], ["ufw allow 22/tcp", "ufw allow OpenSSH comment 'old'"])
        self.assertEqual([x.split()[0] for x in left.splitlines()[1:]], ["22,80/tcp", "Anywhere/tcp"] * 2)   # IPv4, IPv6
        self.assertNotIn("11434", removed + left)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutating_calls(), [])
        self.edit(lambda st: st["ufw"].update({"rules": [*OLLAMA_RULES]}))       # nothing of either kind: it says so
        self.assertEqual(self.run_script("plan").stdout.count("\n  none\n"), 2)
        self.assertNotIn("Step 5 would remove", self.run_script("plan", STUB_UID="1000").stdout)

    def test_apply_and_remove_refuse_without_root(self):
        before = self.snapshot()
        for cmd in ("apply", "remove"):
            res = self.run_script(cmd, STUB_UID="1000")
            self.assertEqual(res.returncode, 1)
            self.assertIn("not root", res.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_usage(self):
        self.assertEqual(self.run_script().returncode, 2)
        self.assertEqual(self.run_script("apply", "--now").returncode, 2)
        self.assertEqual(self.run_script("undo").returncode, 2)

    # ---------- apply ----------
    def test_apply_filters_both_networks_and_limits_ssh_to_the_lan(self):
        res = self.apply_ok()
        st = self.st()
        # the exact rules, each once; the jumps first in DOCKER-USER, the other rule there kept below them
        self.assertEqual(st["chains"]["GMSHIELD-EGRESS"], CHAIN)
        self.assertEqual(st["chains"]["DOCKER-USER"], [*JUMPS, "-i eth9 -j DROP"])
        self.assertEqual(st["chains"]["FORWARD"], ["-j DOCKER-USER", "-j DOCKER-FORWARD"])
        # the rule script and the unit that runs it before Docker at every boot
        script = self.root / RULES
        self.assertEqual(script.stat().st_mode & 0o777, 0o755)
        self.assertIn("iptables-restore -w 10 --noflush", script.read_text())
        unit = (self.root / "etc/systemd/system" / UNIT).read_text()
        self.assertIn("Before=docker.service\n", unit)
        self.assertIn("Type=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/sbin/gmshield-egress-rules\n", unit)
        self.assertIn("WantedBy=multi-user.target docker.service\n", unit)
        self.assertEqual(st["units"][UNIT], {"enabled": True, "active": "active"})
        for target in ("multi-user.target", "docker.service"):
            self.assertTrue((self.root / "etc/systemd/system" / f"{target}.wants" / UNIT).is_symlink())
        # SSH: the LAN alone; the rule for every address is gone, IPv4 and IPv6; nothing else in ufw changed
        self.assertEqual(st["ufw"]["rules"], [LAN_RULE, *OLLAMA_RULES])
        status = self.ufw_status()
        self.assertRegex(status, r"(?m)^22/tcp +ALLOW +192\.168\.15\.0/24 +# GMshield SSH from the LAN$")
        self.assertEqual([x for x in status.splitlines() if x.startswith("22")], [
            "22/tcp                     ALLOW       192.168.15.0/24            # GMshield SSH from the LAN"])
        self.assertNotIn("(v6)             ALLOW", status)
        self.assertEqual((self.root / STATE_DIR / "ssh-rules.removed").read_text(), "ufw allow 22/tcp\n")
        self.assertTrue((self.root / STATE_DIR / "ssh-lan-rule.added").exists())
        self.assertEqual(res.stdout.count("already done"), 0)
        self.assertIn("DONE", res.stdout)
        self.assertIn("open a second one", res.stdout)

    def test_the_lan_rule_goes_first_so_that_no_deny_comes_before_it(self):
        deny = "deny from 192.168.0.0/16 to any port 22 proto tcp"       # dead while the wide allow sits above it
        self.edit(lambda st: st["ufw"].update({"rules": ["allow 22/tcp", deny]}))
        self.apply_ok()
        self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, deny])
        self.assertIn("ufw prepend allow from 192.168.15.0/24 to any port 22 proto tcp", self.log.read_text())
        status = [x for x in self.ufw_status().splitlines() if x.startswith("22")]
        self.assertRegex(status[0], r"^22/tcp +ALLOW +192\.168\.15\.0/24 ")
        self.assertRegex(status[1], r"^22/tcp +DENY +192\.168\.0\.0/16 *$")

    def test_a_changed_unit_is_enabled_again_without_the_links_of_the_old_one(self):
        self.apply_ok()
        units = self.root / "etc/systemd/system"
        (units / UNIT).write_text((units / UNIT).read_text().replace("WantedBy=", "WantedBy=network.target "))
        stale = units / "network.target.wants" / UNIT
        stale.parent.mkdir()
        stale.symlink_to(f"/etc/systemd/system/{UNIT}")
        self.assertIn("[  --] 2 Install and enable", self.run_script("plan").stdout)
        self.apply_ok()
        self.assertFalse(stale.is_symlink())
        self.assertEqual(sorted(p.parent.name for p in units.glob(f"*.wants/{UNIT}")),
                         ["docker.service.wants", "multi-user.target.wants"])

    def test_rerun_changes_nothing_and_duplicates_no_rule(self):
        self.apply_ok()
        self.log.write_text("")
        before = self.snapshot()
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), STEPS)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutating_calls(), [])

    def test_the_rule_script_run_again_duplicates_nothing(self):
        """The unit runs it at every boot, and `systemctl restart` on a running server."""
        self.apply_ok()
        before = self.st()["chains"]
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "STUB_STATE": str(self.state), "STUB_LOG": str(self.log)}
        for _ in range(2):
            subprocess.run([str(self.root / RULES)], env=env, check=True)
        self.assertEqual(self.st()["chains"], before)

    def test_at_boot_the_rule_script_creates_docker_user_before_docker_does(self):
        self.apply_ok()
        self.edit(lambda st: st.update({"chains": {}}))           # a reboot: no chain is left, Docker has not started
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "STUB_STATE": str(self.state), "STUB_LOG": str(self.log)}
        subprocess.run([str(self.root / RULES)], env=env, check=True)
        self.assertEqual(self.st()["chains"], {"DOCKER-USER": JUMPS, "GMSHIELD-EGRESS": CHAIN})

    def test_jumps_that_are_no_longer_first_are_put_back_first_once_each(self):
        self.apply_ok()

        def tamper(st):
            st["chains"]["DOCKER-USER"] = ["-s 172.30.6.0/24 -j ACCEPT", JUMPS[0], "-i eth9 -j DROP", JUMPS[1], JUMPS[1]]
            st["chains"]["GMSHIELD-EGRESS"].insert(0, "-j RETURN")
        self.edit(tamper)
        self.assertIn("[  --] 3 Filter", self.run_script("plan").stdout)
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), STEPS - 1)
        st = self.st()
        self.assertEqual(st["chains"]["GMSHIELD-EGRESS"], CHAIN)
        self.assertEqual(st["chains"]["DOCKER-USER"], [*JUMPS, "-s 172.30.6.0/24 -j ACCEPT", "-i eth9 -j DROP"])

    def test_a_failure_names_the_step_and_a_rerun_resumes(self):
        res = self.run_script("apply", STUB_FAIL="ufw:allow")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("FAILED at step 4", res.stderr)
        self.assertEqual(self.st()["chains"]["GMSHIELD-EGRESS"], CHAIN)            # steps 1 to 3 stay done
        self.assertEqual(self.st()["ufw"]["rules"], ["allow 22/tcp", *OLLAMA_RULES])
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), 3)
        self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, *OLLAMA_RULES])

    def test_a_unit_that_fails_is_named_and_shown_by_status(self):
        res = self.run_script("apply", STUB_FAIL="iptables-restore")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("FAILED at step 3", res.stderr)
        self.assertIn("journalctl -u gmshield-egress.service", res.stderr)
        self.assertEqual(self.st()["ufw"]["rules"], ["allow 22/tcp", *OLLAMA_RULES])  # SSH untouched
        res = self.run_script("status")
        self.assertIn("[  --] 3 Filter", res.stdout)
        self.assertIn("Boot unit gmshield-egress.service: enabled, failed", res.stdout)

    def test_a_unit_that_failed_at_boot_never_counts_as_done(self):
        self.apply_ok()
        self.edit(lambda st: st["units"][UNIT].update({"active": "failed"}))
        res = self.run_script("status")
        self.assertIn("[  --] 3 Filter", res.stdout)
        self.assertIn("enabled, failed", res.stdout)
        self.assertEqual(res.stdout.count("[done]"), STEPS - 1)

    def test_an_unreadable_firewall_never_counts_as_done(self):
        self.apply_ok()
        res = self.run_script("plan", STUB_UID="1000")       # iptables and ufw need root
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[done] 1 Install the rule script", res.stdout)
        self.assertIn("[done] 2 Install and enable", res.stdout)
        for n in (3, 4, 5):
            self.assertIn(f"[  --] {n} ", res.stdout)

    # ---------- no lockout ----------
    def refused_from(self, address: str, res) -> None:
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn(f"this session comes from {address}, outside 192.168.15.0/24", res.stderr)
        self.assertIn("FAILED at step 4", res.stderr)
        st = self.st()
        self.assertEqual(st["ufw"]["rules"], ["allow 22/tcp", *OLLAMA_RULES])        # SSH as it was
        self.assertEqual(st["chains"]["GMSHIELD-EGRESS"], CHAIN)                     # nothing else undone
        self.assertEqual(st["units"][UNIT], {"enabled": True, "active": "active"})
        self.assertFalse((self.root / STATE_DIR).exists())

    def test_apply_from_outside_the_lan_refuses_the_ssh_steps_and_undoes_nothing(self):
        res = self.run_script("apply", SSH_CONNECTION="203.0.113.7 50112 192.168.15.8 22")
        self.refused_from("203.0.113.7", res)
        res = self.apply_ok(SSH_CONNECTION="192.168.15.10 50112 192.168.15.8 22")    # then from the LAN: it resumes
        self.assertEqual(res.stdout.count("already done"), 3)
        self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, *OLLAMA_RULES])

    def test_under_sudo_the_client_address_is_read_from_the_processes_above(self):
        self.session("2804:14c:5bb8::10 50112 2804:14c:5bb8::8 22")                   # an IPv6 client is never the LAN
        self.refused_from("2804:14c:5bb8::10", self.run_script("apply"))
        self.assertIn("This session's SSH client: 2804:14c:5bb8::10", self.run_script("status").stdout)

    def test_the_client_address_is_looked_for_more_than_one_process_up(self):
        self.session(None, "203.0.113.7 50112 192.168.15.8 22")          # sudo's parent has none, the shell above has it
        self.refused_from("203.0.113.7", self.run_script("apply"))

    def refused_for_peer(self, address: str, res) -> None:
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn(f"an open SSH connection comes from {address}, outside 192.168.15.0/24", res.stderr)
        self.assertIn("FAILED at step 4", res.stderr)
        self.assertEqual(self.st()["ufw"]["rules"], ["allow 22/tcp", *OLLAMA_RULES])
        self.assertFalse((self.root / STATE_DIR).exists())

    def test_an_open_ssh_connection_from_outside_the_lan_refuses_the_ssh_steps(self):
        """Under tmux, screen or a detached job no process above has SSH_CONNECTION: the sockets tell."""
        for peer, address in (("203.0.113.7:50112", "203.0.113.7"), ("[2804:14c:5bb8::10]:50112", "2804:14c:5bb8::10"),
                              ("[::ffff:203.0.113.7]:50112", "203.0.113.7")):
            self.edit(lambda st: st.update({"peers": ["192.168.15.10:57524", peer]}))
            self.refused_for_peer(address, self.run_script("apply"))
        self.assertIn("Open SSH connections from: 192.168.15.10 203.0.113.7", self.run_script("status").stdout)

    def test_another_session_from_outside_the_lan_refuses_even_when_this_one_is_on_the_lan(self):
        self.session("192.168.15.10 57524 192.168.15.8 22")
        self.edit(lambda st: st.update({"peers": ["192.168.15.10:57524", "203.0.113.7:50112"]}))
        self.refused_for_peer("203.0.113.7", self.run_script("apply"))

    def test_open_ssh_connections_from_the_lan_only_let_apply_through(self):
        self.edit(lambda st: st.update({"peers": ["192.168.15.10:57524", "192.168.15.10:57530",
                                                  "[::ffff:192.168.15.77]:40000"]}))
        self.apply_ok()
        self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, *OLLAMA_RULES])
        self.assertIn("Open SSH connections from: 192.168.15.10 192.168.15.77\n", self.run_script("status").stdout)

    def test_connections_that_cannot_be_listed_keep_the_ssh_rules(self):
        res = self.run_script("apply", STUB_FAIL="ss")
        self.assertEqual(res.returncode, 1)
        self.assertIn("cannot list the open SSH connections", res.stderr)
        self.assertIn("FAILED at step 4", res.stderr)
        self.assertEqual(self.st()["ufw"]["rules"], ["allow 22/tcp", *OLLAMA_RULES])

    def test_the_step_that_removes_the_other_rules_is_guarded_too(self):
        mine = "allow from 192.168.15.0/24 to any port 22 proto tcp"     # step 4 is done already: its guard never runs
        self.edit(lambda st: st["ufw"].update({"rules": [mine, "allow 22/tcp"]}))
        for env, peers in (({"SSH_CONNECTION": "203.0.113.7 50112 192.168.15.8 22"}, []), ({}, ["203.0.113.7:50112"])):
            self.edit(lambda st: st.update({"peers": peers}))
            res = self.run_script("apply", **env)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("203.0.113.7, outside 192.168.15.0/24", res.stderr)
            self.assertIn("FAILED at step 5", res.stderr)
            self.assertEqual(self.st()["ufw"]["rules"], [mine, "allow 22/tcp"])
            self.assertFalse((self.root / STATE_DIR).exists())

    def test_a_neighbouring_subnet_is_not_the_lan(self):
        for address in ("192.168.14.255", "192.168.16.0", "192.168.150.10", "172.30.6.2", "10.0.0.5"):
            res = self.run_script("apply", SSH_CONNECTION=f"{address} 50112 192.168.15.8 22")
            self.refused_from(address, res)

    def test_from_the_lan_under_sudo_and_from_the_console_apply_goes_through(self):
        self.session("192.168.15.10 50112 192.168.15.8 22")
        self.apply_ok()
        self.assertIn("This session's SSH client: 192.168.15.10", self.run_script("status").stdout)
        self.assertEqual(self.run_script("remove").returncode, 0)
        (self.root / "proc").rename(self.root / "proc.gone")              # the console: no SSH session above
        self.apply_ok()
        self.assertIn("This session's SSH client: none", self.run_script("status").stdout)

    def test_an_ipv4_client_written_the_ipv6_way_is_still_the_lan(self):
        self.apply_ok(SSH_CONNECTION="::ffff:192.168.15.254 50112 ::ffff:192.168.15.8 22")
        self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, *OLLAMA_RULES])

    def test_a_server_that_is_not_on_that_lan_keeps_its_ssh_rules(self):
        self.edit(lambda st: st.update({"addresses": ["127.0.0.1/8", "192.168.1.8/24", "172.30.6.1/24"]}))
        res = self.run_script("apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn("this server has no address in 192.168.15.0/24", res.stderr)
        self.assertEqual(self.st()["ufw"]["rules"], ["allow 22/tcp", *OLLAMA_RULES])

    def test_once_ssh_is_limited_a_rerun_from_elsewhere_touches_nothing(self):
        self.apply_ok()
        self.log.write_text("")
        res = self.apply_ok(SSH_CONNECTION="203.0.113.7 50112 192.168.15.8 22")
        self.assertEqual(res.stdout.count("already done"), STEPS)
        self.assertEqual(self.mutating_calls(), [])

    # ---------- every way SSH may have been allowed ----------
    def test_every_form_of_an_ssh_rule_goes_and_comes_back(self):
        forms = ["allow OpenSSH", "limit 22/tcp", "allow 22 comment 'ssh, from anywhere'",
                 "allow from 172.16.0.0/12 to any port 22 proto tcp",
                 "allow in on wlp3s0 to any port 22 proto tcp", "allow from 10.0.0.0/8 to any app OpenSSH"]
        kept = ["allow out 22/tcp", "allow 443/tcp", "allow 22/udp", "deny from 10.9.9.9 to any port 22 proto tcp",
                "allow from 192.168.15.0/24 to 192.168.15.8 port 22 proto tcp", *OLLAMA_RULES]
        self.edit(lambda st: st["ufw"].update({"rules": [*forms, *kept]}))
        self.apply_ok()
        self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, *kept])
        self.assertEqual((self.root / STATE_DIR / "ssh-rules.removed").read_text().splitlines(), [f"ufw {r}" for r in forms])
        res = self.run_script("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.st()["ufw"]["rules"], [*kept, *forms])

    def test_each_form_of_an_ssh_rule_alone_is_seen_and_removed(self):
        for form in ("allow OpenSSH", "limit 22/tcp", "allow in on wlp3s0 to any port 22 proto tcp"):
            self.edit(lambda st: st["ufw"].update({"rules": [form, *OLLAMA_RULES]}))
            self.assertIn("[  --] 5 Remove every other", self.run_script("plan").stdout, form)
            self.apply_ok()
            self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, *OLLAMA_RULES], form)
            self.assertEqual((self.root / STATE_DIR / "ssh-rules.removed").read_text(), f"ufw {form}\n")
            self.assertEqual(self.run_script("remove").returncode, 0)

    def test_a_rule_for_a_protocol_and_no_port_lets_ssh_in_unless_it_is_udp(self):
        self.edit(lambda st: st["ufw"].update({"rules": ["allow to any proto udp", "allow from 10.0.0.5 proto udp",
                                                         "allow to 10.0.0.1 proto udp", LAN_RULE]}))
        for shown in ("Anywhere/udp ", "10.0.0.5/udp ", "10.0.0.1/udp "):
            self.assertIn(shown, self.ufw_status())
        self.assertIn("[done] 5 Remove every other", self.run_script("plan").stdout)
        for rule, shown in (("allow to any proto tcp", "Anywhere/tcp"), ("allow to 10.0.0.1 proto tcp", "10.0.0.1/tcp"),
                            ("allow from 172.16.0.0/12 to 10.0.0.0/8 proto tcp", "10.0.0.0/8/tcp"),
                            ("allow in on wlp3s0 proto tcp", "Anywhere/tcp on wlp3s0")):
            self.edit(lambda st: st["ufw"].update({"rules": [rule, LAN_RULE]}))
            self.assertRegex(self.ufw_status(), rf"(?m)^{shown} +ALLOW ")
            self.assertIn("[  --] 5 Remove every other", self.run_script("plan").stdout, rule)
            res = self.run_script("apply")
            self.assertEqual(res.returncode, 1, rule)
            self.assertIn("FAILED at step 5", res.stderr)
            self.assertIn(shown, res.stderr)
            self.assertEqual(self.st()["ufw"]["rules"], [rule, LAN_RULE])

    def test_removable_and_unremovable_rules_together_stop_at_step_5_and_a_rerun_resumes(self):
        self.edit(lambda st: st["ufw"].update({"rules": ["allow 22/tcp", "allow 22,80/tcp", "allow OpenSSH", *OLLAMA_RULES]}))
        res = self.run_script("apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn("FAILED at step 5", res.stderr)
        self.assertIn("22,80/tcp", res.stderr)
        after = [LAN_RULE, "allow 22,80/tcp", *OLLAMA_RULES]              # the removable ones gone, the LAN rule there
        self.assertEqual(self.st()["ufw"]["rules"], after)
        removed = self.root / STATE_DIR / "ssh-rules.removed"
        self.assertEqual(removed.read_text(), "ufw allow 22/tcp\nufw allow OpenSSH\n")
        self.assertTrue((self.root / STATE_DIR / "ssh-lan-rule.added").exists())
        res = self.run_script("apply")                                    # nothing new: it stops at the same rule
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stdout.count("already done"), STEPS - 1)
        self.assertEqual(self.st()["ufw"]["rules"], after)
        self.assertEqual(removed.read_text(), "ufw allow 22/tcp\nufw allow OpenSSH\n")
        self.edit(lambda st: st["ufw"]["rules"].remove("allow 22,80/tcp"))   # removed by hand, as the message says
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), STEPS)
        self.assertEqual(self.run_script("remove").returncode, 0)
        self.assertEqual(self.st()["ufw"]["rules"], [*OLLAMA_RULES, "allow 22/tcp", "allow OpenSSH"])

    def test_a_rule_written_with_characters_the_script_does_not_pass_on_stops_the_step(self):
        odd = "allow in on we!rd to any port 22 proto tcp"
        self.edit(lambda st: st["ufw"].update({"rules": [odd, *OLLAMA_RULES]}))
        res = self.run_script("apply")
        self.assertEqual(res.returncode, 1)
        self.assertIn(f"cannot read this ufw rule: ufw {odd}", res.stderr)
        self.assertIn("FAILED at step 5", res.stderr)
        self.assertIn(odd, self.st()["ufw"]["rules"])

    def test_a_rule_that_cannot_be_removed_whole_stops_the_step_and_is_named(self):
        for rule, shown in (("allow 22,80/tcp", "22,80/tcp"), ("allow 20:25/tcp", "20:25/tcp"),
                            ("allow from 172.16.0.0/12 to 172.30.6.1", "172.30.6.1"),
                            ("allow from 172.16.0.0/12", "172.16.0.0/12")):
            self.edit(lambda st: st["ufw"].update({"rules": [rule, *OLLAMA_RULES]}))
            res = self.run_script("apply")
            self.assertEqual(res.returncode, 1, rule)
            self.assertIn("FAILED at step 5", res.stderr)
            self.assertIn("Remove it by hand", res.stderr)
            self.assertIn(shown, res.stderr)
            self.assertIn(rule, self.st()["ufw"]["rules"])                 # still there: it opens other ports too
            self.assertIn("[  --] 5 Remove every other", self.run_script("status").stdout)
            self.assertEqual(self.run_script("remove").returncode, 0)

    def test_an_ssh_rule_for_the_lan_that_was_already_there_is_kept_by_remove(self):
        mine = "allow from 192.168.15.0/24 to any port 22 proto tcp"
        self.edit(lambda st: st["ufw"].update({"rules": ["allow 22/tcp", mine]}))
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), 1)
        self.assertEqual(self.st()["ufw"]["rules"], [mine])
        self.assertEqual(self.run_script("remove").returncode, 0)
        self.assertEqual(self.st()["ufw"]["rules"], [mine, "allow 22/tcp"])

    # ---------- remove ----------
    def test_remove_puts_back_what_apply_changed(self):
        before = self.snapshot()
        self.apply_ok()
        res = self.run_script("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("already done"), 0)
        after = self.snapshot()
        self.assertEqual(after["files"], before["files"])                # no script, unit, link or state file left
        st = after["state"]
        self.assertEqual(st["chains"], before["state"]["chains"])        # the chain and its jumps gone, the rest kept
        self.assertEqual(sorted(st["ufw"]["rules"]), sorted(before["state"]["ufw"]["rules"]))
        self.assertEqual(st["units"][UNIT], {"enabled": False, "active": "inactive"})
        status = self.ufw_status()
        self.assertRegex(status, r"(?m)^22/tcp +ALLOW +Anywhere *$")
        self.assertRegex(status, r"(?m)^22/tcp \(v6\) +ALLOW +Anywhere \(v6\) *$")
        self.assertNotIn("192.168.15.0/24", status)
        self.assertEqual(self.run_script("status").stdout.count("[  --]"), STEPS)

    def nothing_to_remove(self):
        self.log.write_text("")
        before = self.snapshot()
        res = self.run_script("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("already done"), REMOVE_STEPS)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutating_calls(), [])

    def test_remove_twice_changes_nothing(self):
        self.apply_ok()
        self.assertEqual(self.run_script("remove").returncode, 0)
        self.nothing_to_remove()

    def test_remove_where_apply_never_ran_changes_nothing(self):
        self.nothing_to_remove()

    def test_remove_after_an_apply_that_stopped_halfway(self):
        res = self.run_script("apply", SSH_CONNECTION="203.0.113.7 50112 192.168.15.8 22")
        self.assertEqual(res.returncode, 1)
        before_ufw = self.st()["ufw"]["rules"]
        self.assertEqual(self.run_script("remove").returncode, 0)
        st = self.st()
        self.assertNotIn("GMSHIELD-EGRESS", st["chains"])
        self.assertEqual(st["chains"]["DOCKER-USER"], ["-i eth9 -j DROP"])
        self.assertEqual(st["ufw"]["rules"], before_ufw)
        self.assertFalse((self.root / RULES).exists())

    def test_remove_never_takes_away_the_last_rule_that_lets_ssh_in(self):
        self.apply_ok()
        (self.root / STATE_DIR / "ssh-rules.removed").unlink()            # nothing to put back
        res = self.run_script("remove")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("no other rule allows SSH", res.stdout)
        self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, *OLLAMA_RULES])

    def test_remove_keeps_the_lan_rule_when_only_a_narrower_ssh_rule_is_left(self):
        for narrow in ("allow from 10.0.0.5 to any port 22 proto tcp", "allow in on wlp3s0 to any port 22 proto tcp",
                       "allow from any to 10.0.0.1 port 22 proto tcp"):
            self.edit(lambda st: st["ufw"].update({"rules": [narrow]}))
            self.apply_ok()
            self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE])
            res = self.run_script("remove")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("no other rule allows SSH from anywhere: the rule for 192.168.15.0/24 stays", res.stdout)
            self.assertEqual(self.st()["ufw"]["rules"], [LAN_RULE, narrow], narrow)
            self.assertFalse((self.root / STATE_DIR).exists())

    def test_remove_says_where_the_ssh_rules_came_back(self):
        self.apply_ok()
        res = self.run_script("remove")
        self.assertIn("at the end of ufw's list", res.stdout)
        self.assertEqual(self.st()["ufw"]["rules"], [*OLLAMA_RULES, "allow 22/tcp"])

    def test_apply_after_remove_is_a_first_apply_again(self):
        self.apply_ok()
        first = self.snapshot()
        self.assertEqual(self.run_script("remove").returncode, 0)
        res = self.apply_ok()
        self.assertEqual(res.stdout.count("already done"), 0)
        second = self.snapshot()
        self.assertEqual(second["files"], first["files"])
        self.assertEqual(second["state"]["chains"], first["state"]["chains"])
        self.assertEqual(sorted(second["state"]["ufw"]["rules"]), sorted(first["state"]["ufw"]["rules"]))

    # ---------- status ----------
    def test_status_reports_every_step_the_unit_and_the_rules(self):
        self.apply_ok()
        res = self.run_script("status")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.count("[done]"), STEPS)
        self.assertIn("Boot unit gmshield-egress.service: enabled, active", res.stdout)
        self.assertIn("This session's SSH client: none", res.stdout)
        self.assertIn("  -A DOCKER-USER -s 172.30.8.0/24 -j GMSHIELD-EGRESS", res.stdout)
        self.assertIn(f"  -A GMSHIELD-EGRESS {CHAIN[-1]}", res.stdout)
        self.assertRegex(res.stdout, r"(?m)^  22/tcp +ALLOW +192\.168\.15\.0/24")
        res = self.run_script("status", STUB_UID="1000")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("not root: the firewall checks need root", res.stdout)
        self.assertNotIn("GMSHIELD-EGRESS:", res.stdout)


def load_tests(loader, tests, pattern):
    """Side by side: each test has its own folder and spends its time in child processes."""
    return parallel.Suite(tests)


if __name__ == "__main__":
    unittest.main()
