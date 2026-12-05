#!/usr/bin/env python3
"""A fake roberto-server for tests/test_secure_network.py.

Linked under the name of every tool deploy/secure-network.sh and its rule script call. Each call is
appended to $STUB_LOG and acts on a small JSON state ($STUB_STATE): the chains of the filter table, ufw's
rules (kept as the commands `ufw show added` prints) and default for incoming, the Docker networks, the
host's addresses, the peers of the open SSH connections (`ss`) and the state of the boot unit. `systemctl restart` runs the unit's ExecStart from under $GMSHIELD_ROOT, so the
rule script itself runs against these fakes. iptables and ufw refuse a caller that is not root
($STUB_UID). A tool named in $STUB_FAIL (comma-separated; `tool` for every call, `tool:word` for the calls
with that argument) logs its call and exits 23.

The output formats are the ones Ubuntu 26.10 printed in the rehearsal of 2026-12-05 (ufw 0.36.2,
iptables 1.8.11 nf_tables), and the ones roberto-server's ss printed (iproute2 7.2.0).
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

NAME = Path(sys.argv[0]).name
ARGS = sys.argv[1:]
ROOT = os.environ.get("GMSHIELD_ROOT", "")
STATE = Path(os.environ["STUB_STATE"])
IS_ROOT = os.environ.get("STUB_UID", "0") == "0"
UNITS = Path(ROOT, "etc/systemd/system")


def load() -> dict:
    return json.loads(STATE.read_text())


def save(st: dict) -> None:
    STATE.write_text(json.dumps(st, indent=1))


# ---------- ufw ----------
def ufw_rule(words: list[str]) -> str:
    """The arguments of `ufw <rule>` as `ufw show added` writes the rule."""
    if "comment" in words:
        i = words.index("comment")
        return " ".join(words[:i]) + f" comment '{words[i + 1]}'"
    return " ".join(words)


def bare(rule: str) -> str:
    return rule.split(" comment '", 1)[0]


def ufw_lines(rule: str, verbose: bool = False) -> list[tuple[bool, str]]:
    """[(is IPv6, status line)] for one rule: one line for an IPv4 rule, two for a rule without addresses.
    A rule with a protocol and no port prints the protocol after its addresses (`Anywhere/tcp`)."""
    comment = rule.split(" comment '", 1)[1][:-1] if " comment '" in rule else ""
    w = bare(rule).split()
    action = w.pop(0).upper()
    direction = w.pop(0).upper() if w[0] in ("in", "out") else "IN"
    iface = ""
    if w[0] == "on":
        iface = f" on {w[1]}"
        w = w[2:]
    src = dst = "any"
    port = proto = ""
    if len(w) == 1:                                   # allow 22/tcp, allow OpenSSH
        port = "22/tcp" if w[0] == "ssh" else w[0]
    else:
        while w:
            key, value, w = w[0], w[1], w[2:]
            if key == "from":
                src = value
            elif key == "to":
                dst = value
            elif key in ("port", "app"):
                port = value
            elif key == "proto":
                proto = value
        if proto and port and not port[0].isalpha():
            port = f"{port}/{proto}"
    act = f"{action} {direction}" if verbose or direction != "IN" else action
    bare_proto = f"/{proto}" if proto and not port else ""     # no port: ufw writes the protocol on the addresses
    both_any = src == "any" and dst == "any"
    out = []
    for v6 in (False, True):
        if v6 and (src != "any" or dst != "any"):     # an IPv4 address: no IPv6 twin
            continue
        mark = " (v6)" if v6 else ""
        if bare_proto:
            to = dst + bare_proto if dst != "any" else "Anywhere" + (bare_proto if both_any else "")
            frm = src + bare_proto if src != "any" else "Anywhere" + (bare_proto if both_any else "") + mark
        else:
            to = " ".join(x for x in ("" if dst == "any" else dst, port) if x) or "Anywhere"
            frm = f"Anywhere{mark}" if src == "any" else src
        line = f"{to + mark + iface:<26} {act:<11} {frm:<26}"
        out.append((v6, line + (f" # {comment}" if comment else "")))
    return out


def ufw(st: dict) -> int:
    if not IS_ROOT:
        print("ERROR: You need to be root to run this script", file=sys.stderr)
        return 1
    rules = st["ufw"]["rules"]
    if ARGS in (["status"], ["status", "verbose"]):
        if not st["ufw"]["active"]:
            print("Status: inactive")
            return 0
        verbose = len(ARGS) == 2
        lines = [x for r in rules for x in ufw_lines(r, verbose)]
        print("Status: active")
        if verbose:
            print(f"Logging: on (low)\nDefault: {st['ufw'].get('default', 'deny')} (incoming), allow (outgoing), "
                  "deny (routed)\nNew profiles: skip")
        print("\nTo                         Action      From\n--                         ------      ----")
        for v6 in (False, True):
            for is6, line in lines:
                if is6 == v6:
                    print(line)
        print()
    elif ARGS == ["show", "added"]:
        print("Added user rules (see 'ufw status' for running firewall):")
        for r in rules:
            print(f"ufw {r}")
    elif ARGS[:1] == ["delete"]:
        want = " ".join(ARGS[1:])
        if want in [bare(r) for r in rules]:
            st["ufw"]["rules"] = [r for r in rules if bare(r) != want]
            print("Rule deleted")
        else:
            print("Could not delete non-existent rule")
    elif ARGS[:1] in (["allow"], ["limit"], ["deny"]):
        rule = ufw_rule(ARGS)
        if bare(rule) in [bare(r) for r in rules]:
            print("Skipping adding existing rule")
        else:
            rules.append(rule)
            print("Rule added")
    elif ARGS[:1] == ["prepend"] and ARGS[1:2] in (["allow"], ["limit"], ["deny"]):
        rule = ufw_rule(ARGS[1:])                     # first in the list; on an empty list ufw says "Rule added"
        if bare(rule) in [bare(r) for r in rules]:
            print("Skipping inserting existing rule")
        else:
            print("Rule inserted" if rules else "Rule added")
            rules.insert(0, rule)
    else:
        print(f"ufw stub: unknown call {ARGS}", file=sys.stderr)
        return 2
    return 0


# ---------- iptables ----------
def no_chain() -> int:
    print("iptables: No chain/target/match by that name.", file=sys.stderr)
    return 1


def iptables(st: dict) -> int:
    if not IS_ROOT:
        print("iptables v1.8.11 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)",
              file=sys.stderr)
        return 4
    chains = st["chains"]
    args = ARGS[2:] if ARGS[:1] == ["-w"] else ARGS
    op, chain, rest = args[0], args[1], args[2:]
    if op == "-N":
        if chain in chains:
            print("iptables: Chain already exists.", file=sys.stderr)
            return 1
        chains[chain] = []
        return 0
    if chain not in chains:
        return no_chain()
    if op == "-S":
        print(f"-N {chain}")
        for r in chains[chain]:
            print(f"-A {chain} {r}")
    elif op == "-I":
        chains[chain].insert(int(rest[0]) - 1, " ".join(rest[1:]))
    elif op == "-D":
        if not rest[0].isdigit() or int(rest[0]) > len(chains[chain]):
            print("iptables: Index of deletion too big.", file=sys.stderr)
            return 1
        chains[chain].pop(int(rest[0]) - 1)
    elif op == "-F":
        chains[chain] = []
    elif op == "-X":
        if chains[chain] or any(r.endswith(f"-j {chain}") for rs in chains.values() for r in rs):
            print("iptables: Directory not empty.", file=sys.stderr)   # what iptables says of a chain in use
            return 1
        del chains[chain]
    else:
        print(f"iptables stub: unknown call {ARGS}", file=sys.stderr)
        return 2
    return 0


def iptables_restore(st: dict) -> int:
    if not IS_ROOT:
        return 4
    if "--noflush" not in ARGS:                       # would empty every chain of the table, Docker's and ufw's
        st["chains"] = {}
    for line in sys.stdin.read().splitlines():
        if m := re.fullmatch(r":(\S+) - \[0:0\]", line):
            st["chains"][m.group(1)] = []             # created, or emptied when it exists
        elif m := re.fullmatch(r"-A (\S+) (.+)", line):
            if m.group(1) not in st["chains"]:
                return no_chain()
            st["chains"][m.group(1)].append(m.group(2))
        elif line not in ("*filter", "COMMIT"):
            print(f"iptables-restore: line not understood: {line}", file=sys.stderr)
            return 2
    return 0


# ---------- systemctl ----------
def systemctl(st: dict) -> int:
    verb, unit = ARGS[0], (ARGS[1] if len(ARGS) > 1 else "")
    state = st["units"].get(unit, {"enabled": False, "active": "inactive"})
    present = bool(unit) and (UNITS / unit).is_file()
    if verb == "daemon-reload":
        st["reloads"] += 1
    elif verb == "is-enabled":
        print("enabled" if state["enabled"] else "disabled" if present else "not-found")
        return 0 if state["enabled"] else 1
    elif verb == "is-active":
        print(state["active"])
        return 0 if state["active"] == "active" else 3
    elif verb in ("enable", "reenable"):
        if verb == "reenable":                         # the old links go first, whatever made them
            for link in UNITS.glob(f"*.wants/{unit}"):
                link.unlink()
        if not present:
            print(f"Failed to enable unit: Unit {unit} does not exist", file=sys.stderr)
            return 1
        wanted = re.search(r"^WantedBy=(.*)$", (UNITS / unit).read_text(), re.M).group(1).split()
        for target in wanted:                          # the links `systemctl enable` makes
            link = UNITS / f"{target}.wants" / unit
            link.parent.mkdir(parents=True, exist_ok=True)
            if not link.is_symlink():
                link.symlink_to(f"/etc/systemd/system/{unit}")
        st["units"][unit] = {**state, "enabled": True}
    elif verb == "disable":
        for link in UNITS.glob(f"*.wants/{unit}"):
            link.unlink()
        if unit in st["units"]:
            st["units"][unit]["enabled"] = False
    elif verb == "stop":
        if unit in st["units"]:
            st["units"][unit]["active"] = "inactive"
    elif verb == "restart":
        if not present:
            print(f"Failed to restart {unit}: Unit {unit} not found.", file=sys.stderr)
            return 5
        start = re.search(r"^ExecStart=(.*)$", (UNITS / unit).read_text(), re.M).group(1)
        save(st)
        rc = subprocess.run([ROOT + start]).returncode  # the rule script, against these fakes
        st.clear()
        st.update(load())
        st["units"][unit] = {**st["units"].get(unit, state), "active": "active" if rc == 0 else "failed"}
        if rc:
            print(f"Job for {unit} failed because the control process exited with error code.", file=sys.stderr)
            return 1
    else:
        print(f"systemctl stub: unknown call {ARGS}", file=sys.stderr)
        return 2
    return 0


def main() -> int:
    with open(os.environ["STUB_LOG"], "a") as log:
        log.write(" ".join([NAME, *ARGS]) + "\n")
    fails = [f.partition(":") for f in os.environ.get("STUB_FAIL", "").split(",")]
    if any(tool == NAME and (not word or word in ARGS) for tool, _, word in fails):
        print(f"{NAME}: injected failure", file=sys.stderr)
        return 23
    st = load()
    if NAME == "id":
        print(os.environ.get("STUB_UID", "0"))
        return 0
    if NAME == "docker":
        if ARGS[:2] == ["network", "inspect"] and ARGS[-1] in st["networks"]:
            print(st["networks"][ARGS[-1]])
            return 0
        if ARGS[:1] == ["info"]:
            print(st["driver"])
            return 0
        return 1
    if NAME == "ss":                                   # ss -Htn state established '( sport = :22 )'
        for peer in st.get("peers", []):
            print(f"0      0      192.168.15.8:22 {peer}")
        return 0
    if NAME == "ip":
        for i, a in enumerate(st["addresses"], 1):
            print(f"{i}: eth{i}    inet {a} brd 0.0.0.0 scope global eth{i}")
        return 0
    rc = {"ufw": ufw, "iptables": iptables, "iptables-restore": iptables_restore, "systemctl": systemctl}[NAME](st)
    save(st)
    return rc


if __name__ == "__main__":
    sys.exit(main())
