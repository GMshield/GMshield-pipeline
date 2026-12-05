#!/usr/bin/env python3
"""A fake roberto-server for tests/test_secure_host.py.

Linked under the name of every tool deploy/secure-host.sh calls. Each call is appended to $STUB_LOG and
acts on a small JSON state ($STUB_STATE): the user's groups, the units' states, the kernel's settings
(`sysctl`), the configuration the running sshd has loaded, and whether memory is reserved for a crash
kernel. The files are real, under $GMSHIELD_ROOT: `sshd` reads etc/ssh the way sshd does (the first value
wins, `Include` in place, AllowUsers adding up, and what follows a `Match` line in a file left out of
`sshd -T`, which applies no Match block), `update-grub` sources etc/default/grub and grub.d/*.cfg
with sh, as grub-mkconfig does, and writes boot/grub/grub.cfg, and the crash kernel's flag is
sys/kernel/kexec_crash_loaded. Stopping apport resets the kernel's core settings and starting it sets
its own, as `apport --stop` and `--start` do on Ubuntu 26.10 (apport 2.36). Whatever changes the machine
refuses a caller that is not root ($STUB_UID), and so does sshd. A tool named in $STUB_FAIL
(comma-separated; `tool` for every call, `tool:word` for the calls with that argument) logs its call and
exits 23. `ssh` is the client's question to the running sshd: "Permission denied (<methods>)." with the
methods of the configuration sshd last loaded, or "Connection refused" when ssh.service is not running
and ssh.socket is not there to start it (started that way, sshd reads the files as they are).

  STUB_SSHD_REJECTS       keywords (lower case, comma-separated) this sshd does not know: `sshd -t` fails
  STUB_KDUMP_STOP_LEAVES  set: stopping kdump-tools leaves the crash kernel loaded
  STUB_KEXEC_LOCKDOWN     set: `kexec -p -u` is refused, `kexec -s -p -u` works (a locked-down kernel)
  STUB_SSH_OFFERS         the methods the running sshd offers, whatever it loaded (`publickey,password`)
  STUB_SSH_SILENT         set: the running sshd does not answer
  STUB_SIGNAL             `tool:word:NAME`: that call sends SIGNAME to the script that made it, then goes on

`sshd -T` prints what OpenSSH 10.5p1 printed in a throwaway container on 2026-12-05: `Keyword value` lines
with the keyword spelled as in the manual (older versions print it in lower case; $STUB_SSHD_LOWER makes
this stub do so), one `AllowUsers` line a user, and `prohibit-password` for a root login by key alone.
"""
import json
import os
import sys
from pathlib import Path

NAME = Path(sys.argv[0]).name
ARGS = sys.argv[1:]
ROOT = os.environ.get("GMSHIELD_ROOT", "")
STATE = Path(os.environ["STUB_STATE"])
IS_ROOT = os.environ.get("STUB_UID", "0") == "0"
CRASH_LOADED = Path(ROOT, "sys/kernel/kexec_crash_loaded")
APPORT_CORE = {"kernel.core_pattern": "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E",
               "fs.suid_dumpable": "2", "kernel.core_pipe_limit": "10"}
APPORT_STOPPED = {"kernel.core_pattern": "core", "fs.suid_dumpable": "0", "kernel.core_pipe_limit": "0"}
# sshd's own defaults for the keywords the script reads, as `sshd -T` prints them.
SSHD_NAMES = ("PasswordAuthentication", "KbdInteractiveAuthentication", "PubkeyAuthentication", "PermitRootLogin",
              "X11Forwarding", "MaxAuthTries", "AllowTcpForwarding", "UsePAM", "PrintMotd", "AuthorizedKeysFile",
              "AllowUsers")
SSHD_DEFAULTS = {"passwordauthentication": "yes", "kbdinteractiveauthentication": "yes", "pubkeyauthentication": "yes",
                 "permitrootlogin": "prohibit-password", "x11forwarding": "no", "maxauthtries": "6",
                 "allowtcpforwarding": "yes", "usepam": "no", "printmotd": "yes",
                 "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2"}
SSHD_OTHER = {"acceptenv", "subsystem", "allowusers", "include", "match"}
SSH_METHODS = (("publickey", "pubkeyauthentication"), ("password", "passwordauthentication"),
               ("keyboard-interactive", "kbdinteractiveauthentication"))


def load() -> dict:
    return json.loads(STATE.read_text())


def save(st: dict) -> None:
    STATE.write_text(json.dumps(st, indent=1))


def need_root(what: str) -> bool:
    if not IS_ROOT:
        print(f"{NAME}: {what}: Permission denied (you must be root)", file=sys.stderr)
    return IS_ROOT


# ---------- sshd ----------
class BadConfig(Exception):
    pass


def sshd_read(path: Path, values: dict, users: list) -> None:
    rejects = [w for w in os.environ.get("STUB_SSHD_REJECTS", "").split(",") if w]
    in_match = False                                   # a Match block ends with its file
    for n, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        word, value = (line.split(None, 1) + [""])[:2]
        key = word.lower()
        if key not in SSHD_DEFAULTS and key not in SSHD_OTHER or key in rejects:
            raise BadConfig(f"{path}: line {n}: Bad configuration option: {word}")
        if key == "match":
            in_match = True
        elif in_match:
            continue                                   # for some connections only: not what `sshd -T` shows
        elif key == "include":
            import glob                                # here and in update_grub: most calls need neither import
            pattern = value if value.startswith("/") else f"/etc/ssh/{value}"
            for name in sorted(glob.glob(ROOT + pattern)):
                sshd_read(Path(name), values, users)
        elif key == "allowusers":
            users.extend(value.split())                # every AllowUsers line adds to the list
        elif key in SSHD_DEFAULTS:
            values.setdefault(key, value)              # the first value read wins


def sshd_effective() -> dict:
    values, users = {}, []
    sshd_read(Path(ROOT, "etc/ssh/sshd_config"), values, users)
    return {**SSHD_DEFAULTS, **values, "allowusers": users}


def sshd() -> int:
    if not IS_ROOT:
        print("sshd: no hostkeys available -- exiting.", file=sys.stderr)
        return 1
    try:
        effective = sshd_effective()
    except BadConfig as e:
        print(f"{e}\n{str(e).split(':')[0]}: terminating, 1 bad configuration options", file=sys.stderr)
        return 255
    if ARGS == ["-T"]:
        lower = bool(os.environ.get("STUB_SSHD_LOWER"))
        name = {n.lower(): n.lower() if lower else n for n in SSHD_NAMES}
        for key in sorted(k for k in effective if k != "allowusers"):
            print(f"{name[key]} {effective[key]}")
        for user in effective["allowusers"]:
            print(f"{name['allowusers']} {user}")
    elif ARGS != ["-t"]:
        print(f"sshd stub: unknown call {ARGS}", file=sys.stderr)
        return 2
    return 0


def ssh(st: dict) -> int:
    """A client that sends no key and tries no password: sshd names the methods it offers, and refuses."""
    units = st["units"]
    running = units.get("ssh.service", {}).get("active") == "active"
    if not running and units.get("ssh.socket", {}).get("active") == "active":
        try:
            st["sshd_loaded"] = sshd_effective()       # the socket starts sshd, which reads the files
            units["ssh.service"]["active"], running = "active", True
        except BadConfig:
            pass
    if not running or os.environ.get("STUB_SSH_SILENT"):
        print("ssh: connect to host 127.0.0.1 port 22: Connection refused", file=sys.stderr)
        return 255
    loaded = st["sshd_loaded"]
    offers = os.environ.get("STUB_SSH_OFFERS") or ",".join(m for m, key in SSH_METHODS if loaded.get(key) == "yes")
    print(f"{next(a for a in ARGS if '@' in a)}: Permission denied ({offers}).", file=sys.stderr)
    return 255


# ---------- systemctl ----------
def systemctl(st: dict) -> int:
    verb, unit = ARGS[0], (ARGS[1] if len(ARGS) > 1 else "")
    known = unit in st["units"]
    state = st["units"].get(unit, {"enabled": False, "active": "inactive"})
    if verb == "is-enabled":
        print(("enabled" if state["enabled"] else "disabled") if known else "not-found")
        return 0 if state["enabled"] else 1 if known else 4
    if verb == "is-active":
        print(state["active"])
        return 0 if state["active"] == "active" else 3
    if not need_root(f"{verb} {unit}"):
        return 1
    if not known:
        print(f"Failed to {verb} unit: Unit {unit} does not exist", file=sys.stderr)
        return 5
    if verb in ("enable", "disable"):
        state["enabled"] = verb == "enable"
    elif verb == "stop":
        if state["active"] == "active":
            if unit == "kdump-tools.service" and not os.environ.get("STUB_KDUMP_STOP_LEAVES"):
                CRASH_LOADED.write_text("0\n")          # its stop runs `kdump-config unload`
            if unit == "apport.service":
                st["sysctl"].update(APPORT_STOPPED)
        state["active"] = "inactive"
    elif verb == "start":
        if unit == "kdump-tools.service" and st["reserved"]:
            CRASH_LOADED.write_text("1\n")              # only into memory reserved at boot
        if unit == "apport.service":
            st["sysctl"].update(APPORT_CORE)
        state["active"] = "active"
    elif verb == "reload" and unit == "ssh.service":   # ExecReload: sshd -t, then SIGHUP; the sessions stay
        try:
            st["sshd_loaded"] = sshd_effective()
        except BadConfig as e:
            print(f"{e}\nJob for ssh.service failed.", file=sys.stderr)
            return 1
    else:
        print(f"systemctl stub: unknown call {ARGS}", file=sys.stderr)
        return 2
    return 0


# ---------- the rest ----------
def sysctl(st: dict) -> int:
    if ARGS[:1] == ["-n"] and len(ARGS) == 2:
        if ARGS[1] not in st["sysctl"]:
            print(f"sysctl: cannot stat /proc/sys/{ARGS[1].replace('.', '/')}: No such file or directory", file=sys.stderr)
            return 255
        print(st["sysctl"][ARGS[1]])
        return 0
    if ARGS[:1] == ["-p"] and len(ARGS) == 2:
        if not need_root("setting a key"):
            return 255
        for line in Path(ARGS[1]).read_text().splitlines():
            if line.strip() and not line.lstrip().startswith(("#", ";")):
                key, _, value = line.partition("=")
                st["sysctl"][key.strip()] = value.strip()
                print(f"{key.strip()} = {value.strip()}")
        return 0
    if ARGS[:1] == ["-w"] and len(ARGS) == 2:
        if not need_root("setting a key"):
            return 255
        key, _, value = ARGS[1].partition("=")
        st["sysctl"][key] = value
        print(f"{key} = {value}")
        return 0
    print(f"sysctl stub: unknown call {ARGS}", file=sys.stderr)
    return 2


def update_grub() -> int:
    """What grub-mkconfig does with /etc/default/grub and grub.d/*.cfg: sourced by sh, in the glob's order."""
    if not need_root("update-grub"):
        return 1
    import subprocess
    script = ('set -e; . "$1/etc/default/grub"; for x in "$1"/etc/default/grub.d/*.cfg; do if [ -e "$x" ]; then . "$x"; fi; done; '
              'printf "%s\\n%s\\n" "$GRUB_CMDLINE_LINUX" "$GRUB_CMDLINE_LINUX_DEFAULT"')
    run = subprocess.run(["sh", "-c", script, "sh", ROOT], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if run.returncode:
        print(f"update-grub: {run.stderr}", file=sys.stderr)
        return 1
    always, default = (run.stdout.split("\n") + ["", ""])[:2]
    kernel = "\tlinux\t/vmlinuz-7.3.0-11-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro"
    cfg = Path(ROOT, "boot/grub/grub.cfg")
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text("### written by the update-grub stub\n"
                   f"menuentry 'Ubuntu' {{\n{' '.join(x for x in (kernel, always, default) if x)}\n}}\n"
                   f"menuentry 'Ubuntu (recovery mode)' {{\n{' '.join(x for x in (kernel, 'recovery nomodeset', always) if x)}\n}}\n")
    print("Sourcing file `/etc/default/grub'\nGenerating grub configuration file ...\ndone")
    return 0


def kexec() -> int:
    if not need_root("kexec"):
        return 1
    if ARGS == ["-p", "-u"] and os.environ.get("STUB_KEXEC_LOCKDOWN"):
        print("kexec_load failed: Operation not permitted", file=sys.stderr)
        return 255
    if ARGS not in (["-p", "-u"], ["-s", "-p", "-u"]):
        print(f"kexec stub: unknown call {ARGS}", file=sys.stderr)
        return 2
    CRASH_LOADED.write_text("0\n")
    return 0


def gpasswd(st: dict) -> int:
    if not need_root("gpasswd"):
        return 1
    if len(ARGS) != 3 or ARGS[0] not in ("-d", "-a"):
        print(f"gpasswd stub: unknown call {ARGS}", file=sys.stderr)
        return 2
    op, _user, group = ARGS
    if op == "-d":
        print(f"Removing user {_user} from group {group}")
        if group not in st["groups"]:
            print(f"gpasswd: user '{_user}' is not a member of '{group}'", file=sys.stderr)
            return 3
        st["groups"].remove(group)
    else:
        if not st["group_exists"]:
            print(f"gpasswd: group '{group}' does not exist in /etc/group", file=sys.stderr)
            return 3
        print(f"Adding user {_user} to group {group}")
        st["groups"] = sorted({*st["groups"], group})
    return 0


def main() -> int:
    with open(os.environ["STUB_LOG"], "a") as log:
        log.write(" ".join([NAME, *ARGS]) + "\n")
    tool, _, rest = os.environ.get("STUB_SIGNAL", "").partition(":")
    if tool == NAME and rest.rpartition(":")[0] in ARGS:
        import signal                                  # the script handles it once this call has returned
        os.kill(os.getppid(), getattr(signal, "SIG" + rest.rpartition(":")[2]))
    fails = [f.partition(":") for f in os.environ.get("STUB_FAIL", "").split(",")]
    if any(tool == NAME and (not word or word in ARGS) for tool, _, word in fails):
        print(f"{NAME}: injected failure", file=sys.stderr)
        return 23
    if NAME == "sshd":
        return sshd()
    if NAME == "update-grub":
        return update_grub()
    if NAME == "kexec":
        return kexec()
    st = load()
    if NAME == "id":
        if ARGS == ["-u"]:
            print(os.environ.get("STUB_UID", "0"))
            return 0
        if ARGS[:1] == ["-nG"] and st["user"]:
            print(" ".join(st["groups"]))
            return 0
        print(f"id: '{ARGS[-1]}': no such user", file=sys.stderr)
        return 1
    if NAME == "getent":
        if ARGS[:1] == ["passwd"] and st["user"]:
            print(f"{ARGS[1]}:x:1000:1000:Roberto:{st['home']}:/bin/bash")
            return 0
        if ARGS[:1] == ["group"] and st["group_exists"]:
            print(f"{ARGS[1]}:x:101:")
            return 0
        return 2
    rc = {"systemctl": systemctl, "sysctl": sysctl, "gpasswd": gpasswd, "ssh": ssh}[NAME](st)
    save(st)
    return rc


if __name__ == "__main__":
    sys.exit(main())
