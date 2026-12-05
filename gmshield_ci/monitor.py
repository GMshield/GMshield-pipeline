"""Monitoring and alerts on roberto-server (Story 10.7).

Run as roberto in ~/gmshield-ci/runner by the unit gmshield-monitor (deploy/install-monitor.sh): every 5 minutes and
2 minutes after each boot.

    python3 -m gmshield_ci monitor             # one run (--once, the default): checks, state, mails
    python3 -m gmshield_ci monitor --dry-run   # the checks only: one line per check, no mail, no state, no boot report

**Checks** (each failing part is one problem, `<code>:<part>`; ids and counts only):
- `app.down`: an expected container is missing, stopped, restarting or Docker-unhealthy, or the backend's or the
  frontend's HTTP health fails, probed once from inside its network (curl -m 10 in the ZAP image, as the deploy
  probes it, with no health check of its own and no wait loop);
- `unit.down`: an expected systemd unit is not active (the backup timer and gmshield-egress.service, which loads the
  outbound filter before Docker, count once their unit file is installed), or /srv/gmshield is not mounted;
- `disk.full`: the root volume or /srv/gmshield above 85% used;
- `cert.expiring`: the authority or a leaf under ~/gmshield-ci/{ca,certs} expires within 30 days or cannot be read;
- `backup.missing`: the backup timer is installed and state/backups/history.jsonl holds no `backup.done` or no
  `restore_test.passed` in the last 26 hours (a timer installed less than 26 hours ago, with no run yet, is not late);
- `jobs.failing`: 3 or more jobs reached `failed` in the last 60 minutes (`JOBS_SQL`, psql in the postgres
  container). Postgres unreachable: the line `jobs.unknown`, the check is not judged (`app.down` covers postgres).

**Alerts.** A problem opens on its second failing run in a row (a single miss is a line only), and is mailed then,
again every 24 h while it stays open, and once when it clears (`<code>.cleared`). A mail that cannot be sent (the line
`alert.not_sent`) is tried again on the next run. At most 20 monitor mails sent a day (UTC; one refused does not
count): past that, one `monitor.mail_cap` line and no more mails that day. A check not judged for 12 runs in a row
is the problem `<code>:unjudged`. Three runs in a row that fail mail `monitor.failing` once
(state/monitor/failures.json). Mails go through the sender of `gmshield_ci/alerts.py`, the one the backups use: the
Resenha Gmail sender, to the address in backup.env.

**Boot report.** The first run of a new boot id waits, run after run, for every check to pass, up to 10 minutes after
the boot (the line `server.starting`; no problem mail meanwhile). It then mails `server.started` with the boot time and
"N of N parts up", or `server.started_degraded` with the failing codes; that mail counts as the opening mail of every
problem it names. The very first run after the install records the boot id and reports nothing.

**State** in state/monitor/: `state.json` (open problems, the day's mail count, the unjudged runs, the boot id) and
`history.jsonl` (every line, cut back to its last 5,000 lines once it passes about 2 MB). The monitor only reads: it
restarts nothing. One run at a time (`state/monitor.lock`); no check starts after `CHECKS_BUDGET` seconds and no
mail after `MAIL_BUDGET`, and the run stops itself at `HARD_LIMIT` (the unit's TimeoutStartSec is just above it, below
the timer's 5 minutes).
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .alerts import Alerts, Journal
from .backups import POSTGRES, Result, Shell, file_lock
from .config import Settings

CONTAINERS = ("postgres", "redis", "qdrant", "registry", "gmshield-backend", "gmshield-frontend", "gmshield-worker")
# From each app's .gmshield/pipeline.toml: its first production network, its port and health_path.
HEALTH = (("gmshield-backend", "gmshield-app", "http://gmshield-backend:8080/actuator/health"),
          ("gmshield-frontend", "gmshield-edge", "http://gmshield-frontend:3000/api/health"))
UNITS = ("ollama", "gmshield-ci.timer", "gmshield-dashboard", "ai-healthcheck.timer")
BACKUP_TIMER = "gmshield-backup.timer"
# deploy/secure-network.sh: it loads the outbound filter before Docker. Failed, Docker still starts, unfiltered.
EGRESS_UNIT = "gmshield-egress.service"
MOUNT = "/srv/gmshield"
DISKS = ("/", MOUNT)
DISK_LIMIT = 85                            # percent used, above which disk.full
CERT_DAYS = 30
BACKUP_HOURS = 26
BACKUP_EVENTS = ("backup.done", "restore_test.passed")
JOBS_LIMIT = 3                             # failed jobs in the window, all kinds together
JOBS_IDS_SHOWN = 10                        # job ids named in a line or a mail, per kind

# The failed jobs of the last 60 minutes, by kind: "kind|count|id,id,...", newest first. GMshield-backend's
# MonitorJobsSqlIntegrationTest.PIPELINE_JOBS_SQL runs this exact string against the schema, and tests/test_monitor.py
# fails when it changes: change all three together.
JOBS_SQL = (
    "select kind, count(*), string_agg(id::text, ',' order by updated_at desc, id)"
    " from job where state = 'failed' and updated_at > now() - interval '60 minutes'"
    " group by kind order by kind")

CODES = ("app.down", "unit.down", "disk.full", "cert.expiring", "backup.missing", "jobs.failing")
CONFIRM_RUNS = 2                           # failing runs in a row before a problem opens
REMIND_SECONDS = 24 * 3600
MAIL_CAP = 20                              # monitor mails per UTC day
BOOT_WAIT = 600                            # seconds after the boot for every check to pass
HISTORY_LINES = 5000
UNJUDGED_RUNS = 12                         # runs in a row a check is not judged (an hour) before it is a problem
FAILING_RUNS = 3                           # monitor runs in a row that fail before monitor.failing is mailed
DOCKER_ERRORS = (125, 126, 127)            # docker run could not start the probe: the app is not judged

# Time limits (seconds): each step's own, then the run's. tests/test_deploy_monitor.py checks the unit against them.
INSPECT_TIMEOUT = 30
PROBE_TIMEOUT = 30                         # one docker run of curl -m 10
PROBE_RM_TIMEOUT = 20                      # the docker rm -f after a probe that timed out
SYSTEMCTL_TIMEOUT = 20
DF_TIMEOUT = 10                            # each mount
OPENSSL_TIMEOUT = 5
PSQL_TIMEOUT = 30
MAX_CERTS = 12
CHECKS_BUDGET = 100                        # no check starts later
MAIL_BUDGET = 190                          # no mail starts later
HARD_LIMIT = 250                           # the run stops itself (SIGALRM)
TIMER_SECONDS = 300

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_KIND = re.compile(r"[a-z][a-z0-9._-]{0,63}")
_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


@dataclass
class Finding:
    """One failing part: `fields` hold ids, counts and codes only."""
    code: str
    part: str
    fields: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.code}:{self.part}"


@dataclass
class Survey:
    findings: list[Finding] = field(default_factory=list)
    unknown: set[str] = field(default_factory=set)      # codes not judged this run
    skipped: dict[str, str] = field(default_factory=dict)   # code -> why
    parts: int = 0                                       # containers, units and the mount: the boot report's M
    unjudged_parts: set[str] = field(default_factory=set)   # parts whose state this run could not read

    @property
    def down(self) -> dict[str, int]:
        """The parts found down: part -> how many parts it stands for (`docker` stands for every container)."""
        return {f.part: int(f.fields.get("containers", 1)) for f in self.findings
                if f.code in ("app.down", "unit.down") and f.part != "unjudged"}

    @property
    def parts_down(self) -> int:
        return sum(self.down.values())

    @property
    def parts_unjudged(self) -> int:
        return len(self.unjudged_parts - set(self.down))


class RunTimeout(Exception):
    pass


@dataclass
class Context:
    s: Settings
    shell: Shell = field(default_factory=Shell)
    journal: Journal | None = None
    alerts: Alerts | None = None
    out: object = None
    dry_run: bool = False
    units_dir: Path = Path("/etc/systemd/system")
    proc: Path = Path("/proc")
    clock: Callable[[], float] = time.time             # wall clock, epoch seconds
    monotonic: Callable[[], float] = time.monotonic
    started: float = 0.0

    def __post_init__(self):
        self.journal = self.journal or Journal(self.s.state_dir, self.out, folder="monitor", history=not self.dry_run)
        self.alerts = self.alerts or Alerts(self.s.secrets_dir, self.journal, unit="gmshield-monitor",
                                            doc="Monitoring and alerts", label="part")
        self.started = self.monotonic()

    @property
    def elapsed(self) -> float:
        return self.monotonic() - self.started

    @property
    def dir(self) -> Path:
        return self.s.state_dir / "monitor"

    def run(self, cmd: list[str], timeout: int) -> Result:
        try:
            return self.shell.run(cmd, timeout=timeout)
        except OSError:
            return Result(127)


# ------------------------------------------------------------------ checks

def check_containers(ctx: Context, survey: Survey) -> None:
    r = ctx.run(["docker", "inspect", "--format", "{{.Name}}|{{json .State}}", *CONTAINERS], INSPECT_TIMEOUT)
    if r.rc == 124:                                       # a slow Docker: not judged (a dead one answers 1: missing)
        survey.unknown.add("app.down")
        survey.unjudged_parts.update(CONTAINERS)
        ctx.journal.line("app.unknown", exit=r.rc, reason="docker inspect timed out")
        return
    states: dict[str, dict] = {}
    for line in r.text.splitlines():
        name, _, state = line.partition("|")
        with contextlib.suppress(json.JSONDecodeError):
            value = json.loads(state)
            if isinstance(value, dict):
                states[name.strip().lstrip("/")] = value
    if r.rc != 0 and not states:                          # no container state at all: Docker itself, one problem
        survey.findings.append(Finding("app.down", "docker", {"reason": "docker_unanswered",
                                                              "containers": len(CONTAINERS)}))
        return
    up = set()
    for name in CONTAINERS:
        st = states.get(name)
        if st is None:
            reason = "missing"
        elif st.get("Restarting"):
            reason = "restarting"
        elif not st.get("Running"):
            reason = "stopped"
        elif (st.get("Health") or {}).get("Status") == "unhealthy":
            reason = "unhealthy"
        else:
            up.add(name)
            continue
        survey.findings.append(Finding("app.down", name, {"reason": reason}))
    for name, network, url in HEALTH:
        if name not in up:
            continue                                     # already down: its probe would say nothing more
        rc = probe(ctx, name, network, url)
        if rc in DOCKER_ERRORS:                           # the probe did not start (image or network gone)
            survey.unknown.add("app.down")
            survey.unjudged_parts.add(name)
            ctx.journal.line("app.unknown", part=name, exit=rc, reason="the probe could not start")
        elif rc != 0:
            survey.findings.append(Finding("app.down", name, {"reason": "health_failed", "probeExit": rc}))


def probe(ctx: Context, name: str, network: str, url: str) -> int:
    """The app's health URL, once, from inside its network (the deploy's probe: the ZAP image's curl)."""
    probe_name = f"gmshield-monitor-probe-{name}-{os.getpid()}"
    r = ctx.run(["docker", "run", "--rm", "--name", probe_name, "--label", "gmshield.monitor=1",
                 "--cgroup-parent", ctx.s.ci_slice, "--network", network, "--no-healthcheck", "--pull", "never",
                 "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--memory", "128m",
                 "--entrypoint", "curl", ctx.s.images["zap"], "-fsS", "-m", "10", "-o", "/dev/null", url],
                PROBE_TIMEOUT)
    if r.rc == 124:                                       # the client was killed: the container may still run
        ctx.run(["docker", "rm", "-f", probe_name], PROBE_RM_TIMEOUT)
    return r.rc


def check_units(ctx: Context, survey: Survey, backup_installed: bool) -> None:
    units = _units(ctx, backup_installed)
    r = ctx.run(["systemctl", "is-active", *units], SYSTEMCTL_TIMEOUT)
    states = r.text.splitlines()
    if len(states) != len(units):
        survey.unknown.add("unit.down")
        survey.unjudged_parts.update(units)
        ctx.journal.line("unit.unknown", exit=r.rc, reason="systemctl gave no state per unit")
    else:
        for unit, st in zip(units, states):
            if st.strip() not in ("active", "reloading"):
                survey.findings.append(Finding("unit.down", unit, {"state": _part(st.strip()) or "unknown"}))
    m = ctx.run(["findmnt", "-n", "-o", "TARGET", "--mountpoint", MOUNT], SYSTEMCTL_TIMEOUT)
    mounted = MOUNT in [line.strip() for line in m.text.splitlines()]    # a stacked mount prints it twice
    if m.rc == 1 or (m.rc == 0 and not mounted):
        survey.findings.append(Finding("unit.down", MOUNT, {"state": "not_mounted"}))
    elif m.rc != 0:
        survey.unknown.add("unit.down")
        survey.unjudged_parts.add(MOUNT)
        ctx.journal.line("unit.unknown", exit=m.rc, reason="findmnt failed")


def _units(ctx: Context, backup_installed: bool) -> list[str]:
    """The units every run expects, and the two that count once their unit file is installed."""
    egress_installed = (ctx.units_dir / EGRESS_UNIT).exists()
    return [*UNITS, *([BACKUP_TIMER] if backup_installed else []), *([EGRESS_UNIT] if egress_installed else [])]


def check_disks(ctx: Context, survey: Survey) -> None:
    for mount in DISKS:
        r = ctx.run(["df", "--output=pcent,target", mount], DF_TIMEOUT)
        rows = r.text.splitlines()[1:]
        pcent, _, target = (rows[0].strip() if len(rows) == 1 else "").partition(" ")
        digits = pcent.rstrip("%")
        if r.rc != 0 or not digits.isdigit():
            survey.unknown.add("disk.full")
            ctx.journal.line("disk.unknown", mount=mount, exit=r.rc)
            continue
        if target.strip() != mount:                       # not mounted: it is the root's figure (unit.down says so)
            survey.unknown.add("disk.full")
            continue
        used = int(digits)
        if used > DISK_LIMIT:
            survey.findings.append(Finding("disk.full", mount, {"usedPercent": used, "limitPercent": DISK_LIMIT}))


def check_certs(ctx: Context, survey: Survey) -> None:
    files = [("authority", ctx.s.home / "ca" / "ca.crt")]
    with contextlib.suppress(OSError):
        files += [(d.name, d / "tls.crt") for d in sorted(ctx.s.certs_dir.iterdir())
                  if d.is_dir() and (d / "tls.crt").exists()]
    now = ctx.clock()
    for name, path in files[:MAX_CERTS]:
        part = _part(name) or "leaf"
        r = ctx.run(["openssl", "x509", "-in", str(path), "-noout", "-enddate"], OPENSSL_TIMEOUT)
        end = _cert_end(r.text) if r.rc == 0 else None
        if end is None:
            survey.findings.append(Finding("cert.expiring", part, {"reason": "unreadable"}))
            continue
        left = end - now
        if left < CERT_DAYS * 86400:
            survey.findings.append(Finding("cert.expiring", part, {"daysLeft": int(left // 86400),
                                                                     "reason": "expired" if left <= 0 else "expiring"}))


def _cert_end(text: str) -> float | None:
    value = text.strip().removeprefix("notAfter=")
    try:
        end = datetime.strptime(" ".join(value.split()), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    return end.replace(tzinfo=timezone.utc).timestamp()


def check_backups(ctx: Context, survey: Survey, backup_installed: bool) -> None:
    if not backup_installed:
        survey.skipped["backup.missing"] = "timer not installed"     # said by the run's last line
        return
    last: dict[str, float] = {}
    with contextlib.suppress(OSError):
        for line in (ctx.s.state_dir / "backups" / "history.jsonl").read_text().splitlines():
            with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError, KeyError):
                rec = json.loads(line)
                if rec.get("event") in BACKUP_EVENTS:
                    t = datetime.strptime(rec["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
                    last[rec["event"]] = max(t, last.get(rec["event"], 0.0))
    now = ctx.clock()
    try:
        installed_for = now - (ctx.units_dir / BACKUP_TIMER).stat().st_mtime
    except OSError:
        installed_for = float("inf")
    for event in BACKUP_EVENTS:
        t = last.get(event)
        if t is None and installed_for < BACKUP_HOURS * 3600:
            continue                                      # installed today: the first night is still to come
        if t is None or now - t > BACKUP_HOURS * 3600:
            survey.findings.append(Finding("backup.missing", event,
                                           {"hoursSince": "never" if t is None else int((now - t) // 3600)}))


def check_jobs(ctx: Context, survey: Survey) -> None:
    r = ctx.run(["docker", "exec", "-u", "postgres", POSTGRES, "psql", "-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1",
                 "-U", "rpg", "-d", "gmshield", "-c", JOBS_SQL], PSQL_TIMEOUT)
    if r.rc != 0:
        survey.unknown.add("jobs.failing")
        ctx.journal.line("jobs.unknown", exit=r.rc, reason="query failed" if r.rc == 3 else "postgres unreachable")
        return
    kinds: dict[str, int] = {}
    ids: list[str] = []
    for row in r.text.splitlines():
        parts = row.split("|")
        if len(parts) != 3 or not parts[1].strip().isdigit():
            continue
        kind = parts[0].strip() if _KIND.fullmatch(parts[0].strip()) else "other"
        kinds[kind] = kinds.get(kind, 0) + int(parts[1])
        ids += [i for i in parts[2].split(",") if _UUID.fullmatch(i.strip())][:JOBS_IDS_SHOWN]
    total = sum(kinds.values())
    if total >= JOBS_LIMIT:
        survey.findings.append(Finding("jobs.failing", "jobs", {
            "failed": total, "windowMinutes": 60,
            "kinds": ",".join(f"{k}={n}" for k, n in sorted(kinds.items())), "jobIds": ",".join(ids)}))


def _part(value: str) -> str:
    """A unit state or a folder name as it may appear in a line: plain characters only."""
    return value if _PART.fullmatch(value) else ""


def survey_all(ctx: Context) -> Survey:
    survey = Survey()
    backup_installed = (ctx.units_dir / BACKUP_TIMER).exists()
    units = _units(ctx, backup_installed)
    survey.parts = len(CONTAINERS) + len(units) + 1
    parts = {"app.down": CONTAINERS, "unit.down": (*units, MOUNT)}
    steps = (("app.down", lambda: check_containers(ctx, survey)),
             ("unit.down", lambda: check_units(ctx, survey, backup_installed)),
             ("disk.full", lambda: check_disks(ctx, survey)),
             ("cert.expiring", lambda: check_certs(ctx, survey)),
             ("backup.missing", lambda: check_backups(ctx, survey, backup_installed)),
             ("jobs.failing", lambda: check_jobs(ctx, survey)))
    for code, step in steps:
        if ctx.elapsed > CHECKS_BUDGET:
            survey.unknown.add(code)
            survey.unjudged_parts.update(parts.get(code, ()))
            ctx.journal.line("monitor.out_of_time", check=code)
            continue
        step()
    return survey


# ------------------------------------------------------------------ state

def _load(ctx: Context) -> dict:
    try:
        state = json.loads((ctx.dir / "state.json").read_text())
        if isinstance(state, dict) and isinstance(state.get("problems"), dict):
            return state
        ctx.journal.line("monitor.state_reset", reason="unexpected shape")
    except FileNotFoundError:
        pass
    except (OSError, json.JSONDecodeError):
        ctx.journal.line("monitor.state_reset", reason="unreadable")
    return {"problems": {}}


def _save(ctx: Context, state: dict) -> None:
    if ctx.dry_run:
        return
    try:
        ctx.dir.mkdir(parents=True, exist_ok=True)
        tmp = ctx.dir / "state.json.tmp"
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
        tmp.replace(ctx.dir / "state.json")              # atomic: a killed run never leaves half a file
    except OSError as e:                                 # a full volume: the next run judges again from the old state
        ctx.journal.line("monitor.state_unsaved", errorType=type(e).__name__)


def _trim_history(ctx: Context) -> None:
    path = ctx.dir / "history.jsonl"
    with contextlib.suppress(OSError):
        if path.stat().st_size > HISTORY_LINES * 400:
            lines = path.read_text().splitlines()[-HISTORY_LINES:]
            tmp = path.with_suffix(".tmp")
            tmp.write_text("\n".join(lines) + "\n")
            tmp.replace(path)


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


# ------------------------------------------------------------------ mails

def _mail(ctx: Context, state: dict, event: str, part: str, fields: dict) -> bool:
    """One monitor mail, within the day's cap and the run's mail budget. False: not sent (tried again next run)."""
    if ctx.dry_run:
        ctx.journal.line("alert.dry_run", alert=event, part=part)
        return False
    if ctx.elapsed > MAIL_BUDGET:
        ctx.journal.line("alert.deferred", alert=event, part=part, reason="run out of time")
        return False
    day = _iso(ctx.clock())[:10]
    mails = state.setdefault("mails", {})
    if mails.get("day") != day:
        mails.clear()
        mails.update({"day": day, "count": 0, "capped": False})
    if mails["count"] >= MAIL_CAP:
        if not mails["capped"]:
            mails["capped"] = True
            ctx.journal.line("monitor.mail_cap", cap=MAIL_CAP, day=day)
        return False
    sent = ctx.alerts.send(event, part, **fields)
    if sent:                                              # only mails that went count: a refused one is retried
        mails["count"] += 1
        ctx.journal.line("alert.sent", alert=event, part=part)
    return sent


# ------------------------------------------------------------------ one run

def check_once(ctx: Context) -> int:
    """One run: the checks, the boot report, the problems' mails. Never raises for a failing check or mail."""
    state = _load(ctx)
    try:
        return _check_once(ctx, state)
    finally:
        signal.alarm(0)                                   # the hard limit never lands in the save
        _save(ctx, state)                                 # also when the hard limit stops the run mid-way


def _check_once(ctx: Context, state: dict) -> int:
    survey = survey_all(ctx)
    now = ctx.clock()
    _unjudged(state, survey)
    for f in survey.findings:
        ctx.journal.line(f.code, part=f.part, **f.fields)
    if ctx.dry_run:
        failing = {f.code for f in survey.findings}
        for code in CODES:
            status = ("failing" if code in failing else "unknown" if code in survey.unknown
                      else "skipped" if code in survey.skipped else "ok")
            ctx.journal.line("check", check=code, status=status,
                             **({"reason": survey.skipped[code]} if code in survey.skipped else {}))
    hold = _boot(ctx, state, survey, now)
    if not ctx.dry_run:                                   # a dry run is the checks only
        _problems(ctx, state, survey, now, hold)
    extra = {**({"unknown": sorted(survey.unknown)} if survey.unknown else {}),
             **({"skipped": dict(survey.skipped)} if survey.skipped else {})}
    if survey.findings:
        ctx.journal.line("monitor.problems", codes=sorted({f.key for f in survey.findings}),
                         open=sum(1 for p in state["problems"].values() if p.get("open")), **extra)
    else:
        ctx.journal.line("monitor.ok", parts=survey.parts, **extra)
    if not ctx.dry_run:
        _trim_history(ctx)
    return 0


def _unjudged(state: dict, survey: Survey) -> None:
    """A check not judged for UNJUDGED_RUNS runs in a row becomes the problem `<code>:unjudged`."""
    runs = state.setdefault("unjudged", {})
    for code in CODES:
        if code not in survey.unknown:
            runs.pop(code, None)
            continue
        runs[code] = runs.get(code, 0) + 1
        if runs[code] >= UNJUDGED_RUNS:
            survey.findings.append(Finding(code, "unjudged", {"runs": runs[code]}))


def _boot(ctx: Context, state: dict, survey: Survey, now: float) -> bool:
    """The boot report. True while it waits (no problem opens or mails meanwhile). Not part of a dry run."""
    boot_id = _read(ctx.proc / "sys" / "kernel" / "random" / "boot_id")
    uptime_text = _read(ctx.proc / "uptime")
    if ctx.dry_run or not boot_id or not uptime_text:
        return False
    boot = state.get("boot")
    if boot is None:                                      # the first run after the install: no report
        state["boot"] = {"id": boot_id, "reported": True}
        ctx.journal.line("server.boot_recorded")
        return False
    if boot.get("id") != boot_id:
        boot = state["boot"] = {"id": boot_id, "reported": False}
    if boot.get("reported"):
        return False
    try:
        uptime = float(uptime_text.split()[0])
    except (ValueError, IndexError):
        uptime = BOOT_WAIT
    boot_time = _iso(now - uptime)
    unjudged = survey.parts_unjudged
    up = f"{survey.parts - survey.parts_down - unjudged} of {survey.parts} parts up"
    if survey.unknown:
        up += f", {unjudged} not judged"
    codes = sorted({f.key for f in survey.findings})
    unknown = sorted(survey.unknown)
    if not survey.findings and not survey.unknown:
        if _mail(ctx, state, "server.started", "roberto-server", {"bootTime": boot_time, "parts": up}):
            boot["reported"] = True
            ctx.journal.line("server.started", bootTime=boot_time, parts=up)
        return False
    if uptime < BOOT_WAIT:
        ctx.journal.line("server.starting", bootTime=boot_time, parts=up, codes=codes, unjudged=unknown)
        return True
    if _mail(ctx, state, "server.started_degraded", "roberto-server",
             {"bootTime": boot_time, "parts": up, "codes": ",".join(codes), "unjudged": ",".join(unknown)}):
        boot["reported"] = True
        ctx.journal.line("server.started_degraded", bootTime=boot_time, parts=up, codes=codes, unjudged=unknown)
        for f in survey.findings:                         # the report was their opening mail
            p = state["problems"].setdefault(f.key, {"code": f.code, "part": f.part, "since": now,
                                                     "streak": CONFIRM_RUNS - 1, "opened": now})
            p["open"], p["mailed"] = True, now
            if p.get("opened") is None:
                p["opened"] = now
    return False


def _problems(ctx: Context, state: dict, survey: Survey, now: float, hold: bool) -> None:
    problems: dict = state["problems"]
    current = {f.key: f for f in survey.findings}
    for key, f in current.items():
        p = problems.setdefault(key, {"code": f.code, "part": f.part, "since": now, "streak": 0, "open": False,
                                      "opened": None, "mailed": None})
        p["streak"] += 1
        p.pop("cleared", None)                            # back before its clear mail went: open as before
        if hold:
            continue
        if not p["open"] and p["streak"] >= CONFIRM_RUNS:
            p["open"], p["opened"] = True, now
        if not p["open"]:
            continue
        if p["mailed"] is None:
            if _mail(ctx, state, f.code, f.part, {"since": _iso(p["since"]), **f.fields}):
                p["mailed"] = now
        elif now - p["mailed"] >= REMIND_SECONDS:
            reminder = {"since": _iso(p["since"]), "openHours": int((now - p["since"]) // 3600), "note": "still open"}
            if _mail(ctx, state, f.code, f.part, {**reminder, **f.fields}):
                p["mailed"] = now
    for key in [k for k in problems if k not in current]:
        p = problems[key]
        if p["code"] in survey.unknown:
            continue                                      # not judged this run: kept as it is
        if p["code"] == "app.down" and "app.down:docker" in current:
            continue                                      # Docker said nothing about its containers: kept as is
        if not p["open"]:
            del problems[key]                             # a single miss: a line only
            continue
        if hold:
            continue
        if p.get("cleared") is None:
            p["cleared"] = now
            ctx.journal.line(f"{p['code']}.cleared", part=p["part"], openHours=int((now - p["since"]) // 3600))
        if p["mailed"] is None or _mail(ctx, state, f"{p['code']}.cleared", p["part"],
                                        {"since": _iso(p["since"]), "cleared": _iso(p["cleared"])}):
            del problems[key]


# ------------------------------------------------------------------ entry point

def run(ctx: Context) -> int:
    """The CLI's `monitor`: one run under the lock and the hard time limit."""
    if ctx.dry_run:
        return check_once(ctx)
    with file_lock(ctx.s.state_dir / "monitor.lock") as ok:
        if not ok:
            ctx.journal.line("monitor.busy", reason="another monitor run is in progress")
            return 0

        def expire(signum, frame):
            raise RunTimeout()

        previous = signal.signal(signal.SIGALRM, expire)
        signal.alarm(HARD_LIMIT)
        error, rc = None, 0
        try:
            rc = check_once(ctx)
        except RunTimeout:
            error = "RunTimeout"
            ctx.journal.line("monitor.timeout", seconds=HARD_LIMIT)
        except Exception as e:                            # noqa: BLE001 - one line, never a traceback with details
            error = type(e).__name__
            ctx.journal.line("monitor.failed", errorType=error)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
        _failures(ctx, error)
        return 1 if error else rc


def _failures(ctx: Context, error: str | None) -> None:
    """Runs that fail in a row, in their own file (state.json may be what fails): the third mails monitor.failing
    once; a run that ends normally resets the count. Never raises."""
    path = ctx.dir / "failures.json"
    try:
        if error is None:
            path.unlink(missing_ok=True)
            return
        try:
            book = json.loads(path.read_text())
            book = book if isinstance(book, dict) else {}
        except (OSError, json.JSONDecodeError):
            book = {}
        book["runs"] = int(book.get("runs", 0)) + 1
        if book["runs"] >= FAILING_RUNS and not book.get("mailed"):
            book["mailed"] = ctx.alerts.send("monitor.failing", "monitor", runs=book["runs"], errorType=error)
        ctx.dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(book) + "\n")
    except Exception as e:                                # noqa: BLE001 - the count is best effort
        ctx.journal.line("monitor.failures_unsaved", errorType=type(e).__name__)
