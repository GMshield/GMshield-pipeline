"""Monitoring and alerts on roberto-server (Story 10.7).

Run as roberto in ~/gmshield-ci/runner by the unit gmshield-monitor (deploy/install-monitor.sh): every 5 minutes and
2 minutes after each boot.

    python3 -m gmshield_ci monitor             # one run (--once, the default): checks, state, mails
    python3 -m gmshield_ci monitor --dry-run   # the checks only: one line per check, no mail, no state, no boot report

**Checks** (each failing part is one problem, `<code>:<part>`; ids and counts only):
- `app.down`: an expected container is missing, stopped, restarting or Docker-unhealthy, or the backend's or the
  frontend's health fails, probed once from inside its network (curl -m 10 in the ZAP image, as the deploy
  probes it, with no health check of its own and no wait loop; the backend's over HTTPS on 8443, verified against
  certs/backend/ca.crt, `ca_missing` when that file is not there);
- `unit.down`: an expected systemd unit is not active (the backup timer and gmshield-egress.service, which loads the
  outbound filter before Docker, count once their unit file is installed), or /srv/gmshield is not mounted;
- `disk.full`: the root volume or /srv/gmshield above 85% used;
- `cert.expiring`: the authority or a leaf under ~/gmshield-ci/{ca,certs} expires within 30 days or cannot be read;
- `backup.missing`: the backup timer is installed and state/backups/history.jsonl holds no `backup.done` or no
  `restore_test.passed` in the last 26 hours (a timer installed less than 26 hours ago, with no run yet, is not late);
- `jobs.failing`: 3 or more jobs reached `failed` in the last 60 minutes (`JOBS_SQL`, psql in the postgres
  container). Postgres unreachable: the line `jobs.unknown`, the check is not judged (`app.down` covers postgres);
- `security.events` (security report F12): the backend's container log of the last 60 minutes
  (`docker logs --since 60m gmshield-backend`, read again each run: no cursor, no state) holds a watched event. One
  problem per event, the part is the event's name. `SECURITY_AT_ONCE`: one is enough, and the problem opens and is
  mailed by the first run that sees it. `SECURITY_LIMITS`: from that many in the window, by the usual rule; fewer is
  the line `security.seen` only. An event is the parsed `event` field (and `reason`, where the watch names one) of a
  line that is a JSON object: a name inside another field or in a line that is not JSON counts for nothing. A line or
  a mail holds the event's name, `count`, `windowMinutes` and `newest` (the newest one's time, or the word `unknown`
  when no counted line has a readable `timestamp`): never another field of the log, an id or a line of
  it. The log is read as a stream, a chunk and a line at a time (a line above
  `LOG_LINE_MAX` bytes is skipped), within `LOGS_TIMEOUT`. A read that fails or runs out of time (Docker slow or
  down, the container missing) is the line `security.unknown`: the check is not judged and nothing clears, though what
  was read before still counts. The problem is held: it clears `SECURITY_HOLD` (24 hours) after a run last saw the
  event in the window, at or above its limit (the time is `seen` in the problem's entry of state.json), with no
  `.cleared` line meanwhile: an event an outsider can repeat gives its opening mail and the daily reminder at most,
  never a mail an hour. After the opening mail further occurrences give no mail but that reminder: every 24 h while
  the event is found, and, when it is not, 24 h after the last mail if it came again since (a later `newest` or a
  larger `count` than the last mail told), with the last count. The `.cleared` mail holds the last `count` and
  `newest` too, and means "none seen for 24 hours", not "resolved". Limit: a release replaces the container, so the
  events its old container logged within the window are no longer seen.
- `reboot.required` (security report F11): `/var/run/reboot-required` exists (an update, the kernel's most often, waits
  for a reboot). The part is `server`; `packages` names those of `reboot-required.pkgs` (names only, at most
  `REBOOT_PKGS_SHOWN`), or `unknown` when that file cannot be read. The monitor never reboots: the reboot is Dalton's;
- `images.vulnerable` (security report F11): a weekly Trivy rescan of the images the apps' production containers and
  the data services run (`RESCAN`: not the registry nor any CI tool image). A pass starts on the first run at or after
  Monday `RESCAN_HOUR`:00 UTC (a later run when the server was off then) and queues every existing container of
  `RESCAN`; each run scans the first image of the queue
  (`docker save` into state/monitor/rescan, then the pinned Trivy image of tools.toml with the pipeline's cache,
  `--severity HIGH,CRITICAL --ignore-unfixed`), only when the run is no more than `RESCAN_START_BY` seconds old (a
  later run is the line `images.scan_late` and is not judged) and not while `disk.full` is found in the same run (the
  line `images.scan_deferred`). A container that runs another image than the one scanned goes to the front of the
  queue, also between passes. The pass ends when its queue is empty; a container that did not exist during the pass
  loses its result. Findings are not problems: the end of a pass owes one weekly mail, `images.report` (part: the
  pass's day), every image of the pass in it: its reference, its count of fixable critical and high findings, how many
  are new since the last report, and those findings (CVE id, package, installed and fixed versions, severity; at most
  `RESCAN_SHOWN` an image), with `fixed`, the findings of the last report no longer found. It is sent also when
  nothing is found, is tried again on the next run until it goes, and waits while the boot report waits. A scan
  between passes (a container's new image) updates the results without a mail. A save or a scan that fails or runs
  out of time is the line `images.unknown`: the check is not judged that run and the image goes to the end of the
  queue. Without a Trivy pin the check is skipped, or not judged once results exist. A
  dry run never scans; it judges from the last results, and says `skipped` before the first.

**Alerts.** (`images.vulnerable` mails its weekly report instead, above; only `images.vulnerable:unjudged` is a
problem.) A problem opens on its second failing run in a row (a single miss is a line only; the `SECURITY_AT_ONCE`
events open on the first, also while the boot report waits), and is mailed then,
again every 24 h while its finding is current, and once when it clears (`<code>.cleared`): on the first run without
its finding, but a held security event 24 hours after it was last seen. A security event's opening mail that could not
go (the day's cap, a mail refused) is tried on every run, also once the event is no longer found, while the log cannot
be read and while the boot report waits (then with the last count and
`note: no longer found at or above its threshold: the last count is shown`), and the problem never clears before it
went.
An at-once event seen while the `.cleared` mail of an earlier one is still unsent is a new incident (mailed in that
run). A mail that cannot be sent (the line
`alert.not_sent`) is tried again on the next run. At most 20 monitor mails sent a day (UTC; one refused does not
count): past that, one `monitor.mail_cap` line and no more mails that day. A check not judged for 12 runs in a row
is the problem `<code>:unjudged`. Three runs in a row that fail mail `monitor.failing` once
(state/monitor/failures.json). Mails go through the sender of `gmshield_ci/alerts.py`, the one the backups use: the
Resenha Gmail sender, to the address in backup.env.

**Boot report.** The first run of a new boot id waits, run after run, for every check to pass, up to 10 minutes after
the boot (the line `server.starting`; no problem mail meanwhile, but the at-once security events and a security
event's opening mail still owed). It then mails `server.started` with the boot time and
"N of N parts up", or `server.started_degraded` with the failing codes; that mail counts as the opening mail of every
problem it names. It tells what the checks find at boot: a held security problem whose event is no longer found does
not make it degraded. The very first run after the install records the boot id and reports nothing.

**State** in state/monitor/: `state.json` (open problems, the day's mail count, the unjudged runs, the boot id; with a
security event's problem also `seen`, when a run last found it, `fields`, its last count, window and newest time, and
`told`, those of its last mail) and
`history.jsonl` (every line, cut back to its last 5,000 lines once it passes about 2 MB). The run's last line
(`monitor.ok` or `monitor.problems`) names in `held` the open problems the run did not find. The monitor only reads: it
restarts nothing. One run at a time (`state/monitor.lock`); no check starts after `CHECKS_BUDGET` seconds and no
mail after `MAIL_BUDGET`, and the run stops itself at `HARD_LIMIT` (the unit's TimeoutStartSec is just above it, below
the timer's 5 minutes).
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import select
import signal
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .alerts import Alerts, Journal
from .backups import POSTGRES, Result, Shell, file_lock
from .config import Settings

# cloudflared: the public site's tunnel (launch step D3); stopped, the site is off the internet (app.down).
CONTAINERS = ("postgres", "redis", "qdrant", "registry", "gmshield-backend", "gmshield-frontend", "gmshield-worker",
              "cloudflared")
# From each app's .gmshield/pipeline.toml: its first production network, its health_scheme, port and health_path,
# and for HTTPS the certificates folder whose ca.crt the probe verifies the app against (L9 part B: the backend
# serves HTTPS only, its leaf names gmshield-backend).
HEALTH = (("gmshield-backend", "gmshield-app", "https://gmshield-backend:8443/actuator/health", "backend"),
          ("gmshield-frontend", "gmshield-edge", "http://gmshield-frontend:3000/api/health", None))
PROBE_CA = "/certs/ca.crt"                 # where the probe sees the authority's certificate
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


# security.events (security report F12): what is watched in the backend's log. Each entry: the `event` field, the
# `reason` field it must carry (None: any), and for SECURITY_LIMITS the count in the window from which it is a
# finding. One watch per event name: the name is the problem's part.
SECURITY_CONTAINER = "gmshield-backend"
SECURITY_WINDOW = 60                       # minutes of log, read again each run
SECURITY_HOLD = 24 * 3600                  # seconds a security event's problem stays open after a run last saw it
NOT_FOUND_NOTE = "no longer found at or above its threshold: the last count is shown"   # a held problem's late mail
SECURITY_AT_ONCE = (                       # facts, not states: one is a finding, opened by the run that sees it
    ("vault.seal_failed", None),
    ("vault.integrity_failed", None),
    ("vault.data_key_failed", None),
    ("vault.master_key_mismatch", None),   # F6: data keys open under no master key held (previous removed too early)
    ("vault.master_rewrap_failed", None),  # F6: the start's re-wrap under the new master key stopped
    ("session.ended", "token_reused"),
    ("audit.append_failed", None))
SECURITY_LIMITS = (                        # a finding from this many in the window, by the two-run rule
    ("request.refused", "service.unauthenticated", 3),   # 3, not 1: one or two alone are a line only
    ("guard.refused", None, 20))
_WATCHED = {event: reason for event, reason, *_ in (*SECURITY_AT_ONCE, *SECURITY_LIMITS)}
LOG_CHUNK = 64 * 1024                      # bytes read from docker logs at a time
LOG_LINE_MAX = 64 * 1024                   # a longer line is skipped (a backend line is a few hundred bytes)

# reboot.required (security report F11): the flag an update leaves for a reboot, and the packages that asked for it.
REBOOT_FLAG = Path("/var/run/reboot-required")
REBOOT_PKGS_SHOWN = 20
_PKG = re.compile(r"[a-z0-9][a-z0-9.+-]{0,127}")

# images.vulnerable (security report F11): what the weekly rescan looks at, and its time limits.
RESCAN = ("gmshield-backend", "gmshield-frontend", "gmshield-worker", "postgres", "redis", "qdrant", "cloudflared")
RESCAN_WEEKDAY = 0                         # Monday: the day a pass starts, and its report's day
RESCAN_HOUR = 10                           # UTC (07:00 in Brasilia): the report comes about half an hour later
REPORT = "images.report"
RESCAN_START_BY = 40                       # no image scan starts later in a run
SAVE_TIMEOUT = 45                          # docker save of one image
TRIVY_TIMEOUT = 80                         # the docker run of Trivy (Trivy's own --timeout is 10 s less)
RESCAN_SHOWN = 10                          # findings named in the report, per image
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
_IMAGE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}")
_VULN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_PKG_NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@/._+:-]{0,127}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:~,-]{0,63}")

CODES = ("app.down", "unit.down", "disk.full", "cert.expiring", "backup.missing", "jobs.failing", "security.events",
         "reboot.required", "images.vulnerable")
IMAGES = "images.vulnerable"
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
LOGS_TIMEOUT = 60                          # the whole read of docker logs --since
MAX_CERTS = 12
CHECKS_BUDGET = 100                        # no check starts later
MAIL_BUDGET = 190                          # no mail starts later
HARD_LIMIT = 250                           # the run stops itself (SIGALRM)
TIMER_SECONDS = 300

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_KIND = re.compile(r"[a-z][a-z0-9._-]{0,63}")
_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
# The backend's `timestamp`: ISO-8601 UTC with 0 to 9 fraction digits (java.time.Instant).
_STAMP = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?Z")


@dataclass
class Finding:
    """One failing part: `fields` hold ids, counts and codes only."""
    code: str
    part: str
    fields: dict = field(default_factory=dict)
    at_once: bool = False                   # opens on its first run: an event that happened, not a state that may flap

    @property
    def key(self) -> str:
        return f"{self.code}:{self.part}"

    @property
    def held(self) -> bool:
        return _held(self.code, self.part)


def _held(code: str, part: str) -> bool:
    """A security event's problem (not `unjudged`, and no other check) clears only SECURITY_HOLD after a run last
    saw the event: one an outsider can repeat must not cost a mail an hour."""
    return code == "security.events" and part != "unjudged"


@dataclass
class Survey:
    findings: list[Finding] = field(default_factory=list)
    unknown: set[str] = field(default_factory=set)      # codes not judged this run
    skipped: dict[str, str] = field(default_factory=dict)   # code -> why
    parts: int = 0                                       # containers, units and the mount: the boot report's M
    unjudged_parts: set[str] = field(default_factory=set)   # parts whose state this run could not read
    weekly: list[Finding] = field(default_factory=list)  # images.vulnerable: findings for the weekly report, no problem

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


class _Lines:
    """Cuts chunks into lines for `each`, holding one unfinished line of at most LOG_LINE_MAX bytes."""

    def __init__(self, each: Callable[[bytes], None]):
        self.each = each
        self.held = b""                                   # the unfinished line
        self.dropping = False                             # inside a line that is too long: nothing of it is kept

    def feed(self, chunk: bytes) -> None:
        pieces = chunk.split(b"\n")
        if not self.dropping:
            pieces[0] = self.held + pieces[0]
        elif len(pieces) > 1:                             # the long line ends in this chunk
            pieces[0], self.dropping = b"", False
        else:
            return
        self.held = pieces.pop()
        for piece in pieces:
            if piece and len(piece) <= LOG_LINE_MAX:
                self.each(piece)
        if len(self.held) > LOG_LINE_MAX:
            self.held, self.dropping = b"", True

    def end(self) -> None:
        if self.held:                                     # a last line without its line end
            self.each(self.held)
        self.held = b""


def read_lines(cmd: list[str], each: Callable[[bytes], None], timeout: float) -> int:
    """Runs `cmd` and hands `each` its output (standard error included) one line at a time; answers its exit status.

    Memory stays bounded whatever the output's size: one chunk of LOG_CHUNK bytes and one unfinished line are held,
    and a line above LOG_LINE_MAX bytes is dropped unseen. 124: `timeout` passed (the command is killed; the lines
    before it were handed over). 127: the command could not start.
    """
    try:
        # Both streams: docker logs writes the container's standard error on its own, so a line the backend logged
        # there would otherwise be missed. Docker's own error text is not JSON and counts for nothing.
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError:
        return 127
    deadline = time.monotonic() + timeout
    fd = p.stdout.fileno()
    lines = _Lines(each)
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                return 124
            chunk = os.read(fd, LOG_CHUNK)
            if not chunk:
                break
            lines.feed(chunk)
        lines.end()
        return p.wait(timeout=max(1.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        return 124
    finally:                                              # also when the run's hard limit lands here
        if p.poll() is None:
            p.kill()
        p.stdout.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            p.wait(timeout=5)


@dataclass
class Context:
    s: Settings
    shell: Shell = field(default_factory=Shell)
    read: Callable[[list[str], Callable[[bytes], None], float], int] = read_lines   # a command's output by the line
    journal: Journal | None = None
    alerts: Alerts | None = None
    out: object = None
    dry_run: bool = False
    units_dir: Path = Path("/etc/systemd/system")
    proc: Path = Path("/proc")
    reboot_flag: Path = field(default_factory=lambda: REBOOT_FLAG)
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
    for name, network, url, ca_folder in HEALTH:
        if name not in up:
            continue                                     # already down: its probe would say nothing more
        ca = ctx.s.certs_dir / ca_folder / "ca.crt" if ca_folder else None
        if ca is not None and not ca.is_file():          # the next deploy's probe would fail the same way
            survey.findings.append(Finding("app.down", name, {"reason": "ca_missing"}))
            continue
        rc = probe(ctx, name, network, url, ca)
        if rc in DOCKER_ERRORS:                           # the probe did not start (image or network gone)
            survey.unknown.add("app.down")
            survey.unjudged_parts.add(name)
            ctx.journal.line("app.unknown", part=name, exit=rc, reason="the probe could not start")
        elif rc != 0:
            survey.findings.append(Finding("app.down", name, {"reason": "health_failed", "probeExit": rc}))


def probe(ctx: Context, name: str, network: str, url: str, ca: Path | None = None) -> int:
    """The app's health URL, once, from inside its network (the deploy's probe: the ZAP image's curl).

    With `ca` (HTTPS), only that certificate is mounted and curl verifies the chain and the host name against it.
    """
    probe_name = f"gmshield-monitor-probe-{name}-{os.getpid()}"
    mount = ["--mount", f"type=bind,src={ca},dst={PROBE_CA},readonly"] if ca is not None else []
    verify = ["--cacert", PROBE_CA] if ca is not None else []
    r = ctx.run(["docker", "run", "--rm", "--name", probe_name, "--label", "gmshield.monitor=1",
                 "--cgroup-parent", ctx.s.ci_slice, "--network", network, "--no-healthcheck", "--pull", "never",
                 "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--memory", "128m", *mount,
                 "--entrypoint", "curl", ctx.s.images["zap"], "-fsS", "-m", "10", *verify, "-o", "/dev/null", url],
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


def check_security(ctx: Context, survey: Survey) -> None:
    """The watched events in the backend's log of the last SECURITY_WINDOW minutes: names, counts and times only."""
    counts: dict[str, int] = {}
    newest: dict[str, float] = {}

    def each(line: bytes) -> None:
        found = watched_event(line)
        if found is not None:
            event, at = found
            counts[event] = counts.get(event, 0) + 1
            if at is not None:
                newest[event] = max(at, newest.get(event, at))

    rc = ctx.read(["docker", "logs", "--since", f"{SECURITY_WINDOW}m", SECURITY_CONTAINER], each, LOGS_TIMEOUT)
    if rc != 0:                                           # not judged: never "no event", and nothing clears
        survey.unknown.add("security.events")
        ctx.journal.line("security.unknown", exit=rc,
                         reason="the log read ran out of time" if rc == 124 else "docker logs failed")
    limits = [(event, 1, True) for event, _ in SECURITY_AT_ONCE] + [(e, n, False) for e, _, n in SECURITY_LIMITS]
    for event, limit, at_once in limits:
        if event not in counts:
            continue
        fields = {"count": counts[event], "windowMinutes": SECURITY_WINDOW,
                  "newest": _iso(newest[event]) if event in newest else "unknown"}
        if counts[event] >= limit:
            survey.findings.append(Finding("security.events", event, fields, at_once=at_once))
        else:
            ctx.journal.line("security.seen", part=event, **fields)


def watched_event(line: bytes) -> tuple[str, float | None] | None:
    """The watched event a log line is, with its time when it has one; None for any other line.

    Only a line that is one JSON object counts, by its parsed `event` field and, where the watch names one, its
    `reason`: never by text found somewhere in the line.
    """
    line = line.strip()
    if not line.startswith(b"{"):
        return None
    try:
        record = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):                  # not UTF-8, not JSON, or nested without end
        return None
    event = record.get("event") if isinstance(record, dict) else None
    if not isinstance(event, str) or event not in _WATCHED:
        return None
    if _WATCHED[event] is not None and record.get("reason") != _WATCHED[event]:
        return None
    return event, _stamp(record.get("timestamp"))


def _stamp(value: object) -> float | None:
    """A log line's `timestamp` as epoch seconds; None when it is not one (nothing of it is ever printed)."""
    m = _STAMP.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        return None
    try:
        return datetime(*(int(g) for g in m.groups()), tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError):
        return None


def check_reboot(ctx: Context, survey: Survey) -> None:
    """An update waits for a reboot: the flag file, and the packages that asked for it (names only)."""
    if not ctx.reboot_flag.exists():
        return
    packages = "unknown"
    with contextlib.suppress(OSError, UnicodeDecodeError):
        text = ctx.reboot_flag.with_name(ctx.reboot_flag.name + ".pkgs").read_text()
        names = sorted({n.strip() for n in text.splitlines() if _PKG.fullmatch(n.strip())})
        if names:
            more = len(names) - REBOOT_PKGS_SHOWN
            packages = ",".join(names[:REBOOT_PKGS_SHOWN]) + (f",+{more} more" if more > 0 else "")
    survey.findings.append(Finding("reboot.required", "server", {"packages": packages}))


def check_images(ctx: Context, survey: Survey, state: dict) -> None:
    """The weekly rescan: the next image of the queue, then the last results, every run."""
    rescan = _rescan_state(ctx, state)
    image = ctx.s.images.get("trivy")
    if not image:
        if rescan:                                        # results exist: not judged, so nothing clears unfixed
            survey.unknown.add(IMAGES)
            ctx.journal.line("images.unknown", reason="no Trivy image pinned in tools.toml")
        else:
            survey.skipped[IMAGES] = "no Trivy image pinned in tools.toml"
        return
    r = ctx.run(["docker", "inspect", "--type", "container", "--format", "{{.Name}}|{{.Image}}|{{.Config.Image}}",
                 *RESCAN], INSPECT_TIMEOUT)
    running: dict[str, tuple[str, str]] = {}             # container -> (image id, the reference it was created from)
    for line in r.text.splitlines():
        name, _, rest = line.partition("|")
        image_id, _, ref = rest.partition("|")
        name = name.strip().lstrip("/")
        if name in RESCAN and _IMAGE_ID.fullmatch(image_id.strip()):
            ref = ref.strip()
            running[name] = (image_id.strip(), ref if _IMAGE_REF.fullmatch(ref) else "unknown")
    if r.rc == 124 or (r.rc != 0 and not running):
        survey.unknown.add(IMAGES)
        ctx.journal.line("images.unknown", exit=r.rc, reason="docker inspect failed")
        return
    if ctx.dry_run:
        rescan = dict(rescan)
    elif not _rescan_step(ctx, survey, rescan, running, image):
        return
    done = rescan.get("images")
    if done is None:
        survey.skipped[IMAGES] = "no rescan finished yet"
        return
    for name in RESCAN:
        img = done.get(name) or {}
        found = img.get("findings") or []
        if found:
            survey.weekly.append(Finding(IMAGES, name, {"image": img.get("image", "unknown"), "count": len(found),
                                                        "scanned": _iso(img.get("at", 0))}))


_VULN_KEYS = ("id", "pkg", "installed", "fixed", "severity")


def _rescan_state(ctx: Context, state: dict) -> dict:
    """state["rescan"], reset to empty (with a line) when its shape is not the one this code writes."""
    rescan = state.get("rescan", {})

    def results(value) -> bool:
        return isinstance(value, dict) and all(
            isinstance(img, dict) and isinstance(img.get("id"), str) and isinstance(img.get("findings", []), list)
            and all(isinstance(v, dict) and all(isinstance(v.get(k), str) for k in _VULN_KEYS) for v in img["findings"])
            for img in value.values())

    ok = (isinstance(rescan, dict)
          and isinstance(rescan.get("started", 0), (int, float))
          and ("images" not in rescan or results(rescan["images"]))
          and isinstance(rescan.get("queue", []), list) and all(isinstance(n, str) for n in rescan.get("queue", []))
          and ("pass" not in rescan or (isinstance(rescan["pass"], dict) and results(rescan["pass"].get("images"))))
          and ("report" not in rescan or (isinstance(rescan["report"], dict)
                                          and isinstance(rescan["report"].get("started"), (int, float))))
          and isinstance(rescan.get("told", []), list) and all(isinstance(k, str) for k in rescan.get("told", [])))
    if not ok:
        ctx.journal.line("images.state_reset", reason="unexpected shape")
        rescan = {}
    if not ctx.dry_run:
        state["rescan"] = rescan
    return rescan


def _rescan_step(ctx: Context, survey: Survey, rescan: dict, running: dict, image: str) -> bool:
    """Starts a pass when one is due, queues a container that runs another image than the one scanned, scans the
    first image of the queue when the run may, and ends the pass once its queue is empty. False: the check is not
    judged this run (the scan failed, or the run was too old to start it)."""
    now = ctx.clock()
    queue: list[str] = rescan.setdefault("queue", [])
    current = rescan.get("pass")
    if current is None and float(rescan.get("started", 0)) < rescan_slot(now):
        current = rescan["pass"] = {"started": now, "images": {}}
        rescan["started"] = now
        queue[:] = [n for n in RESCAN if n in running]
        ctx.journal.line("images.rescan_started", images=len(queue))
    for name in reversed(RESCAN):                         # another image than the one scanned: to the front
        if name not in running:
            continue
        held = [r for r in ((current or {}).get("images", {}), rescan.get("images") or {}) if name in r]
        if held and held[0][name]["id"] != running[name][0]:
            if current is not None:
                current["images"].pop(name, None)
            if name in queue:
                queue.remove(name)
            queue.insert(0, name)
    queue[:] = [n for n in queue if n in running]         # a container that no longer exists is not scanned
    if queue:
        if ctx.elapsed > RESCAN_START_BY:
            survey.unknown.add(IMAGES)
            ctx.journal.line("images.scan_late", part=queue[0], seconds=int(ctx.elapsed))
            return False
        if any(f.code == "disk.full" for f in survey.findings):
            ctx.journal.line("images.scan_deferred", part=queue[0], reason="disk.full")
        else:
            name = queue.pop(0)
            image_id, ref = running[name]
            found = _scan(ctx, name, image_id, image)
            if found is None:
                queue.append(name)                        # the others first: one image never blocks the pass
                survey.unknown.add(IMAGES)
                return False
            result = {"id": image_id, "image": ref, "at": now, "findings": found}
            if current is not None:
                current["images"][name] = result
            else:                                         # between passes: a container's new image
                rescan.setdefault("images", {})[name] = result
            ctx.journal.line("images.scanned", part=name, image=ref, findings=len(found))
    if current is None or queue:
        return True
    # The pass's results replace the last ones: a container that did not exist during the pass has none.
    rescan["images"] = dict(current["images"])
    del rescan["pass"]
    rescan["report"] = {"started": current["started"]}   # owed: mailed by this run or a later one
    ctx.journal.line("images.rescanned", images=len(rescan["images"]),
                     findings=sum(len(i.get("findings") or []) for i in rescan["images"].values()))
    return True


def rescan_slot(now: float) -> float:
    """The latest Monday RESCAN_HOUR:00 UTC at or before `now`: a pass started before it is last week's."""
    t = datetime.fromtimestamp(now, timezone.utc)
    slot = t.replace(hour=RESCAN_HOUR, minute=0, second=0, microsecond=0).timestamp()
    slot -= ((t.weekday() - RESCAN_WEEKDAY) % 7) * 86400
    return slot - 7 * 86400 if slot > now else slot


def _scan(ctx: Context, name: str, image_id: str, trivy: str) -> list[dict] | None:
    """One image: docker save into a folder of the monitor's own, then Trivy on the archive (the pipeline's image scan:
    the pinned image and its cache). The fixable critical and high findings; None when either step fails."""
    work = ctx.dir / "rescan"
    tar_dir, home, cache = work / "in", work / "home", ctx.s.cache / "trivy"
    tar = tar_dir / "image.tar"
    try:
        for d in (tar_dir, home):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
        cache.mkdir(parents=True, exist_ok=True)
        r = ctx.run(["docker", "save", "-o", str(tar), image_id], SAVE_TIMEOUT)
        if r.rc != 0:
            ctx.journal.line("images.unknown", part=name, exit=r.rc,
                             reason="docker save ran out of time" if r.rc == 124 else "docker save failed")
            return None
        probe_name = f"gmshield-monitor-trivy-{os.getpid()}"
        r = ctx.run(["docker", "run", "--rm", "--name", probe_name, "--label", "gmshield.monitor=1",
                     "--cgroup-parent", ctx.s.ci_slice, "--pull", "never", "--security-opt", "no-new-privileges",
                     "--cap-drop", "ALL", "--user", f"{os.getuid()}:{os.getgid()}",
                     "-v", f"{tar_dir}:/in:ro", "-v", f"{cache}:/cache:rw", "-v", f"{home}:/home/ci:rw",
                     "-e", "HOME=/home/ci", trivy,
                     "image", "--cache-dir", "/cache", "--skip-version-check", "--no-progress", "--quiet",
                     "--timeout", f"{TRIVY_TIMEOUT - 10}s", "--input", "/in/image.tar", "--scanners", "vuln",
                     "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--format", "json"], TRIVY_TIMEOUT)
        if r.rc == 124:                                   # the client was killed: the container may still run
            ctx.run(["docker", "rm", "-f", probe_name], PROBE_RM_TIMEOUT)
        if r.rc != 0:
            ctx.journal.line("images.unknown", part=name, exit=r.rc,
                             reason="trivy ran out of time" if r.rc == 124 else "trivy failed")
            return None
        try:
            return trivy_findings(json.loads(r.out))
        except (ValueError, TypeError, AttributeError):
            ctx.journal.line("images.unknown", part=name, reason="trivy gave no report")
            return None
    except OSError as e:
        ctx.journal.line("images.unknown", part=name, reason="the rescan folder", errorType=type(e).__name__)
        return None
    finally:
        with contextlib.suppress(OSError):
            tar.unlink(missing_ok=True)


def trivy_findings(report: dict) -> list[dict]:
    """The fixable critical and high vulnerabilities of a Trivy JSON report, one per CVE and package, in plain
    characters only (anything else in a field makes it `unknown`)."""
    found: dict[tuple[str, str], dict] = {}
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            severity, fixed = v.get("Severity"), str(v.get("FixedVersion") or "").replace(" ", "")
            if severity not in ("CRITICAL", "HIGH") or not fixed:
                continue
            vuln = {"id": _plain(_VULN_ID, v.get("VulnerabilityID")), "pkg": _plain(_PKG_NAME, v.get("PkgName")),
                    "installed": _plain(_VERSION, v.get("InstalledVersion")), "fixed": _plain(_VERSION, fixed),
                    "severity": severity}
            found.setdefault((vuln["id"], vuln["pkg"]), vuln)
    order = {"CRITICAL": 0, "HIGH": 1}
    return sorted(found.values(), key=lambda v: (order[v["severity"]], v["id"], v["pkg"]))


def _plain(pattern: re.Pattern, value: object) -> str:
    text = str(value or "")
    return text if pattern.fullmatch(text) else "unknown"


def _vuln_text(v: dict) -> str:
    return f"{v['id']} {v['pkg']} {v['installed']} -> {v['fixed']} ({v['severity']})"


def _part(value: str) -> str:
    """A unit state or a folder name as it may appear in a line: plain characters only."""
    return value if _PART.fullmatch(value) else ""


def survey_all(ctx: Context, state: dict | None = None) -> Survey:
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
             ("jobs.failing", lambda: check_jobs(ctx, survey)),
             ("security.events", lambda: check_security(ctx, survey)),
             ("reboot.required", lambda: check_reboot(ctx, survey)),
             ("images.vulnerable", lambda: check_images(ctx, survey, {} if state is None else state)))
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
    survey = survey_all(ctx, state)
    now = ctx.clock()
    _unjudged(state, survey)
    for f in survey.findings:
        ctx.journal.line(f.code, part=f.part, **f.fields)
    if ctx.dry_run:
        for f in survey.weekly:                           # the next report's images, from the last results
            ctx.journal.line(f.code, part=f.part, **f.fields)
        failing = {f.code for f in (*survey.findings, *survey.weekly)}
        for code in CODES:
            status = ("failing" if code in failing else "unknown" if code in survey.unknown
                      else "skipped" if code in survey.skipped else "ok")
            ctx.journal.line("check", check=code, status=status,
                             **({"reason": survey.skipped[code]} if code in survey.skipped else {}))
    if not ctx.dry_run:
        _weekly_only(ctx, state)
    hold = _boot(ctx, state, survey, now)
    if not ctx.dry_run:                                   # a dry run is the checks only
        _problems(ctx, state, survey, now, hold)
        if not hold:
            _weekly_report(ctx, state)
    found = {f.key for f in survey.findings}
    held = sorted(k for k, p in state["problems"].items() if p.get("open") and k not in found)
    extra = {**({"held": held} if held else {}),          # open, and not found by this run: names only
             **({"unknown": sorted(survey.unknown)} if survey.unknown else {}),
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
    """The boot report. True while it waits: no problem opens or mails meanwhile, but the at-once security events,
    which are mailed by the run that sees them. Not part of a dry run."""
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
            p.pop("cleared", None)                        # back, and named by the report: the problem it was
            if p.get("opened") is None:
                p["opened"] = now
    return False


def _problems(ctx: Context, state: dict, survey: Survey, now: float, hold: bool) -> None:
    problems: dict = state["problems"]
    current = {f.key: f for f in survey.findings}

    def new(f: Finding) -> dict:
        return {"code": f.code, "part": f.part, "since": now, "streak": 0, "open": False, "opened": None,
                "mailed": None}

    for key, f in current.items():
        p = problems.setdefault(key, new(f))
        if f.at_once and p.get("cleared") is not None and p["mailed"] is not None:
            p = problems[key] = new(f)                    # the mailed one had ended: this event is a new incident
        if f.held:                                        # when it was last seen, and what a late opening mail needs
            p["seen"], p["fields"] = now, dict(f.fields)
        p["streak"] += 1
        p.pop("cleared", None)                            # back before its clear mail went: open as before
        if hold and not f.at_once:
            continue
        if not p["open"] and (f.at_once or p["streak"] >= CONFIRM_RUNS):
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
        if f.held and p["mailed"] == now:                 # mailed by this run (or its boot report): what was told
            p["told"] = dict(f.fields)
    for key in [k for k in problems if k not in current]:
        p = problems[key]
        held = _held(p["code"], p["part"]) and p["open"] and p.get("cleared") is None
        if held and p["mailed"] is None:
            # Its opening mail never went: tried on every run, also while the check is not judged or the boot report
            # waits, and the problem never clears before it went.
            _late_mail(ctx, state, p, now, {"note": NOT_FOUND_NOTE})
            continue
        if p["code"] in survey.unknown:
            continue                                      # not judged this run: kept as it is
        if p["code"] == "app.down" and "app.down:docker" in current:
            continue                                      # Docker said nothing about its containers: kept as is
        if not p["open"]:
            del problems[key]                             # a single miss: a line only
            continue
        if hold:
            continue
        # Held: open, with no .cleared line, until SECURITY_HOLD after it was last seen. Every path that makes a held
        # entry sets `seen` in the same run; the fallback to `since` is defensive only.
        if held and now - p.get("seen", p["since"]) < SECURITY_HOLD:
            if now - p["mailed"] >= REMIND_SECONDS and _seen_again(p):       # the daily reminder, once it is due
                _late_mail(ctx, state, p, now, {"openHours": int((now - p["since"]) // 3600),
                                                "note": f"seen again since the last mail; {NOT_FOUND_NOTE}"})
            continue
        if p.get("cleared") is None:
            p["cleared"] = now
            ctx.journal.line(f"{p['code']}.cleared", part=p["part"], openHours=int((now - p["since"]) // 3600))
        last = {k: v for k, v in p.get("fields", {}).items() if k in ("count", "newest")}   # a held problem's
        if p["mailed"] is None or _mail(ctx, state, f"{p['code']}.cleared", p["part"],
                                        {"since": _iso(p["since"]), "cleared": _iso(p["cleared"]), **last}):
            del problems[key]


def _weekly_only(ctx: Context, state: dict) -> None:
    """An images.vulnerable problem of a container, from before the weekly report, goes without a mail: the report
    tells its findings. `images.vulnerable:unjudged` stays a problem."""
    problems = state["problems"]
    for key in [k for k, p in problems.items() if p.get("code") == IMAGES and p.get("part") != "unjudged"]:
        del problems[key]
        ctx.journal.line("images.problem_dropped", part=key.partition(":")[2], reason="weekly report")


def _weekly_report(ctx: Context, state: dict) -> None:
    """The report a finished pass owes: one mail, every image of the pass, tried on each run until it goes."""
    rescan = state.get("rescan") or {}
    owed = rescan.get("report")
    if owed is None:
        return
    done = rescan.get("images") or {}
    told = set(rescan.get("told") or [])
    keys: set[str] = set()
    fields: dict = {"started": _iso(owed["started"]), "images": len(done)}
    lines: dict = {}
    with_findings = total = new_total = 0
    for name in RESCAN:
        img = done.get(name)
        if img is None:
            continue
        found = img.get("findings") or []
        mine = {f"{name}|{v['id']}|{v['pkg']}": v for v in found}
        new = [k for k in mine if k not in told]
        keys |= set(mine)
        total, new_total = total + len(found), new_total + len(new)
        text = f"{img.get('image', 'unknown')}; {len(found)} found"
        if found:
            with_findings += 1
            shown = [_vuln_text(v) + (" new" if k in new else "") for k, v in list(mine.items())[:RESCAN_SHOWN]]
            text += f", {len(new)} new: " + "; ".join(shown)
            if len(found) > RESCAN_SHOWN:
                text += f"; +{len(found) - RESCAN_SHOWN} more"
        lines[name] = text
    fields.update({"withFindings": with_findings, "findings": total, "new": new_total,
                   "fixed": len(told - keys), **lines})
    if _mail(ctx, state, REPORT, _iso(owed["started"])[:10], fields):
        rescan["told"] = sorted(keys)
        del rescan["report"]
        ctx.journal.line("images.reported", images=len(done), findings=total, new=new_total)


def _late_mail(ctx: Context, state: dict, p: dict, now: float, extra: dict) -> None:
    """A held problem's mail on a run that does not find its event: the last fields seen, kept in its entry."""
    fields = p.get("fields", {})
    if _mail(ctx, state, p["code"], p["part"], {"since": _iso(p["since"]), **extra, **fields}):
        p["mailed"], p["told"] = now, dict(fields)


def _seen_again(p: dict) -> bool:
    """Whether a held problem's event came again after its last mail: a later newest one, or more of them. The time
    last seen cannot tell: one event stays in the window, and is seen, for an hour of runs."""
    last, told = p.get("fields", {}), p.get("told", {})
    return last.get("newest") != told.get("newest") or last.get("count", 0) > told.get("count", 0)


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
