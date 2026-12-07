"""Backups that are restored to prove them (Story 10.6 part B; AD-30, NFR-13).

Run on roberto-server, in ~/gmshield-ci/runner, as roberto; every night the unit gmshield-backup runs both
(deploy/install-backups.sh):

    python3 -m gmshield_ci backup          # dump, files and manifest into the encrypted repository, then off-site
    python3 -m gmshield_ci restore-test    # the newest backup restored into a throwaway copy, checked by the backend

Dalton replaces the repositories' password by hand with `backup-password begin`, then `finish` (security report F5
part B, at the end of this module).

**backup.** restic (tools.toml `restic`, run from its pinned image: nothing is installed on the host) keeps one
repository in the Docker volume `gmshield-backup-repo`, on the encrypted volume. Each backup is two snapshots tagged
`gmshield-backup` and `run-<run id>`:
- `db`: `pg_dump` of the database `gmshield` (plain SQL, as the superuser on the container's socket), streamed from
  the `postgres` container through this process into `restic backup --stdin`: never written to disk unencrypted. A
  dump that fails, or that ends without pg_dump's closing line, kills restic before the end of its input, so no
  snapshot is made;
- `files`: the volume `gmshield-backend-files` (read-only) and the manifest, `/backup/files` and
  `/backup/manifest.json`: the time, the backend's image and the sample library's reserved owner, system, passages and
  file pieces, counted as GMshield-backend's restore check counts them (`SAMPLE_SQL`).
Never backed up: Redis, Qdrant, the worker's scratch volume and `gmshield-backend-ledger` (the deletion list stays
outside the backups). When the files snapshot fails, the db snapshot of the run is forgotten: no backup is recorded and
nothing is pruned. After a good backup: `forget --keep-within 30d --prune`, then the off-site copy, when `backup.env`
holds the three R2 values (optional since 2026-12-04, Dalton: no bucket yet; without them the run writes
`backup.offsite_skipped`, sends no alert and ends 0): a second repository in an object-storage bucket (Cloudflare R2
through restic's S3 backend), created with `init --from-repo --copy-chunker-params`, filled with `copy` (every
snapshot it does not hold yet, so the next run copies what a failed one missed, or every local one once the bucket is
added), then pruned the same way.

**restore-test.** Holding the CI poll lock (it waits up to an hour for a pipeline run to end), the newest complete
backup is restored into a throwaway: Postgres and Redis on an `--internal` network of their own, every container,
volume and network labelled `gmshield.scratch=1` and `gmshield.restore-test=<id>` and removed at the end, pass or fail.
The dump goes from `restic dump` through this process into `psql` (no file); the files snapshot into a volume; a copy
of the current ledger file into another. Then the backend, from the backup's image, with production's vault keys and
dummy Google, public URL and credentials, no worker and no Qdrant, starts in its restore-check mode
(`GMSHIELD_RESTORE_CHECK`): Flyway, the ledger's replay, the sample library decrypted and counted against the
manifest, and the accounts the ledger confirms found `deleting` or gone; its exit status names the failing check.

**Alerts.** `backup.failed`, `backup.offsite_failed` and `restore_test.failed` are mailed to the address in
`backup.env` through the Gmail sender of the backend's account mails (its app password in `backend.env`), by the
sender and journal shared with the monitor (`gmshield_ci/alerts.py`). Every
outcome is one JSON line on standard output (the journal) and in `state/backups/history.jsonl`. Lines and mails carry
ids, sizes, counts and codes only: never a key, a password, a name, an address or any library content.

Secrets: `~/gmshield-ci/secrets/backup.env` (deploy/backup-secrets.sh, mode 600): the repositories' password, the
alert address and, optionally, the off-site repository and its access key (all three or none). Values reach the
containers through the docker CLI's environment, never a command line or a log.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .alerts import ALERT_TO, BACKEND_ENV, BACKUP_ENV, Alerts, Journal, now_iso, read_env
from .config import Settings

PASSWORD = "GMSHIELD_BACKUP_PASSWORD"
OFFSITE_REPOSITORY = "GMSHIELD_BACKUP_OFFSITE_REPOSITORY"
OFFSITE_KEY_ID = "GMSHIELD_BACKUP_OFFSITE_ACCESS_KEY_ID"
OFFSITE_SECRET = "GMSHIELD_BACKUP_OFFSITE_SECRET_ACCESS_KEY"
REQUIRED = (PASSWORD, ALERT_TO)
# The off-site copy is optional (Dalton, 2026-12-04: no bucket yet): all three set, or none, and then the run keeps
# its local backup, writes `backup.offsite_skipped` and sends no alert.
OFFSITE = (OFFSITE_REPOSITORY, OFFSITE_KEY_ID, OFFSITE_SECRET)
VAULT_KEYS = ("GMSHIELD_VAULT_MASTER_KEY", "GMSHIELD_VAULT_INDEX_KEY")
# Set only while the master key is being replaced (security report F6 part B, deploy/data-credentials.sh rotate
# vault-master-key): a data key still wrapped under the old key opens under it. Passed to the restore test when set.
VAULT_PREVIOUS_KEY = "GMSHIELD_VAULT_PREVIOUS_MASTER_KEY"

REPO_VOLUME = "gmshield-backup-repo"
CACHE_VOLUME = "gmshield-backup-cache"
LOCAL_REPO = "/repo"
TAG = "gmshield-backup"
HOST = "gmshield"
KEEP_WITHIN = "30d"
DB_FILE = "gmshield.sql"
DB_PATH = "/" + DB_FILE
MANIFEST_PATH = "/backup/manifest.json"
DUMP_END = b"-- PostgreSQL database dump complete"

POSTGRES = "postgres"                       # production's containers and volumes (infra/compose.yaml, contracts)
BACKEND = "gmshield-backend"
FILES_VOLUME = "gmshield-backend-files"
LEDGER_VOLUME = "gmshield-backend-ledger"
BACKEND_USER = "10001:10001"

SCRATCH = "gmshield.scratch=1"
TEST_LABEL = "gmshield.restore-test"
BACKUP_LABEL = "gmshield.backup=1"

EXIT_OK, EXIT_FAILED, EXIT_BUSY, EXIT_OFFSITE = 0, 1, 2, 3
POLL_LOCK_WAIT = 3600                       # the restore test waits this long for a pipeline run to end
BACKEND_TIMEOUT = 900                       # the restore check: start, Flyway, replay, the whole library read back
SOURCE_WAIT = 300                           # a missed night runs at boot: wait this long for postgres and the backend
STEP = 300                                  # a short restic command: cat config, init, unlock, snapshots, one dump
DUMP_TIMEOUT = 3600                         # pg_dump, bounded inside the container too (`timeout`)
FILES_TIMEOUT = 3600                        # the files volume's snapshot
PRUNE_TIMEOUT = 1800                        # forget --prune, each repository
COPY_TIMEOUT = 7200                         # restic copy to R2
RESTORE_TIMEOUT = 3600                      # the restore test's database, then its files
STARTUP_ASSUMED = 180                       # tools.toml [limits] startup: the throwaway's Postgres and Redis
# The longest each command can take, from its steps' own timeouts (plus a few seconds each for the alert and the
# kills). deploy/install-backups.sh sets the service's TimeoutStartSec above their sum (tests check it).
BACKUP_MAX_SECONDS = (3 * STEP + SOURCE_WAIT + 60 + 2 * 120 + DUMP_TIMEOUT + 120 + FILES_TIMEOUT + STEP
                      + PRUNE_TIMEOUT + 2 * STEP + COPY_TIMEOUT + PRUNE_TIMEOUT + 3 * 30)
RESTORE_TEST_MAX_SECONDS = (POLL_LOCK_WAIT + 30 + 2 * (6 * 60 + 3 * 120) + 3 * STEP + 3 * 60 + 4 * 60 + 2 * 300
                            + 2 * (STARTUP_ASSUMED + 32) + 120 + RESTORE_TIMEOUT + 120 + RESTORE_TIMEOUT + 600
                            + BACKEND_TIMEOUT + 3 * 60 + 30)

# The backend's restore-check exit statuses (GMshield-backend README, "Restore check").
CHECK_CODES = {70: "start_failed", 71: "manifest_invalid", 72: "sample_missing", 73: "decrypt_failed",
               74: "count_mismatch", 75: "replay_missing", 78: "settings_refused", 124: "timed_out"}

# The sample library as the restore check counts it (GMshield-backend materials.data.OwnerContents): every passage of
# the reserved owner, and the pieces of its version files and complete uploads. One row, or none before Story 10.4.
# GMshield-backend's RestoreCheckIntegrationTest.PIPELINE_SAMPLE_SQL runs this exact string against readBack()'s counts,
# and tests/test_backups.py fails when it changes: change all three together.
SAMPLE_SQL = (
    "select s.owner_id, s.system_id,"
    " (select count(*) from passage p where p.owner_id = s.owner_id),"
    " (select coalesce(sum(f.piece_count), 0) from version_file f where f.owner_id = s.owner_id)"
    " + (select coalesce(sum(u.piece_count), 0) from upload u where u.owner_id = s.owner_id and u.state = 'complete')"
    " from sample_library s")
SAMPLE_TABLE_SQL = "select to_regclass('public.sample_library') is not null"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class Failure(Exception):
    """A step failed: `code` names it in the line and the alert; `details` holds ids, sizes and counts only."""

    def __init__(self, code: str, **details):
        super().__init__(code)
        self.code = code
        self.details = details


# ------------------------------------------------------------------ processes

@dataclass
class Result:
    rc: int
    out: bytes = b""
    err: str = ""

    @property
    def text(self) -> str:
        return self.out.decode("utf-8", "replace").strip()


@dataclass
class Relayed:
    producer_rc: int
    consumer_rc: int
    consumer_out: bytes
    bytes: int
    complete: bool                          # the producer succeeded (and, when asked, ended with the expected tail)


class Shell:
    """Runs the docker CLI. `env` values reach the child's environment only (never its command line or a log)."""

    def run(self, cmd: list[str], *, env: dict | None = None, input: bytes | None = None,
            timeout: int = 600) -> Result:
        try:
            p = subprocess.run(cmd, input=input, capture_output=True, timeout=timeout,
                               env={**os.environ, **env} if env else None)
            return Result(p.returncode, p.stdout or b"", (p.stderr or b"").decode("utf-8", "replace"))
        except subprocess.TimeoutExpired:
            return Result(124)

    def relay(self, producer: list[str], consumer: list[str], *, env: dict | None = None, timeout: int = 3600,
              tail: bytes | None = None, kill: list[str] | None = None) -> Relayed:
        """Streams the producer's standard output into the consumer's input, in memory, chunk by chunk.

        The consumer's input is closed (its normal end) only when the producer exited 0 and, with `tail`, the last 2 KiB
        of its output hold it (pg_dump's closing comment; from PostgreSQL 17.6 an `unrestrict` line follows it);
        otherwise `kill` runs first (a `docker kill` of the consumer's container), so a consumer that stores what it
        reads (restic) never sees a complete input. A consumer that stops reading kills the producer. At `timeout`
        a watchdog kills both (and runs `kill`): a stalled read, write or wait ends there, with exit 124.
        """
        full_env = {**os.environ, **env} if env else None
        # The producer in its own process group: a kill reaches whatever it started, and its pipe closes.
        prod = subprocess.Popen(producer, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=full_env,
                                start_new_session=True)
        cons = subprocess.Popen(consumer, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=full_env)
        expired = threading.Event()

        def stop_producer() -> None:
            with contextlib.suppress(OSError):
                os.killpg(prod.pid, signal.SIGKILL)

        def stop_consumer() -> None:
            if kill:
                self.run(kill, timeout=60)
            with contextlib.suppress(OSError):
                cons.kill()

        def expire() -> None:               # the deadline: a stalled read, write or wait ends here
            expired.set()
            stop_producer()
            stop_consumer()

        watchdog = threading.Timer(timeout, expire)
        watchdog.daemon = True
        watchdog.start()
        out: list[bytes] = []
        reader = threading.Thread(target=lambda: out.append(cons.stdout.read()), daemon=True)
        reader.start()
        total, last, broken = 0, b"", False
        try:
            while True:
                chunk = prod.stdout.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                last = (last + chunk)[-2048:]
                try:
                    cons.stdin.write(chunk)
                except (BrokenPipeError, OSError):
                    broken = True               # the consumer is gone: the producer must not block on a full pipe
                    stop_producer()
                    break
            prod_rc = prod.wait()
            complete = not expired.is_set() and prod_rc == 0 and not broken and (tail is None or tail in last)
            if not complete:
                stop_consumer()
            with contextlib.suppress(BrokenPipeError, OSError):
                cons.stdin.close()
            cons_rc = cons.wait()
        finally:
            watchdog.cancel()
        if expired.is_set():
            prod_rc = prod_rc if prod_rc == 0 else 124
            cons_rc, complete = 124, False
        reader.join(timeout=30)
        for pipe in (prod.stdout, cons.stdout):
            with contextlib.suppress(OSError):
                pipe.close()
        return Relayed(prod_rc, cons_rc, out[0] if out else b"", total, complete)


# ------------------------------------------------------------------ locks

@contextlib.contextmanager
def file_lock(path: Path):
    """Non-blocking: yields False when another holder has it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        yield False
        return
    try:
        yield True
    finally:
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


# ------------------------------------------------------------------ restic in its container

class Restic:
    """restic from the pinned image, as root in a container with no capability but those named, on no network
    unless it reaches the off-site repository; the repository volume and the cache mounted, secrets by name only."""

    def __init__(self, image: str, shell: Shell, ci_slice: str, secrets_env: dict[str, str], run_id: str):
        self.image = image
        self.shell = shell
        self.ci_slice = ci_slice
        self.secrets = secrets_env
        self.run_id = run_id
        self.count = 0

    def _base(self, *, offsite: bool = False, interactive: bool = False, mounts: list[str] = (),
              caps: tuple[str, ...] = (), labels: list[str] = ()) -> tuple[list[str], dict, str]:
        self.count += 1
        name = f"gmshield-backup-{self.run_id}-restic-{self.count}"
        cmd = ["docker", "run", "--rm", "--name", name, "--label", BACKUP_LABEL, *labels,
               "--cgroup-parent", self.ci_slice, "--hostname", HOST, "--security-opt", "no-new-privileges",
               "--cap-drop", "ALL"]
        for cap in caps:
            cmd += ["--cap-add", cap]
        if interactive:
            cmd += ["-i"]
        cmd += ["--network", "bridge" if offsite else "none",
                "-v", f"{REPO_VOLUME}:{LOCAL_REPO}", "-v", f"{CACHE_VOLUME}:/cache", "-e", "RESTIC_CACHE_DIR=/cache"]
        for m in mounts:
            cmd += ["-v", m]
        env = {"RESTIC_PASSWORD": self.secrets[PASSWORD]}
        if offsite:
            env.update({"RESTIC_REPOSITORY": self.secrets[OFFSITE_REPOSITORY],
                        "RESTIC_FROM_REPOSITORY": LOCAL_REPO, "RESTIC_FROM_PASSWORD": self.secrets[PASSWORD],
                        "AWS_ACCESS_KEY_ID": self.secrets[OFFSITE_KEY_ID],
                        "AWS_SECRET_ACCESS_KEY": self.secrets[OFFSITE_SECRET], "AWS_DEFAULT_REGION": "auto"})
        else:
            env["RESTIC_REPOSITORY"] = LOCAL_REPO
        for k in env:
            cmd += ["-e", k]                    # the value comes from the docker CLI's environment
        return cmd, env, name

    def run(self, args: list[str], *, offsite: bool = False, mounts: list[str] = (), caps: tuple[str, ...] = (),
            labels: list[str] = (), timeout: int = 3600, input: bytes | None = None) -> Result:
        """`input` goes to restic's standard input (`-i`): how a new password reaches `key add`, never argv."""
        cmd, env, _ = self._base(offsite=offsite, mounts=mounts, caps=caps, labels=labels,
                                 interactive=input is not None)
        return self.shell.run([*cmd, self.image, *args], env=env, timeout=timeout, input=input)

    def with_password(self, password: str) -> "Restic":
        """The same restic, opening the repositories with another password (the backup password's replacement)."""
        return Restic(self.image, self.shell, self.ci_slice, {**self.secrets, PASSWORD: password}, f"{self.run_id}-new")

    def ensure(self, *, offsite: bool = False) -> None:
        """The repository, created when missing (off-site: with the local one's chunker parameters)."""
        r = self.run(["cat", "config"], offsite=offsite, timeout=STEP)
        if r.rc == 0:
            return
        if r.rc != 10:                          # 10: the repository does not exist
            raise Failure("repository_unreadable", exit=r.rc, repository="offsite" if offsite else "local")
        init = ["init", "--from-repo", LOCAL_REPO, "--copy-chunker-params"] if offsite else ["init"]
        r = self.run(init, offsite=offsite, timeout=STEP)
        if r.rc != 0:
            raise Failure("init_failed", exit=r.rc, repository="offsite" if offsite else "local")

    def unlock(self) -> None:
        """Every lock: the callers hold the backup lock, so no other restic of theirs runs (a killed one leaves one)."""
        self.run(["unlock", "--remove-all"], timeout=STEP)

    def backup_stdin(self, producer: list[str], tags: list[str], timeout: int) -> tuple[Relayed, dict]:
        cmd, env, name = self._base(interactive=True)
        args = ["backup", "--stdin", "--stdin-filename", DB_FILE, "--host", HOST, "--json",
                *[a for t in tags for a in ("--tag", t)]]
        relayed = self.shell.relay(producer, [*cmd, self.image, *args], env=env, timeout=timeout, tail=DUMP_END,
                                   kill=["docker", "kill", name])
        return relayed, summary(relayed.consumer_out)

    def backup_paths(self, mounts: list[str], paths: list[str], tags: list[str], timeout: int) -> tuple[Result, dict]:
        r = self.run(["backup", *paths, "--host", HOST, "--json",
                      *[a for t in tags for a in ("--tag", t)]],
                     mounts=mounts, caps=("DAC_READ_SEARCH",), timeout=timeout)
        return r, summary(r.out)

    def snapshots(self) -> list[dict]:
        r = self.run(["snapshots", "--tag", TAG, "--json"], timeout=STEP)
        if r.rc != 0:
            raise Failure("snapshots_unreadable", exit=r.rc)
        try:
            data = json.loads(r.out or b"[]")
        except json.JSONDecodeError:
            raise Failure("snapshots_unreadable", exit=r.rc) from None
        return data if isinstance(data, list) else []


def summary(out: bytes) -> dict:
    """restic --json backup: the summary message (snapshot id, sizes)."""
    for line in reversed(out.decode("utf-8", "replace").splitlines()):
        with contextlib.suppress(json.JSONDecodeError, AttributeError):
            m = json.loads(line)
            if isinstance(m, dict) and m.get("message_type") == "summary":
                return m
    return {}


def run_tag(snapshot: dict) -> str | None:
    return next((t for t in snapshot.get("tags") or [] if t.startswith("run-")), None)


def complete_backups(snapshots: list[dict]) -> list[dict]:
    """The runs that hold both a db and a files snapshot, newest first: {run, time, db, files}."""
    runs: dict[str, dict] = {}
    for s in snapshots:
        tag = run_tag(s)
        tags = s.get("tags") or []
        if not tag:
            continue
        r = runs.setdefault(tag, {"run": tag, "time": s.get("time", "")})
        r["time"] = max(r["time"], s.get("time", ""))
        for kind in ("db", "files"):
            if kind in tags:
                r[kind] = s.get("id")
    return sorted((r for r in runs.values() if r.get("db") and r.get("files")), key=lambda r: r["time"], reverse=True)


# ------------------------------------------------------------------ backup

@dataclass
class Context:
    s: Settings
    shell: Shell = field(default_factory=Shell)
    journal: Journal | None = None
    alerts: Alerts | None = None
    out: object = None
    source_wait: int = SOURCE_WAIT              # tests: 0

    def __post_init__(self):
        self.journal = self.journal or Journal(self.s.state_dir, self.out)
        self.alerts = self.alerts or Alerts(self.s.secrets_dir, self.journal)

    @property
    def restic_image(self) -> str:
        return self.s.images["restic"]


def _secrets(ctx: Context) -> dict[str, str]:
    values = read_env(ctx.s.secrets_dir / BACKUP_ENV)
    missing = [k for k in REQUIRED if not values.get(k)]
    if any(values.get(k) for k in OFFSITE):        # off-site: all three or none
        missing += [k for k in OFFSITE if not values.get(k)]
    if missing:
        raise Failure("secrets_missing", settings=",".join(missing))
    return values


def offsite_configured(values: dict[str, str]) -> bool:
    """Whether the off-site copy is set up: all three R2 values present (`_secrets` refuses a partial set)."""
    return all(values.get(k) for k in OFFSITE)


def _as_failure(e: Exception) -> Failure:
    """A Failure as it is; anything else is `unexpected`, with its class name only (never its message)."""
    return e if isinstance(e, Failure) else Failure("unexpected", errorType=type(e).__name__)


def _run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def manifest(ctx: Context, run: str) -> dict:
    """The backup's manifest: time, the backend's image, the sample library's counts. Postgres unreachable: fails.

    A night missed while the server was off runs at boot, maybe before postgres and the backend are up: the first
    reads are retried for `ctx.source_wait` seconds.
    """
    deadline = time.monotonic() + ctx.source_wait
    inspect = ["docker", "inspect", "--format", "{{.Config.Image}}|{{.Image}}", BACKEND]
    while True:
        image = ctx.shell.run(inspect, timeout=60)
        try:
            exists = _psql(ctx, SAMPLE_TABLE_SQL)
            if image.rc == 0 or time.monotonic() >= deadline:
                break
        except Failure:
            if time.monotonic() >= deadline:
                raise
        time.sleep(10)
    ref, image_id = (image.text.split("|", 1) + [""])[:2] if image.rc == 0 else ("", "")
    sample = None
    if exists == "t":
        row = _psql(ctx, SAMPLE_SQL)
        if row:
            parts = row.split("|")
            if len(parts) != 4 or not all(_UUID.fullmatch(p) for p in parts[:2]) or not all(
                    p.isdigit() for p in parts[2:]):
                raise Failure("manifest_unreadable")
            sample = {"ownerId": parts[0], "systemId": parts[1], "passages": int(parts[2]),
                      "filePieces": int(parts[3])}
    return {"version": 1, "run": run, "createdAt": now_iso(), "backendImage": ref or None,
            "backendImageId": image_id or None, "sample": sample}


def _psql(ctx: Context, sql: str) -> str:
    r = ctx.shell.run(["docker", "exec", "-u", "postgres", POSTGRES, "psql", "-X", "-A", "-t", "-q",
                       "-v", "ON_ERROR_STOP=1", "-U", "rpg", "-d", "gmshield", "-c", sql], timeout=120)
    if r.rc != 0:
        raise Failure("postgres_unavailable", exit=r.rc)
    return r.text


def backup(ctx: Context) -> int:
    with file_lock(ctx.s.state_dir / "backup.lock") as ok:
        if not ok:
            ctx.journal.line("backup.busy", reason="another backup or restore test is running")
            return EXIT_BUSY
        return _backup(ctx)


def _backup(ctx: Context) -> int:
    started = time.monotonic()
    run = _run_id()
    try:
        values = _secrets(ctx)
        restic = Restic(ctx.restic_image, ctx.shell, ctx.s.ci_slice, values, run)
        restic.ensure()
        restic.unlock()
        made = _snapshots(ctx, restic, run)
    except Exception as e:                      # noqa: BLE001 - every failure is a line and an alert
        f = _as_failure(e)
        ctx.journal.line("backup.failed", run=run, code=f.code, **f.details)
        ctx.alerts.send("backup.failed", f.code, run=run, **f.details)
        return EXIT_FAILED
    ctx.journal.line("backup.done", run=run, seconds=round(time.monotonic() - started), **made)
    result = EXIT_OK
    try:
        r = restic.run(["forget", "--tag", TAG, "--keep-within", KEEP_WITHIN, "--prune"], timeout=PRUNE_TIMEOUT)
        if r.rc != 0:
            raise Failure("prune_failed", exit=r.rc)
    except Exception as e:                      # noqa: BLE001
        f = _as_failure(e)
        ctx.journal.line("backup.prune_failed", run=run, code=f.code, **f.details)
        ctx.alerts.send("backup.failed", f.code, run=run, note="the backup itself was made", **f.details)
        result = EXIT_OFFSITE
    if not offsite_configured(values):
        ctx.journal.line("backup.offsite_skipped", run=run, reason="not_configured")
        return result
    try:
        restic.ensure(offsite=True)
        c = restic.run(["copy", "--tag", TAG], offsite=True, timeout=COPY_TIMEOUT)
        if c.rc != 0:
            raise Failure("copy_failed", exit=c.rc)
        f = restic.run(["forget", "--tag", TAG, "--keep-within", KEEP_WITHIN, "--prune"], offsite=True,
                       timeout=PRUNE_TIMEOUT)
        if f.rc != 0:
            raise Failure("prune_failed", exit=f.rc)
    except Exception as e:                      # noqa: BLE001
        fail = _as_failure(e)
        ctx.journal.line("backup.offsite_failed", run=run, code=fail.code, **fail.details)
        ctx.alerts.send("backup.offsite_failed", fail.code, run=run, note="the local backup is kept; the next run "
                        "copies again", **fail.details)
        return EXIT_OFFSITE
    ctx.journal.line("backup.offsite_done", run=run)
    return result


def _snapshots(ctx: Context, restic: Restic, run: str) -> dict:
    """The run's two snapshots; on any failure none of them stays."""
    m = manifest(ctx, run)
    tags = [TAG, f"run-{run}"]
    # `timeout` inside the container: killing the docker exec client alone would leave pg_dump running in production.
    producer = ["docker", "exec", "-u", "postgres", POSTGRES, "timeout", str(DUMP_TIMEOUT), "pg_dump", "-U", "rpg",
                "-d", "gmshield", "--no-password"]
    relayed, db = restic.backup_stdin(producer, [*tags, "db"], timeout=DUMP_TIMEOUT + 60)
    if not relayed.complete or relayed.consumer_rc != 0 or not db.get("snapshot_id"):
        raise Failure("dump_failed", pgDumpExit=relayed.producer_rc, resticExit=relayed.consumer_rc,
                      bytes=relayed.bytes)
    work = ctx.s.state_dir / "backups"
    work.mkdir(parents=True, exist_ok=True)
    mfile = work / f"manifest-{run}.json"
    mfile.write_text(json.dumps(m, indent=2) + "\n")
    mfile.chmod(0o644)                          # read by restic as root, and by the backend after a restore
    try:
        r, files = restic.backup_paths([f"{FILES_VOLUME}:/backup/files:ro", f"{mfile}:{MANIFEST_PATH}:ro"],
                                       ["/backup"], [*tags, "files"], timeout=FILES_TIMEOUT)
    finally:
        mfile.unlink(missing_ok=True)
    if r.rc != 0 or not files.get("snapshot_id"):
        restic.run(["forget", db["snapshot_id"]], timeout=STEP)
        raise Failure("files_failed", resticExit=r.rc)
    sample = m["sample"] or {}
    return {"snapshots": [db["snapshot_id"][:8], files["snapshot_id"][:8]],
            "dumpBytes": db.get("total_bytes_processed", relayed.bytes),
            "filesBytes": files.get("total_bytes_processed", 0),
            "addedBytes": db.get("data_added", 0) + files.get("data_added", 0),
            "backendImage": m["backendImage"], "sampleOwnerId": sample.get("ownerId"),
            "passages": sample.get("passages"), "filePieces": sample.get("filePieces")}


# ------------------------------------------------------------------ restore test

def restore_test(ctx: Context, *, poll_lock_wait: int = POLL_LOCK_WAIT) -> int:
    from .pipeline import single_instance           # pipeline imports the stages; keep this module light
    with file_lock(ctx.s.state_dir / "backup.lock") as ok:
        if not ok:
            ctx.journal.line("restore_test.busy", reason="another backup or restore test is running")
            return EXIT_BUSY
        deadline = time.monotonic() + poll_lock_wait
        while True:
            with single_instance(ctx.s) as free:
                if free:
                    return _restore_test(ctx)
            if time.monotonic() >= deadline:
                break
            time.sleep(30)
    ctx.journal.line("restore_test.failed", code="busy", reason="a pipeline run held the poll lock for an hour")
    ctx.alerts.send("restore_test.failed", "busy", note="a pipeline run held the poll lock for an hour")
    return EXIT_FAILED


def _restore_test(ctx: Context) -> int:
    started = time.monotonic()
    test = _run_id()
    fields: dict = {}
    failure: Failure | None = None
    try:
        cleanup(ctx.shell, None)                   # what an earlier, crashed test left
        values = _secrets(ctx)
        restic = Restic(ctx.restic_image, ctx.shell, ctx.s.ci_slice, values, f"rt-{test}")
        restic.unlock()
        newest = next(iter(complete_backups(restic.snapshots())), None)
        if not newest:
            raise Failure("no_backup")
        fields["backup"] = newest["run"]
        fields.update(_restore_and_check(ctx, restic, test, newest))
    except Exception as e:                         # noqa: BLE001 - every failure is a line and an alert
        failure = _as_failure(e)
    finally:
        left = _safe_cleanup(ctx.shell, test)      # pass or fail, whatever was raised
    fields["seconds"] = round(time.monotonic() - started)
    if failure:
        fields.update(failure.details)
        if left:
            fields["leftovers"] = left
        ctx.journal.line("restore_test.failed", test=test, code=failure.code, **fields)
        ctx.alerts.send("restore_test.failed", failure.code, test=test, **fields)
        return EXIT_FAILED
    if left:
        ctx.journal.line("restore_test.failed", test=test, code="cleanup_failed", leftovers=left, **fields)
        ctx.alerts.send("restore_test.failed", "cleanup_failed", test=test, leftovers=left, **fields)
        return EXIT_FAILED
    ctx.journal.line("restore_test.passed", test=test, **fields)
    return EXIT_OK


def _safe_cleanup(shell: Shell, test: str) -> list[str]:
    try:
        return cleanup(shell, test)
    except Exception as e:                         # noqa: BLE001
        return [f"cleanup:{type(e).__name__}"]


def _labels(test: str) -> list[str]:
    return ["--label", SCRATCH, "--label", f"{TEST_LABEL}={test}"]


def _hardened(ctx: Context, test: str) -> list[str]:
    return [*_labels(test), "--cgroup-parent", ctx.s.ci_slice, "--security-opt", "no-new-privileges"]


def _restore_and_check(ctx: Context, restic: Restic, test: str, newest: dict) -> dict:
    sh = ctx.shell
    name = f"gmshield-restore-{test}"
    pg, redis, backend = f"{name}-postgres", f"{name}-redis", f"{name}-backend"
    net, pg_vol, files_vol, ledger_vol = name, f"{name}-pg", f"{name}-files", f"{name}-ledger"

    m = restic.run(["dump", newest["files"], MANIFEST_PATH], timeout=STEP)
    try:
        man = json.loads(m.out) if m.rc == 0 else None
    except json.JSONDecodeError:
        man = None
    if not isinstance(man, dict):
        raise Failure("manifest_unreadable", exit=m.rc)
    image = next((ref for ref in (man.get("backendImageId"), man.get("backendImage"))
                  if ref and sh.run(["docker", "image", "inspect", ref], timeout=60).rc == 0), None)
    if not image:
        raise Failure("image_missing", backendImage=man.get("backendImage"))
    if sh.run(["docker", "volume", "inspect", LEDGER_VOLUME], timeout=60).rc != 0:
        raise Failure("ledger_missing")
    backend_env = read_env(ctx.s.secrets_dir / BACKEND_ENV)
    if not all(backend_env.get(k) for k in VAULT_KEYS):
        raise Failure("secrets_missing", settings=",".join(k for k in VAULT_KEYS if not backend_env.get(k)))

    _check(sh.run(["docker", "network", "create", "--internal", *_labels(test), net], timeout=60), "network_failed")
    for vol in (pg_vol, files_vol, ledger_vol):
        _check(sh.run(["docker", "volume", "create", *_labels(test), vol], timeout=60), "volume_failed")

    pg_password, redis_password = secrets.token_hex(24), secrets.token_hex(24)
    _check(sh.run(["docker", "run", "-d", "--name", pg, *_hardened(ctx, test), "--network", net,
                   "--network-alias", "postgres", "-e", "POSTGRES_USER=rpg", "-e", "POSTGRES_DB=rpg",
                   "-e", "POSTGRES_PASSWORD", "-v", f"{pg_vol}:/var/lib/postgresql", "--memory", "768m",
                   "--cpus", "1", ctx.s.images["postgres"]],
                  env={"POSTGRES_PASSWORD": secrets.token_hex(24)}, timeout=300), "postgres_failed")
    _check(sh.run(["docker", "run", "-d", "--name", redis, *_hardened(ctx, test), "--network", net,
                   "--network-alias", "redis", "-e", "REDIS_PASSWORD", "--memory", "256m", "--cpus", "0.5",
                   "--entrypoint", "sh", ctx.s.images["redis"], "-c",
                   'exec redis-server --save "" --appendonly no --requirepass "$REDIS_PASSWORD"'],
                  env={"REDIS_PASSWORD": redis_password}, timeout=300), "redis_failed")
    _wait(ctx, ["docker", "exec", pg, "pg_isready", "-h", "127.0.0.1", "-U", "rpg", "-d", "rpg"], "postgres")
    _wait(ctx, ["docker", "exec", redis, "sh", "-c", 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping'], "redis",
          expect="PONG")

    # The backend's role and database, as deploy/stack.sh creates them; the password on standard input only.
    sql = ("\\set ON_ERROR_STOP on\nSET log_statement = 'none';\n"
           f"CREATE ROLE gmshield_backend LOGIN PASSWORD '{pg_password}';\n"
           "CREATE DATABASE gmshield OWNER gmshield_backend;\n")
    _check(sh.run(["docker", "exec", "-i", "-u", "postgres", pg, "psql", "-X", "-q", "-U", "rpg", "-d", "rpg"],
                  input=sql.encode(), timeout=120), "postgres_failed")

    # The dump: restic dump -> this process -> psql. No file.
    cmd, env, dump_name = restic._base(labels=_labels(test))
    relayed = sh.relay([*cmd, restic.image, "dump", newest["db"], DB_PATH],
                       ["docker", "exec", "-i", "-u", "postgres", pg, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1",
                        "-v", "VERBOSITY=terse", "-U", "rpg", "-d", "gmshield"],
                       env=env, timeout=RESTORE_TIMEOUT, kill=["docker", "kill", dump_name])
    if not relayed.complete or relayed.consumer_rc != 0:
        raise Failure("database_restore_failed", resticExit=relayed.producer_rc, psqlExit=relayed.consumer_rc,
                      bytes=relayed.bytes)
    restored = {"dumpBytes": relayed.bytes}

    r = restic.run(["restore", newest["files"], "--target", "/restore"], mounts=[f"{files_vol}:/restore"],
                   caps=("CHOWN", "FOWNER", "DAC_OVERRIDE"), labels=_labels(test), timeout=RESTORE_TIMEOUT)
    if r.rc != 0:
        raise Failure("files_restore_failed", resticExit=r.rc)

    # A copy of the current ledger file (the deletion list stays outside the backups), with its folder's owner.
    _check(sh.run(["docker", "run", "--rm", *_hardened(ctx, test), "--network", "none", "--cap-drop", "ALL",
                   "--cap-add", "CHOWN", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
                   "-v", f"{LEDGER_VOLUME}:/from:ro", "-v", f"{ledger_vol}:/to", "--entrypoint", "sh",
                   restic.image, "-c",
                   'cp -a /from/. /to/ && chown "$(stat -c %u:%g /from)" /to && chmod "$(stat -c %a /from)" /to'],
                  timeout=600), "ledger_copy_failed")

    secret_env = {VAULT_KEYS[0]: backend_env[VAULT_KEYS[0]], VAULT_KEYS[1]: backend_env[VAULT_KEYS[1]],
                  "GMSHIELD_DB_PASSWORD": pg_password, "GMSHIELD_REDIS_PASSWORD": redis_password,
                  "GMSHIELD_FRONTEND_CREDENTIAL": secrets.token_hex(32),
                  "GMSHIELD_WORKER_CREDENTIAL": secrets.token_hex(32),
                  "GMSHIELD_GOOGLE_CLIENT_SECRET": secrets.token_hex(16)}
    if backend_env.get(VAULT_PREVIOUS_KEY):        # during a master key rotation: older data keys open under it
        secret_env[VAULT_PREVIOUS_KEY] = backend_env[VAULT_PREVIOUS_KEY]
    plain_env = {"GMSHIELD_DB_URL": "jdbc:postgresql://postgres:5432/gmshield", "GMSHIELD_DB_USER": "gmshield_backend",
                 "GMSHIELD_REDIS_HOST": "redis", "GMSHIELD_REDIS_USERNAME": "default", "GMSHIELD_REDIS_TLS": "false",
                 "GMSHIELD_GOOGLE_CLIENT_ID": "restore-check.invalid",
                 "GMSHIELD_PUBLIC_URL": "https://restore-check.invalid",
                 "GMSHIELD_FILES_DIR": "/var/lib/gmshield/restore/backup/files",
                 "GMSHIELD_LEDGER_DIR": "/var/lib/gmshield/ledger",
                 "GMSHIELD_RESTORE_CHECK": "/var/lib/gmshield/restore" + MANIFEST_PATH}
    cmd = ["docker", "run", "--name", backend, *_hardened(ctx, test), "--network", net, "--read-only",
           "--tmpfs", "/tmp", "--user", BACKEND_USER, "--cap-drop", "ALL", "--memory", "1536m", "--cpus", "2",  # NOSONAR(S5443) a private in-memory /tmp inside the throwaway container (read-only root), not a host directory
           "-v", f"{files_vol}:/var/lib/gmshield/restore", "-v", f"{ledger_vol}:/var/lib/gmshield/ledger"]
    for k, v in plain_env.items():
        cmd += ["-e", f"{k}={v}"]
    for k in secret_env:
        cmd += ["-e", k]
    run = sh.run([*cmd, image], env=secret_env, timeout=BACKEND_TIMEOUT)
    if run.rc == 124:                              # the client was killed: the log is the container's
        logs = sh.run(["docker", "logs", "--tail", "300", backend], timeout=60)
        _keep_backend_log(ctx, test, logs.out + logs.err.encode())
        sh.run(["docker", "kill", backend], timeout=60)
    verdict = check_line(run.out)
    fields = {**restored, "backendImage": image,
              **{k: verdict[k] for k in ("ownerId", "passages", "filePieces", "ledgerConfirmed", "replayMissing")
                 if k in verdict}}
    if run.rc != 0:
        if run.rc != 124:
            _keep_backend_log(ctx, test, run.out)
        code = verdict.get("code") or CHECK_CODES.get(run.rc, f"backend_exit_{run.rc}")
        extra = {k: verdict[k] for k in ("codes", "expectedPassages", "expectedFilePieces", "passageFailures",
                                         "pieceFailures", "firstFailedId", "replayMissingIds", "errorType",
                                         "errorTypes") if k in verdict}
        raise Failure(code, backendExit=run.rc, **fields, **extra)
    if verdict.get("event") != "restore_check.passed":
        raise Failure("no_verdict", backendExit=run.rc, **fields)
    return fields


def check_line(out: bytes) -> dict:
    """The backend's restore_check.passed or restore_check.failed line, as JSON; {} when none."""
    for line in reversed(out.decode("utf-8", "replace").splitlines()):
        if '"restore_check.' not in line:
            continue
        with contextlib.suppress(json.JSONDecodeError):
            m = json.loads(line)
            if isinstance(m, dict) and str(m.get("event", "")).startswith("restore_check."):
                return m
    return {}


def _keep_backend_log(ctx: Context, test: str, out: bytes) -> None:
    """The backend's last 300 lines (ids, counts and codes only, as all its lines), for the failure's diagnosis."""
    d = ctx.s.artifacts / "backups" / "restore-tests" / test
    with contextlib.suppress(OSError):
        d.mkdir(parents=True, exist_ok=True)
        lines = out.decode("utf-8", "replace").splitlines()[-300:]
        (d / "backend.log").write_text("\n".join(lines) + "\n")


def _check(r: Result, code: str) -> None:
    if r.rc != 0:
        raise Failure(code, exit=r.rc)


def _wait(ctx: Context, cmd: list[str], what: str, expect: str = "") -> None:
    deadline = time.monotonic() + ctx.s.limit("startup", 180)
    while time.monotonic() < deadline:
        r = ctx.shell.run(cmd, timeout=30)
        if r.rc == 0 and expect in r.text:
            return
        time.sleep(2)
    raise Failure(f"{what}_not_ready")


def cleanup(shell: Shell, test: str | None) -> list[str]:
    """Removes every container, network and volume of the test (`None`: of any restore test); answers what is left."""
    label = TEST_LABEL if test is None else f"{TEST_LABEL}={test}"
    kinds = (("ps", ["docker", "ps", "-aq", "--filter", f"label={label}"], ["docker", "rm", "-f", "-v"]),
             ("network", ["docker", "network", "ls", "-q", "--filter", f"label={label}"], ["docker", "network", "rm"]),
             ("volume", ["docker", "volume", "ls", "-q", "--filter", f"label={label}"],
              ["docker", "volume", "rm", "-f"]))
    for _, ls, rm in kinds:
        ids = shell.run(ls, timeout=60).text.split()
        if ids:
            shell.run([*rm, *ids], timeout=120)
    left = []
    for kind, ls, _ in kinds:
        n = len(shell.run(ls, timeout=60).text.split())
        if n:
            left.append(f"{kind}:{n}")
    return left


# ------------------------------------------------------------------ the backup password's replacement (F5 part B)
#
#   python3 -m gmshield_ci backup-password begin    # a new password: a key for it in every repository, then backup.env
#   python3 -m gmshield_ci backup-password finish   # once Dalton has stored it: the old keys removed
#
# restic keeps a list of keys per repository; each opens it. `begin` stages a new password (secrets/backup-password.new,
# mode 600), and for each repository (local; off-site when backup.env configures it) records the old password's key
# id, adds a key for the new password (`key add`, the password on standard input) and proves that it opens the
# repository. Only then are the old key ids written to state/backups/backup-password.json (ids, no value) and the new
# password put into backup.env (whole file, beside, flushed, renamed); the staged copy goes last. Every repository
# stays readable with the password backup.env holds at every moment, and a stopped `begin` is completed by running it
# again: it reuses the staged password and skips a repository the new password already opens. `finish` removes the
# recorded keys only, never the current one; run again, it skips what is gone. The old key stays until `finish` because
# the copy in Dalton's password manager is the way back to the off-site backups after a lost server: removed before he
# stored the new password, that copy would open nothing. Both hold backup.lock (no backup or restore test meanwhile),
# refuse root (backup.env would be closed to roberto), and never print, log or pass a password on a command line.

STAGED_PASSWORD = "backup-password.new"         # secrets folder: the new password until backup.env holds it
PASSWORD_STATE = "backup-password.json"         # state/backups: the old key ids between begin and finish
_HEX64 = re.compile(r"[0-9a-f]{64}")
READ_PASSWORD = "sed -n 's/^GMSHIELD_BACKUP_PASSWORD=//p' ~/gmshield-ci/secrets/backup.env"


def _say(ctx: Context, text: str) -> None:
    print(text, file=ctx.out, flush=True)


def write_whole(path: Path, text: str) -> None:
    """The file written whole beside itself (mode 600), flushed to the disk, then renamed over the original."""
    tmp = path.with_name(path.name + ".writing")
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()                            # what a killed run left: never in use
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _with_password(text: str, password: str) -> str:
    """backup.env's text with the password line replaced (a repeated line dropped); every other line kept."""
    out, seen = [], False
    for line in text.splitlines():
        if line.split("=", 1)[0].strip() == PASSWORD and "=" in line and not line.lstrip().startswith("#"):
            if not seen:
                out.append(f"{PASSWORD}={password}")
                seen = True
            continue
        out.append(line)
    if not seen:
        raise Failure("secrets_missing", settings=PASSWORD)
    return "\n".join(out) + "\n"


def _repositories(ctx: Context, values: dict[str, str]) -> list[tuple[str, bool]]:
    if offsite_configured(values):
        return [("local", False), ("offsite", True)]
    _say(ctx, "    off-site: not configured in backup.env, skipped")
    return [("local", False)]


def _opens(restic: Restic, offsite: bool) -> int:
    """restic's exit for `cat config`: 0 opens, 12 wrong password, 10 no repository, anything else unreachable."""
    return restic.run(["cat", "config"], offsite=offsite, timeout=STEP).rc


def _keys(restic: Restic, offsite: bool, name: str) -> list[dict]:
    r = restic.run(["key", "list", "--json"], offsite=offsite, timeout=STEP)
    try:
        keys = json.loads(r.out) if r.rc == 0 else None
    except json.JSONDecodeError:
        keys = None
    if not isinstance(keys, list) or not all(isinstance(k, dict) and k.get("id") for k in keys):
        raise Failure("keys_unreadable", repository=name, exit=r.rc)
    return keys


def _unreadable(name: str, rc: int) -> Failure:
    if rc == 12:
        return Failure("password_refused", repository=name)
    return Failure("repository_unreadable", repository=name, exit=rc)


def _read_state(path: Path) -> dict | None:
    try:
        state = json.loads(path.read_text())
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError):
        raise Failure("state_unreadable") from None
    if not isinstance(state, dict) or not isinstance(state.get("oldKeys"), dict):
        raise Failure("state_unreadable")
    return state


def _password_command(ctx: Context, step: str, work) -> int:
    if os.geteuid() == 0:
        _say(ctx, "FAILED: run as roberto, not as root (no sudo): backup.env would be closed to the backups; "
                  "nothing was changed")
        return EXIT_FAILED
    with file_lock(ctx.s.state_dir / "backup.lock") as ok:
        if not ok:
            ctx.journal.line("backup_password.busy", step=step, reason="a backup or restore test is running")
            _say(ctx, "FAILED: a backup or restore test is running, try later; nothing was changed")
            return EXIT_BUSY
        try:
            return work(ctx)
        except Exception as e:                  # noqa: BLE001 - a line and a message, never a traceback with values
            f = _as_failure(e)
            ctx.journal.line("backup_password.failed", step=step, code=f.code, **f.details)
            where = f" (repository: {f.details['repository']})" if "repository" in f.details else ""
            if "note" in f.details:
                _say(ctx, f"FAILED: {f.code}: {f.details['note']}; nothing was changed.")
            else:
                _say(ctx, f"FAILED: {f.code}{where}. backup.env still holds a password that opens every repository. "
                          f"Once the cause is fixed, run `backup-password {step}` again: it goes on where it stopped.")
            return EXIT_FAILED


def password_begin(ctx: Context) -> int:
    return _password_command(ctx, "begin", _begin)


def password_finish(ctx: Context) -> int:
    return _password_command(ctx, "finish", _finish)


def _begin(ctx: Context) -> int:
    env_path = ctx.s.secrets_dir / BACKUP_ENV
    staged = ctx.s.secrets_dir / STAGED_PASSWORD
    state_path = ctx.s.state_dir / "backups" / PASSWORD_STATE
    values = _secrets(ctx)
    current = values[PASSWORD]
    state = _read_state(state_path)
    new = staged.read_text().strip() if staged.exists() else ""
    if new and not _HEX64.fullmatch(new):
        raise Failure("staged_password_invalid")
    if not new and state:
        _say(ctx, "Already begun: backup.env holds the new password and the old keys wait for `finish`.")
        _say(ctx, f"Store the new password (read it with: {READ_PASSWORD}), then run `backup-password finish`.")
        return EXIT_OK
    if new and new == current:                  # stopped after the swap, before the staged copy was removed
        if not state:
            raise Failure("state_missing")
        staged.unlink()
        return _begun(ctx, state)
    if not new:
        new = secrets.token_hex(32)
        write_whole(staged, new + "\n")
        _say(ctx, f"    a new password staged in {staged} (mode 600)")
    else:
        _say(ctx, "    the new password staged by an earlier begin is used again")
    run = _run_id()
    old = Restic(ctx.restic_image, ctx.shell, ctx.s.ci_slice, values, f"pw-{run}")
    fresh = old.with_password(new)
    recorded: dict[str, list[str]] = {}
    for name, offsite in _repositories(ctx, values):
        rc = _opens(old, offsite)
        if rc == 10:
            _say(ctx, f"    {name}: no repository yet; the next backup creates it with the new password")
            recorded[name] = []
            continue
        if rc != 0:
            raise _unreadable(name, rc)
        recorded[name] = [k["id"] for k in _keys(old, offsite, name) if k.get("current")]
        rc = _opens(fresh, offsite)
        if rc == 0:
            _say(ctx, f"    {name}: the new password opens it already (an earlier begin added its key)")
            continue
        if rc != 12:
            raise _unreadable(name, rc)
        old.run(["unlock", "--remove-all"], offsite=offsite, timeout=STEP)   # we hold backup.lock: locks are stale
        r = old.run(["key", "add", "--new-password-file", "/dev/stdin"], offsite=offsite, timeout=STEP,
                    input=(new + "\n").encode())
        if r.rc != 0:
            raise Failure("key_add_failed", repository=name, exit=r.rc)
        rc = _opens(fresh, offsite)
        if rc != 0:
            raise Failure("new_key_unproven", repository=name, exit=rc)
        _say(ctx, f"    {name}: a key for the new password added, and it opens the repository")
    state = {"version": 1, "began": now_iso(), "run": run, "oldKeys": recorded}
    write_whole(state_path, json.dumps(state, indent=2) + "\n")
    write_whole(env_path, _with_password(env_path.read_text(), new))
    staged.unlink()
    return _begun(ctx, state)


def _begun(ctx: Context, state: dict) -> int:
    old_keys = state["oldKeys"]
    ctx.journal.line("backup_password.begun", run=state.get("run"),
                     oldKeys={n: [i[:8] for i in ids] for n, ids in old_keys.items()})
    _say(ctx, "DONE: backup.env holds the new password; every repository opens with it, and with the old one until "
              "`finish`. Nothing secret was printed.")
    _say(ctx, "NEXT:")
    _say(ctx, f"    1. In your own SSH session, read the new password: {READ_PASSWORD}")
    _say(ctx, "       Then clear the terminal.")
    _say(ctx, "       Store it in the password manager in place of the old one (INFRASTRUCTURE.md, \"Key copy\").")
    _say(ctx, "    2. Then: (cd ~/gmshield-ci/runner && python3 -m gmshield_ci backup-password finish)")
    return EXIT_OK


def _finish(ctx: Context) -> int:
    staged = ctx.s.secrets_dir / STAGED_PASSWORD
    state_path = ctx.s.state_dir / "backups" / PASSWORD_STATE
    if staged.exists():
        raise Failure("begin_unfinished", note="run `backup-password begin` again first")
    state = _read_state(state_path)
    if not state:
        raise Failure("not_begun", note="run `backup-password begin` first")
    values = _secrets(ctx)
    restic = Restic(ctx.restic_image, ctx.shell, ctx.s.ci_slice, values, f"pw-{_run_id()}")
    if state["oldKeys"].get("offsite") and not offsite_configured(values):
        # Skipping it would leave the old password opening R2 with no record left of its key.
        raise Failure("offsite_not_configured", note="the off-site repository still holds the old key; put the "
                      "off-site settings back in backup.env, then run `backup-password finish` again")
    left: dict[str, int] = {}
    others: dict[str, list[str]] = {}
    for name, ids in state["oldKeys"].items():
        offsite = name == "offsite"
        if not ids:
            _say(ctx, f"    {name}: no old key to remove")
            continue
        rc = _opens(restic, offsite)
        if rc != 0:
            raise _unreadable(name, rc)
        keys = _keys(restic, offsite, name)
        if any(k.get("current") and k["id"] in ids for k in keys):
            raise Failure("current_key_recorded", repository=name)      # never the key backup.env opens it with
        present = {k["id"] for k in keys}
        restic.run(["unlock", "--remove-all"], offsite=offsite, timeout=STEP)
        for key_id in ids:
            if key_id in present:
                r = restic.run(["key", "remove", key_id], offsite=offsite, timeout=STEP)
                if r.rc != 0:
                    raise Failure("key_remove_failed", repository=name, exit=r.rc)
        keys = _keys(restic, offsite, name)
        if any(k["id"] in ids for k in keys):
            raise Failure("key_remove_failed", repository=name)
        rc = _opens(restic, offsite)
        if rc != 0:
            raise _unreadable(name, rc)
        left[name] = len(keys)
        _say(ctx, f"    {name}: the old key removed; {len(keys)} key(s) left, and backup.env's password opens it")
        extra = [k["id"][:8] for k in keys if not k.get("current")]
        if extra:
            others[name] = extra
            _say(ctx, f"    {name}: {len(extra)} other key(s) besides the current one: {', '.join(extra)}. "
                      "Remove it by hand if you do not know it.")
    state_path.unlink()
    ctx.journal.line("backup_password.finished", keysLeft=left, **({"otherKeys": others} if others else {}))
    _say(ctx, "DONE: the recorded old keys are removed: the old backup password opens no repository any more"
              + (" (other keys remain, see above)" if others else "") + ". The next backup and restore test use "
              "the new one.")
    return EXIT_OK
