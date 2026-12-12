"""Pipeline stages. Each returns (outcome, metrics, files, detail); outcome is ok | error | skipped."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import tarfile
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from secrets import token_hex   # not `import secrets`: secrets() is the Gitleaks stage below
from typing import TYPE_CHECKING

from . import config, gates
from .config import NFR1_ID, RUNNER_DIR, SECRET_FILES, container_args, keep_out_regex, volume_name
from .dockerops import UID, capture, capture_to, container_healthy, container_logs, inspect, sh

if TYPE_CHECKING:  # pragma: no cover
    from .pipeline import Run

GIT_SAFE = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}


@dataclass
class Record:
    key: str
    title: str
    gate: str | None
    outcome: str = "ok"
    status: str = "pending"          # passed | failed | skipped
    threshold: str = "-"
    reasons: list[str] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    files: list[str] = field(default_factory=list)
    detail: str = ""
    seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)   # shown in every report; never change the status


def execute(run: "Run", key: str, title: str, gate: str | list[str] | None, fn, *args) -> list[Record]:
    """Time a stage, never let it crash the pipeline, and judge it against its gate(s)."""
    run.log(f"stage start: {title}")
    t0 = time.monotonic()
    try:
        outcome, metrics, files, detail = fn(run, *args)
    except Exception as e:  # a crashed stage is an error, judged fail-closed
        outcome, metrics, files, detail = "error", {"error": f"{type(e).__name__}: {e}"}, [], f"crashed: {e}"
    seconds = round(time.monotonic() - t0, 1)
    recs = []
    for g in (gate if isinstance(gate, list) else [gate]):
        r = Record(key if not isinstance(gate, list) else f"{key}:{g}",
                   title if not isinstance(gate, list) else run.titles.get(g, title), g,
                   outcome=outcome, metrics=metrics, files=files,
                   detail=metrics.get("details", {}).get(g, detail), seconds=seconds,
                   warnings=list(metrics.get("warnings") or []))
        if g:
            r.status, r.threshold, r.reasons = gates.judge(g, outcome, metrics, run.s.gates)
        else:
            r.status = {"ok": "passed", "skipped": "skipped"}.get(outcome, "failed")
            if outcome == "error":
                r.reasons = [metrics.get("error", detail or "error")]
        run.log(f"stage end: {r.title}: {r.status} ({seconds}s) {'; '.join(r.reasons)}")
        for w in r.warnings:
            run.log(f"stage warning: {r.title}: {w}")
        recs.append(r)
    with run.lock:
        run.records.extend(recs)
    return recs


def _skip(why: str):
    return "skipped", {}, [], why


def _error(why: str, files=()):
    return "error", {"error": why}, list(files), why


# ------------------------------------------------------------------ source stages

def secrets(run: "Run"):
    out = run.dir / "gitleaks.json"
    rc = run.docker.run(
        "gitleaks", run.s.images["gitleaks"],
        ["git", "/repo", "--log-opts", run.log_opts, "-f", "json", "-r", "/out/gitleaks.json",
         "--exit-code", "0", "--redact", "--no-banner", "-l", "warn", "--max-target-megabytes", "10",
         "-i", "/src"],
        log=run.dir / "gitleaks.log", timeout=run.s.limit("gitleaks", 600),
        mounts=[(run.mirror, "/repo", "ro"), (run.src, "/src", "ro"), (run.dir, "/out", "rw")],
        env=GIT_SAFE, network="none")
    if rc != 0 or not out.exists():
        return _error(f"gitleaks exit {rc}", ["gitleaks.log"])
    m = gates.parse_gitleaks(out)
    scope = {run.sha: "full history", f"{run.sha}^!": "this commit"}.get(
        run.log_opts, f"{len(run.push)} pushed commit(s)")
    m["scope"] = scope
    return "ok", m, ["gitleaks.json", "gitleaks.log"], f"{m['findings']} finding(s), {scope}"


CONTAINER_HOME = "/home/ci"


def private_home(run: "Run", tool: str) -> tuple[Path, str, str]:
    """A per-run, owner-only home folder for a tool container (instead of a shared /tmp)."""
    d = run.work / "home" / tool
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d, CONTAINER_HOME, "rw"


def sast(run: "Run"):
    args = ["semgrep", "scan"]
    for rs in run.s.semgrep_rulesets:
        args += ["--config", rs]
    args += ["--metrics=off", "--disable-version-check", "--json-output=/out/semgrep.json",
             "--sarif-output=/out/semgrep.sarif", "--timeout=30", "--jobs=2", "--max-memory=1500", "/src"]
    rc = run.docker.run("semgrep", run.s.images["semgrep"], args, log=run.dir / "semgrep.log",
                        timeout=run.s.limit("semgrep", 1200),
                        mounts=[(run.src, "/src", "ro"), (run.dir, "/out", "rw"), private_home(run, "semgrep")],
                        env={"HOME": CONTAINER_HOME, "SEMGREP_SEND_METRICS": "off"}, workdir="/src")
    out = run.dir / "semgrep.json"
    if rc not in (0, 1) or not out.exists():
        return _error(f"semgrep exit {rc}", ["semgrep.log"])
    m = gates.parse_semgrep(out)
    warned = f"; WARNING: {m['unscanned_files']} file(s) not fully scanned" if m["warnings"] else ""
    return "ok", m, ["semgrep.json", "semgrep.sarif", "semgrep.log"], \
        f"high {m['high']}, medium {m['medium']}, low {m['low']}{warned}"


def _trivy(run: "Run", name: str, args: list[str], extra_mounts=()) -> int:
    run.s.cache.joinpath("trivy").mkdir(parents=True, exist_ok=True)
    return run.docker.run(
        name, run.s.images["trivy"],
        [args[0], "--cache-dir", "/cache", "--skip-version-check", "--no-progress", "--timeout", "15m", *args[1:]],
        log=run.dir / "trivy.log", timeout=run.s.limit("trivy", 1200),
        mounts=[(run.dir, "/out", "rw"), (run.s.cache / "trivy", "/cache", "rw"), private_home(run, "trivy"),
                *extra_mounts],
        env={"HOME": CONTAINER_HOME}, workdir="/src" if args[0] == "fs" else None)


def sca_iac(run: "Run"):
    src = [(run.src, "/src", "ro")]
    rc = _trivy(run, "trivy-fs", ["fs", "--scanners", "vuln,misconfig", "--format", "json",
                                  "--output", "/out/trivy-fs.json", "/src"], src)
    out = run.dir / "trivy-fs.json"
    if rc != 0 or not out.exists():
        return _error(f"trivy fs exit {rc}", ["trivy.log"])
    _trivy(run, "trivy-sbom", ["fs", "--scanners", "vuln", "--format", "cyclonedx",
                               "--output", "/out/sbom-source.cdx.json", "/src"], src)
    m = gates.parse_trivy(out)
    files = ["trivy-fs.json", "trivy.log"] + (["sbom-source.cdx.json"] if (run.dir / "sbom-source.cdx.json").exists() else [])
    m["details"] = {
        "sca": (f"dependency vulns C{m['vuln']['CRITICAL']}/H{m['vuln']['HIGH']} "
                f"(fixable C{m['vuln_fixable']['CRITICAL']}/H{m['vuln_fixable']['HIGH']})"),
        "iac": f"misconfigurations C{m['misconfig']['CRITICAL']}/H{m['misconfig']['HIGH']}",
    }
    return "ok", m, files, "; ".join(m["details"].values())


def _buildx(run: "Run", log: Path, *args: str, timeout: int) -> int:
    """`docker buildx build` of the contract's Dockerfile inside the CI slice."""
    c = run.contract
    return sh(["docker", "buildx", "build", "--progress=plain", "--cgroup-parent", run.s.ci_slice,
               "-f", str(run.src / c.context / c.dockerfile), "--build-arg", f"GIT_SHA={run.sha}",
               *args, str(run.src / c.context)], log, timeout)


def unit_tests(run: "Run"):
    c = run.contract
    if not c.has_dockerfile:
        return _skip("no Dockerfile yet")
    if c.test_target.lower() not in c.dockerfile_stages:
        return _skip(f"Dockerfile has no '{c.test_target}' stage")
    log = run.dir / "unit-tests.log"
    rc = _buildx(run, log, "--target", c.test_target, timeout=run.s.limit("unit_tests", 1800))
    if rc == 124:
        return _error("unit tests timed out", ["unit-tests.log"])
    files = ["unit-tests.log"]
    if "test-reports" in c.dockerfile_stages:
        _buildx(run, log, "--target", "test-reports", "--output", f"type=local,dest={run.dir / 'unit-tests'}",
                timeout=600)
        files.append("unit-tests/")
    return "ok", {"exit_code": rc}, files, "passed" if rc == 0 else f"failed (exit {rc})"


# ------------------------------------------------------------------ image

def image(run: "Run"):
    c = run.contract
    if not c.has_dockerfile:
        return _skip("no Dockerfile yet")
    log = run.dir / "image-build.log"
    rc = _buildx(run, log, "-t", run.local_image, "--load",
                 "--label", f"org.opencontainers.image.revision={run.sha}",
                 "--label", f"org.opencontainers.image.source={run.repo.url}",
                 timeout=run.s.limit("build", 1800))
    if rc != 0:
        return "ok", {"build_exit": rc, **_empty_trivy()}, ["image-build.log"], f"build failed (exit {rc})"
    run.image_built = True
    tar = run.work / "image.tar"
    if sh(["docker", "save", "-o", str(tar), run.local_image], log, 900) != 0:
        return _error("docker save failed", ["image-build.log"])
    try:
        mounts = [(run.work, "/in", "ro")]
        rc = _trivy(run, "trivy-image", ["image", "--input", "/in/image.tar", "--scanners", "vuln",
                                         "--format", "json", "--output", "/out/trivy-image.json"], mounts)
        out = run.dir / "trivy-image.json"
        if rc != 0 or not out.exists():
            return _error(f"trivy image exit {rc}", ["image-build.log", "trivy.log"])
        _trivy(run, "trivy-image-sbom", ["image", "--input", "/in/image.tar", "--format", "cyclonedx",
                                         "--output", "/out/sbom-image.cdx.json"], mounts)
    finally:
        tar.unlink(missing_ok=True)
    m = {"build_exit": 0, **gates.parse_trivy(out),
         "image": run.local_image, "size": inspect(run.local_image, "{{.Size}}")}
    files = ["image-build.log", "trivy-image.json"] + (["sbom-image.cdx.json"] if (run.dir / "sbom-image.cdx.json").exists() else [])
    return "ok", m, files, f"vulns C{m['vuln']['CRITICAL']}/H{m['vuln']['HIGH']} (fixable C{m['vuln_fixable']['CRITICAL']}/H{m['vuln_fixable']['HIGH']})"


def _empty_trivy() -> dict:
    zero = {s: 0 for s in gates.SEVERITIES}
    return {"vuln": dict(zero), "vuln_fixable": dict(zero), "misconfig": dict(zero), "top": []}


# ------------------------------------------------------------------ DAST

# Every container of the ZAP image runs without its HEALTHCHECK. The image's check curls ZAP's default port, but
# the scan scripts start ZAP on a random port, so the check always fails. roberto-server's ai-healthcheck timer
# (every 5 min) restarts every unhealthy container, and a restarted scan begins again from zero. A scan longer
# than about 5 minutes then never ends: from 2026-12-04 the backend's DAST ran until the 30-minute limit.
ZAP_NO_HEALTHCHECK = ["--no-healthcheck"]


# One attempt of a readiness probe may take this long (curl -m), then the next attempt follows. Without it, an
# attempt the app accepted but never answered held the probe until its container's limit: on 2026-12-10 the
# backend's first HTTPS request, arriving as its listener opened, lost its thread ("Zip file closed" at start), and
# two worker runs failed "not healthy within 180s" with a backend that had started. The monitor's probe has the same.
PROBE_ATTEMPT_SECONDS = 10


def _probe(run: "Run", network: str, url: str, log: Path, ca_cert: Path | None = None) -> bool:
    """Wait for the app from inside its Docker network (works for internal networks too).

    With `ca_cert` (HTTPS), only that CA certificate is mounted and curl verifies the app against it. Each attempt
    ends after PROBE_ATTEMPT_SECONDS, answered or not.
    """
    tries = max(1, run.s.limit("startup", 180) // 3)
    cacert = "--cacert /certs/ca.crt " if ca_cert else ""
    rc = run.docker.run("probe", run.s.images["zap"],
                        ["sh", "-c", f"for i in $(seq 1 {tries}); do curl -fsS -m {PROBE_ATTEMPT_SECONDS} {cacert}"
                                     f"-o /dev/null '{url}' && exit 0; sleep 3; done; exit 1"],
                        log=log, timeout=run.s.limit("startup", 180) + 60, network=network, user=None,
                        entrypoint="", mounts=[(ca_cert, "/certs/ca.crt", "ro")] if ca_cert else [],
                        extra=ZAP_NO_HEALTHCHECK)
    return rc == 0


def _zap_ignore(run: "Run") -> set[str]:
    f = run.src / ".gmshield" / "zap-ignore.txt"
    if not f.is_file():
        return set()
    return {l.split("#")[0].strip() for l in f.read_text().splitlines() if l.split("#")[0].strip()}


# ------------------------------------------------------------------ DAST signed in (Story 10.8 part B)

SIGN_IN_HOOK = RUNNER_DIR / "gmshield_ci" / "zap_hooks" / "sign_in.py"
SIGN_IN_HOOK_TARGET = "/zap/hooks/sign_in.py"
SIGN_IN_MARKER = "GMshield sign-in hook: session rule added"     # printed by the hook into zap.log
SIGN_IN_COUNTED = re.compile(r"GMshield sign-in hook: (\d+) signed-in answers")   # the hook's count before shutdown
SESSION_HEADER = "X-Session-Token"                               # the backend's session header
STAND_IN_CODE = "stand-in.dast.dast-scan@example.test"           # the Google stand-in's identity of the scan's account
STAND_IN_USERNAME = "dast_scan"
SIGN_IN_START = "/api/v1/sign-in/google"
SIGN_IN_CALLBACK = "/api/v1/sign-in/google/callback"
SIGN_IN_COMPLETE = "/api/v1/sign-in/complete"
_HEADER_VALUE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?")
_STATUS_LINE = re.compile(r"^HTTP/\S+\s+(\d{3})", re.MULTILINE)


@dataclass(frozen=True)
class ScanSession:
    """The session the active scan sends: one header, on every URL that `url` (a Java regex) matches."""
    header: str
    value: str = field(repr=False)   # the session token or the contract's header value: never printed
    url: str = ".*"


def _private_file(path: Path, text: str) -> Path:
    """Write a file only its owner may read (it may hold a credential or a session)."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(text)
    return path


def _staging_http(run: "Run", net: str, name: str, url: str, work: Path, log: Path, *, headers: Path | None = None,
                  ca: Path | None = None, body: dict | None = None) -> tuple[int, dict | None]:
    """One request from inside the run's network, with the ZAP image's curl; redirects are not followed.

    Returns (status, the answer when it is a JSON object); status 0 when nothing answered. The request headers come
    from a file in `work` (curl -H @file) and a body is a file there too, so no credential, session or attempt
    token reaches a command line or a log; the answer stays in `work` (owner-only), never in the artifacts.
    """
    out, head = work / f"{name}.json", work / f"{name}.headers"
    for f in (out, head):
        f.unlink(missing_ok=True)
    args = ["curl", "-sS", "--max-time", "60", "-o", f"/work/{out.name}", "-D", f"/work/{head.name}"]
    mounts: list = [(work, "/work", "rw")]
    if ca is not None:
        args += ["--cacert", "/certs/ca.crt"]
        mounts.append((ca, "/certs/ca.crt", "ro"))
    if headers is not None:
        args += ["-H", f"@/work/{headers.name}"]
    if body is not None:
        req = _private_file(work / f"{name}-request.json", json.dumps(body))
        args += ["-X", "POST", "-H", "Content-Type: application/json", "--data-binary", f"@/work/{req.name}"]
    rc = run.docker.run(name, run.s.images["zap"], [*args, url], log=log, timeout=120, network=net,
                        entrypoint="", mounts=mounts, extra=ZAP_NO_HEALTHCHECK)
    statuses = _STATUS_LINE.findall(head.read_text(encoding="latin-1")) if head.is_file() else []
    status = int(statuses[-1]) if rc == 0 and statuses else 0
    try:
        answer = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None
    except (ValueError, UnicodeDecodeError):
        answer = None
    return status, answer if isinstance(answer, dict) else None


def _auth_line(c) -> str:
    """The [dast].auth_header line for a curl header file, "" without one."""
    return f"{c.dast_auth_name}: {c.dast_auth_value}\n" if c.dast_auth_name else ""


def _sign_in_work(run: "Run") -> tuple[Path, Path]:
    """The owner-only folder of the sign-in's requests and answers, and its file of the [dast].auth_header line."""
    work = run.work / "dast-sign-in"
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    work.chmod(0o700)
    return work, _private_file(work / "auth-header", _auth_line(run.contract))


def _answered(status: int, answer: dict | None = None) -> str:
    """How a call went, with the answer's error code when it has one (never a token: codes are fixed words)."""
    code = _word(answer.get("code")) if isinstance(answer, dict) else None
    return (f"answered {status}" if status else "did not answer") + (f" ({code})" if code else "")


_WORD = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _word(v) -> str | None:
    return v if isinstance(v, str) and _WORD.fullmatch(v) else None


def sign_in(run: "Run", net: str, base: str, ca: Path | None, log: Path) -> tuple[ScanSession | None, str]:
    """[dast.sign_in]: the session the active scan sends, or (None, why not); `why` never holds a token.

    "header": the contract's fixed header (the frontend's stand-in session). "google-stand-in": a new account signed
    in through the backend's test-mode Google stand-in, as quality/sm1/runner.py does, each call with the
    [dast].auth_header; its session token is sent as X-Session-Token.
    """
    si = run.contract.dast_sign_in
    url = keep_out_regex(si.keep_out)
    if si.kind == "header":
        return ScanSession(si.header_name, si.header_value, url), ""
    work, auth = _sign_in_work(run)
    status, started = _staging_http(run, net, "sign-in-start", base + SIGN_IN_START, work, log, headers=auth, ca=ca,
                                    body={})
    if status != 200 or started is None:
        return None, f"POST {SIGN_IN_START} {_answered(status, started)}"
    attempt = started.get("attemptToken")
    query = urllib.parse.parse_qs(urllib.parse.urlparse(str(started.get("authorizationUrl") or "")).query)
    state = (query.get("state") or [""])[0]
    if not isinstance(attempt, str) or not attempt or not state:
        return None, f"POST {SIGN_IN_START} gave no attempt or state"
    status, outcome = _staging_http(run, net, "sign-in-callback", base + SIGN_IN_CALLBACK, work, log, headers=auth,
                                    ca=ca, body={"attemptToken": attempt, "state": state, "code": STAND_IN_CODE})
    if status != 200 or outcome is None:
        return None, f"POST {SIGN_IN_CALLBACK} {_answered(status, outcome)}"
    if outcome.get("outcome") == "signed_in":
        grant = outcome.get("session")
    else:
        status, grant = _staging_http(run, net, "sign-in-complete", base + SIGN_IN_COMPLETE, work, log, headers=auth,
                                      ca=ca, body={"attemptToken": attempt, "termsAccepted": True,
                                                   "username": STAND_IN_USERNAME, "language": "pt-BR"})
        if status != 200 or grant is None:
            said = _word(outcome.get("outcome")) or "none"
            return None, f"POST {SIGN_IN_COMPLETE} {_answered(status, grant)}, after the callback's outcome {said!r}"
    token = grant.get("sessionToken") if isinstance(grant, dict) else None
    if not isinstance(token, str) or not _HEADER_VALUE.fullmatch(token):
        return None, "the sign-in gave no session token"
    return ScanSession(SESSION_HEADER, token, url), ""


def session_check(run: "Run", net: str, base: str, ca: Path | None, sess: ScanSession, log: Path, name: str) -> int:
    """GET [dast.sign_in].check_path with the session (and the [dast].auth_header): its status, 0 for no answer."""
    work, _ = _sign_in_work(run)
    c = run.contract
    headers = _private_file(work / f"{name}-header", _auth_line(c) + f"{sess.header}: {sess.value}\n")
    try:
        status, _ = _staging_http(run, net, name, base + c.dast_sign_in.check_path, work, log, headers=headers, ca=ca)
    finally:
        headers.unlink(missing_ok=True)
    return status


def signed_out_check(run: "Run", net: str, base: str, ca: Path | None, log: Path) -> int:
    """GET [dast.sign_in].check_path with only the [dast].auth_header: its status, which must not be 200."""
    work, auth = _sign_in_work(run)
    status, _ = _staging_http(run, net, "check-signed-out", base + run.contract.dast_sign_in.check_path, work, log,
                              headers=auth, ca=ca)
    return status


def _zap(run: "Run", network: str, base: str, outdir: Path, active: bool, session: ScanSession | None = None,
         send_auth: bool = True):
    # An https base (health_scheme = "https", the backend since L9 part B) needs no certificate here: ZAP does not
    # verify the target's leaf (checked on 2026-12-07 with ZAP 2.17.0: a TLS 1.3 leaf of a private authority scanned
    # without its ca.crt). The health probe before the scan is what verifies the leaf against the authority.
    c, lim = run.contract, run.s.limits
    session = session if active else None      # never a signed-in production scan
    outdir.mkdir(parents=True, exist_ok=True)
    spider = str(lim.get("zap_spider_minutes", 2))
    if active and c.openapi:
        script, extra = "zap-api-scan.py", ["-t", base + c.openapi, "-f", "openapi"]
    elif active:
        script, extra = "zap-full-scan.py", ["-t", base + c.dast_path, "-m", spider]
    else:
        script, extra = "zap-baseline.py", ["-t", base + c.dast_path, "-m", spider]
    zopts = "-silent"
    if active:
        zopts += f" -config scanner.maxScanDurationInMins={lim.get('zap_active_minutes', 10)} -config scanner.threadPerHost=2"
    # [dast].auth_header: ZAP adds it to every request; the value reaches the container through the
    # docker CLI's environment, never a command line, a log or the summary.
    auth = {"env": {"ZAP_AUTH_HEADER": c.dast_auth_name},
            "secret_env": {"ZAP_AUTH_HEADER_VALUE": c.dast_auth_value}} if c.dast_auth_name and send_auth else {}
    mounts: list = [(outdir, "/zap/wrk", "rw")]
    hook: list[str] = []
    if session is not None:
        # [dast.sign_in]: the hook adds the session to every request but the kept-out paths; its value, like the
        # auth header's, reaches the container through the docker CLI's environment only.
        auth = {"env": {**auth.get("env", {}), "GMSHIELD_SIGN_IN_HEADER": session.header,
                        "GMSHIELD_SIGN_IN_URL": session.url},
                "secret_env": {**auth.get("secret_env", {}), "GMSHIELD_SIGN_IN_VALUE": session.value}}
        mounts.append((SIGN_IN_HOOK, SIGN_IN_HOOK_TARGET, "ro"))
        hook = [f"--hook={SIGN_IN_HOOK_TARGET}"]
    rc = run.docker.run("zap", run.s.images["zap"],
                        [script, *extra, "-I", "-T", "10", "-J", "zap.json", "-r", "zap.html", "-w", "zap.md",
                         "-x", "zap.xml", "-z", zopts, *hook],
                        log=outdir / "zap.log",
                        timeout=run.s.limit("zap_active" if active else "zap_passive", 1800),
                        mounts=mounts, network=network, user=None,
                        extra=ZAP_NO_HEALTHCHECK, **auth)
    rel = outdir.name
    files = [f"{rel}/{f}" for f in ("zap.html", "zap.json", "zap.md", "zap.xml", "zap.log") if (outdir / f).exists()]
    if rc in (3, 124) or not (outdir / "zap.json").exists():
        return _error(f"ZAP {script} exit {rc}", files)
    if session is not None:
        zap_log = _read_log(outdir / "zap.log")
        if SIGN_IN_MARKER not in zap_log:
            return _error("the scan ran without its session: the sign-in hook did not add its rule", files)
        counts = SIGN_IN_COUNTED.findall(zap_log)
        if not counts or int(counts[-1]) == 0:
            return _error("the scan sent no signed-in request that was answered", files)
    m = gates.parse_zap(outdir / "zap.json", _zap_ignore(run))
    m["scan"] = script.removesuffix(".py")
    return "ok", m, files, f"{m['scan']}: high {m['high']}, medium {m['medium']}, low {m['low']}"


def _read_log(log: Path) -> str:
    try:
        return log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ------------------------------------------------------------------ throwaway services and staging

# Fixed test-mode credentials: they must match GMshield-backend's application-test-mode.yaml.
SERVICE_SPECS = {
    "postgres": {"env": {"POSTGRES_DB": "gmshield", "POSTGRES_USER": "gmshield",
                         "POSTGRES_PASSWORD": "gmshield-test-mode"},
                 "args": [], "tmpfs": "/var/lib/postgresql",
                 # over TCP: the image's temporary init server listens on the socket only
                 "ready": ["pg_isready", "-h", "127.0.0.1", "-U", "gmshield", "-d", "gmshield"], "expect": ""},
    # rdbcompression off: the NFR-1 gate searches an RDB, where LZF would split a plain value.
    "redis": {"env": {}, "args": ["redis-server", "--save", "", "--appendonly", "no", "--rdbcompression", "no"],
              "tmpfs": "/data",
              "ready": ["redis-cli", "ping"], "expect": "PONG"},
}


def _cname(run: "Run", name: str) -> str:
    return f"gmshield-ci-{run.id}-{name}"


def _network(run: "Run", name: str, log: Path) -> bool:
    return sh(["docker", "network", "create", "--internal", *run.docker.labels, name], log, 60) == 0


def _remove(*names: str) -> None:
    """Remove containers with their anonymous volumes."""
    if names:
        sh(["docker", "rm", "-f", "-v", *names], None, 120)


def start_services(run: "Run", network: str, names: list[str], prefix: str, outdir: Path,
                   log: Path) -> tuple[list[str], str | None]:
    """Start throwaway services on `network` under their own names and wait until each is ready.

    Returns (container names, error); on error each service's log is kept in `outdir`.
    """
    started: list[str] = []
    for svc in names:
        spec = SERVICE_SPECS[svc]
        rc = run.docker.run(f"{prefix}-{svc}", run.s.images[svc], spec["args"], log=log, timeout=300,
                            network=network, env=spec["env"], user=None, detach=True,
                            extra=["--network-alias", svc, "--tmpfs", spec["tmpfs"]])
        started.append(_cname(run, f"{prefix}-{svc}"))
        if rc != 0:
            return started, f"{svc} failed to start"
    limit = run.s.limit("startup", 180)
    deadline = time.monotonic() + limit
    pending = dict(zip(names, started))
    while pending and time.monotonic() < deadline:
        for svc, cname in list(pending.items()):
            rc, out = capture(["docker", "exec", cname, *SERVICE_SPECS[svc]["ready"]], timeout=30)
            if rc == 0 and SERVICE_SPECS[svc]["expect"] in out:
                pending.pop(svc)
        if pending:
            time.sleep(2)
    if pending:
        for svc, cname in pending.items():
            container_logs(cname, outdir / f"{svc}.log")
        return started, f"{', '.join(pending)} not ready within {limit}s"
    return started, None


def _service_logs(names: list[str], containers: list[str], outdir: Path) -> list[str]:
    for svc, cname in zip(names, containers):
        try:
            container_logs(cname, outdir / f"{svc}.log")
        except Exception:
            pass
    return [f"{outdir.name}/{svc}.log" for svc in names if (outdir / f"{svc}.log").exists()]


def staging_certs(run: "Run", aliases: list[str], name: str = "staging", log: Path | None = None) -> Path | None:
    """A throwaway CA and a leaf certificate for the app, made on the host with openssl for this run only.

    The CA key never leaves the run's work folder; the returned folder holds ca.crt, tls.crt, tls.key.
    The private authority of production (Story 1.6) never enters the CI slice.
    """
    base = run.work / f"{name}-ca"
    out = run.work / f"{name}-certs"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    out.mkdir(parents=True, exist_ok=True)
    log = log or run.dir / "dast" / "staging.log"
    ext = base / "leaf.ext"
    ext.write_text(f"subjectAltName={','.join(f'DNS:{a}' for a in aliases)}\nbasicConstraints=CA:FALSE\n"
                   "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc"]
    steps = [
        ["openssl", "req", "-x509", *ec, "-keyout", str(base / "ca.key"), "-out", str(out / "ca.crt"),
         "-days", "2", "-subj", f"/CN=GMshield CI throwaway CA {run.id}",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        ["openssl", "req", *ec, "-keyout", str(out / "tls.key"), "-out", str(base / "tls.csr"),
         "-subj", f"/CN={aliases[0]}"],
        ["openssl", "x509", "-req", "-in", str(base / "tls.csr"), "-CA", str(out / "ca.crt"),
         "-CAkey", str(base / "ca.key"), "-CAserial", str(base / "ca.srl"), "-CAcreateserial",
         "-out", str(out / "tls.crt"), "-days", "2", "-extfile", str(ext)],
    ]
    for cmd in steps:
        if sh(cmd, log, 60) != 0:
            return None
    # The app runs under its own user: the throwaway files must be readable by it.
    out.chmod(0o755)
    for f in out.iterdir():
        f.chmod(0o644)
    return out


def _staging_volumes(run: "Run", log: Path, contract=None) -> tuple[list[str], str | None]:
    """Create the run's throwaway volume for each mount, labelled so crash cleanup removes it too.

    Like production, Docker fills a new volume from the image's folder at the target, owner included,
    so an app running as its own user can write to it.
    """
    c = contract or run.contract
    made: list[str] = []
    for m in c.mounts:
        name = volume_name(c, m, run.id)
        if sh(["docker", "volume", "create", *run.docker.labels, name], log, 60) != 0:
            return made, f"cannot create the staging volume for mount '{m.name}'"
        made.append(name)
    return made, None


def _labelled_build(run: "Run", log: Path, target: str, tag: str) -> int:
    """Build a Dockerfile stage as a run-labelled image, so crash cleanup removes it too."""
    return _buildx(run, log, "--target", target, "-t", tag, "--load", *run.docker.labels,
                   timeout=run.s.limit("build", 1800))


def dast_staging(run: "Run"):
    """develop: run the new image in an isolated, internet-less network and attack it (active scan).

    The app runs with GMSHIELD_MODE=test, beside its throwaway services, with the same caps and hardening
    as production but inside the CI slice; its mounts are throwaway volumes of this run. Companions are
    stand-ins (for example a stand-in backend), run with GMSHIELD_MODE=test but without the contract's
    caps and hardening, which describe the app under test only.
    """
    c = run.contract
    if not c.http:
        return _skip("no HTTP port declared (.gmshield/pipeline.toml [service].port)")
    if not run.image_built:
        return _skip("no image to test")
    outdir = run.dir / "dast"
    outdir.mkdir(parents=True, exist_ok=True)
    log = outdir / "staging.log"
    net = f"gmshield-ci-{run.id}"
    app = _cname(run, "app")
    containers: list[str] = []
    images: list[str] = []
    volumes: list[str] = []
    files = ["dast/staging.log"]
    try:
        if not _network(run, net, log):
            return _error("cannot create the staging network", files)
        volumes, err = _staging_volumes(run, log)
        if err:
            return _error(err, files)
        containers, err = start_services(run, net, c.staging_services, "staging", outdir, log)
        if err:
            return _error(f"staging service {err}", files + [f"dast/{s}.log" for s in c.staging_services
                                                              if (outdir / f"{s}.log").exists()])
        for comp in c.companions:
            tag = f"gmshield-ci/{c.service}-{comp.target}:{run.sha}"
            images.append(tag)
            if _labelled_build(run, log, comp.target, tag) != 0:
                return _error(f"companion '{comp.target}' failed to build", files)
            rc = run.docker.run(f"companion-{comp.alias}", tag, [], log=log, timeout=120, network=net,
                                env={"GMSHIELD_MODE": "test"}, user=None, detach=True,
                                extra=["--network-alias", comp.alias])
            containers.append(_cname(run, f"companion-{comp.alias}"))
            if rc != 0:
                return _error(f"companion '{comp.target}' failed to start", files)
        certs = None
        if c.certs:
            certs = staging_certs(run, ["app", c.service])
            if certs is None:
                return _error("could not create the throwaway certificates", files)
        argv = container_args(c, run.s, "staging", name=app, image=run.local_image, network=net,
                              labels=run.docker.labels, run_id=run.id, certs_dir=certs)
        if sh(argv, log, 120) != 0:
            return _error("staging container failed to start", files)
        scheme = c.health_scheme
        ca = certs / "ca.crt" if scheme == "https" and certs else None
        if not _probe(run, net, f"{scheme}://app:{c.port}{c.health_path}", log, ca):
            container_logs(app, outdir / "app.log")
            return _error(f"app not healthy at {c.health_path} within {run.s.limit('startup', 180)}s",
                          files + ["dast/app.log"] + _service_logs(c.staging_services, containers, outdir))
        base = f"{scheme}://app:{c.port}"
        scan_session = None
        if c.dast_sign_in is not None:
            scan_session, why = sign_in(run, net, base, ca, log)
            if scan_session is None:
                container_logs(app, outdir / "app.log")
                return _error(f"could not sign in: {why}", files + ["dast/app.log"])
            status = session_check(run, net, base, ca, scan_session, log, "check-before")
            if status != 200:
                container_logs(app, outdir / "app.log")
                return _error(f"could not sign in: GET {c.dast_sign_in.check_path} with the session "
                              f"{_answered(status)}, not 200", files + ["dast/app.log"])
            if signed_out_check(run, net, base, ca, log) == 200:
                return _error(f"check_path answers 200 without the session (GET {c.dast_sign_in.check_path}): "
                              "it cannot show that the scan is signed in", files)
        result = _zap(run, net, base, outdir, active=True, session=scan_session)
        if scan_session is not None and result[0] == "ok":
            result = _after_signed_in_scan(run, net, base, ca, scan_session, log, result)
        container_logs(app, outdir / "app.log")
        result[2].append("dast/app.log")
        if c.nfr1:   # inside the session, before the teardown below; recorded as its own stage
            n = len(c.staging_services)
            session = StagingSession(net=net, base=f"{scheme}://app:{c.port}", app=app, ca=ca,
                                     services=dict(zip(c.staging_services, containers[:n])),
                                     companions=dict(zip([x.alias for x in c.companions], containers[n:])))
            execute(run, "nfr1", NFR1_TITLE, "nfr1", nfr1_check, session)
        return result
    finally:
        shutil.rmtree(run.work / "dast-sign-in", ignore_errors=True)   # the session's files go with the session
        _remove(app, *containers)
        if volumes:
            sh(["docker", "volume", "rm", "-f", *volumes], None, 120)
        sh(["docker", "network", "rm", net], None, 60)
        for tag in images:
            sh(["docker", "rmi", tag], None, 120)


def _after_signed_in_scan(run: "Run", net: str, base: str, ca: Path | None, session: ScanSession, log: Path, result):
    """The check again after the scan: the session must have lasted, else the scan's signed-in part proves nothing.
    The ZAP report files are kept either way."""
    outcome, m, files, detail = result
    check = run.contract.dast_sign_in.check_path
    status = session_check(run, net, base, ca, session, log, "check-after")
    if status != 200:
        why = f"the scan lost its session: GET {check} {_answered(status)} after the scan, not 200"
        return "error", {**m, "signed_in": False, "error": why}, files, f"{why} ({detail})"
    return outcome, {**m, "signed_in": True}, files, f"{detail}; signed in ({check} 200 before and after)"


# ------------------------------------------------------------------ NFR-1: no readable content at rest

NFR1_TITLE = "NFR-1: known text in no store or log (staging)"
_NFR1_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
_CHUNK = 4 * 1024 * 1024


@dataclass
class StagingSession:
    """What the NFR-1 check needs from the running staging copy."""
    net: str
    base: str                       # scheme://app:port on the run's network
    app: str                        # the app's container
    services: dict[str, str]        # "postgres"/"redis" -> container
    companions: dict[str, str] = field(default_factory=dict)   # alias -> container
    ca: Path | None = None


def nfr1_text() -> str:
    """The run's known text: random for each run, ASCII letters, digits and hyphens only, so that no log
    escaping or URL encoding changes it."""
    return f"GMshield-NFR1-probe-{token_hex(16)}"


def nfr1_needles(text: str) -> dict[str, list[bytes]]:
    """The text as bytes in each encoding searched for: plain UTF-8; Base64 and Base64url at each of the
    three alignments a value can start at inside a longer encoded stream (only the characters that the
    text alone decides), Base64 also with "/" escaped as "\\/" (JSON); and hex in lower case (the way
    pg_dump writes a bytea column) and upper case."""
    raw = text.encode("utf-8")
    b64: list[bytes] = []
    for shift in range(3):
        enc = base64.b64encode(b"\0" * shift + raw)
        b64.append(enc[-(-8 * shift // 6):(8 * (shift + len(raw))) // 6])
    return {"plain": [raw], "base64": b64 + [n.replace(b"/", b"\\/") for n in b64 if b"/" in n],
            "base64url": [n.translate(bytes.maketrans(b"+/", b"-_")) for n in b64],
            "hex": [raw.hex().encode(), raw.hex().upper().encode()]}


def nfr1_search(path: Path, needles: dict[str, list[bytes]]) -> list[str]:
    """The encodings of the text found in a file, read in chunks that overlap by the longest needle."""
    longest = max(len(n) for ns in needles.values() for n in ns)
    found: set[str] = set()
    tail = b""
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            window = tail + chunk
            for kind, ns in needles.items():
                if kind not in found and any(n in window for n in ns):
                    found.add(kind)
            tail = window[-(longest - 1):] if longest > 1 else b""
    return sorted(found)


def _nfr1_http(run: "Run", sess: StagingSession, name: str, url: str, work: Path, log: Path,
               body: Path | None = None) -> dict | None:
    """One request from inside the run's network; the answer (a JSON object) or None."""
    out = work / f"{name}.json"
    args = ["curl", "-sS", "-f", "--max-time", "60", "-o", f"/work/{out.name}"]
    mounts: list = [(work, "/work", "rw")]
    if sess.ca is not None:
        args += ["--cacert", "/certs/ca.crt"]
        mounts.append((sess.ca, "/certs/ca.crt", "ro"))
    if body is not None:
        args += ["-X", "POST", "-H", "Content-Type: application/json", "--data-binary", f"@/work/{body.name}"]
    rc = run.docker.run(name, run.s.images["zap"], [*args, url], log=log, timeout=120, network=sess.net,
                        entrypoint="", mounts=mounts, extra=ZAP_NO_HEALTHCHECK)
    if rc != 0 or not out.is_file():
        return None
    try:
        answer = json.loads(out.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return answer if isinstance(answer, dict) else None


def _nfr1_seed(run: "Run", sess: StagingSession, text: str, work: Path,
               log: Path) -> tuple[bool, bool, str, str | None]:
    """(seeded, read back, why not, the seeded id) through the contract's two routes."""
    c = run.contract
    seed = work / "seed-request.json"
    seed.write_text(json.dumps({"text": text}))
    answer = _nfr1_http(run, sess, "nfr1-seed", sess.base + c.nfr1_seed_path, work, log, body=seed)
    rid = answer.get("id") if answer else None
    if not isinstance(rid, str) or not _NFR1_ID.fullmatch(rid):
        return False, False, f"POST {c.nfr1_seed_path} did not answer 2xx with an id", None
    back = _nfr1_http(run, sess, "nfr1-readback", sess.base + c.nfr1_readback_path.replace(NFR1_ID, rid), work, log)
    if not back or any(v != text for v in back.values()):
        return True, False, f"GET {c.nfr1_readback_path} did not return the text", rid
    return True, True, "", rid


def _nfr1_holds_a_file(tar_path: Path) -> bool:
    """Whether a `docker cp ... -` copy holds at least one regular file (not only folders)."""
    try:
        with tarfile.open(tar_path) as tar:
            return any(member.isfile() for member in tar)
    except (tarfile.TarError, OSError):
        return False


def _nfr1_missing_evidence(copies: list[tuple[str, Path]], rid: str | None) -> list[str]:
    """The stores that show no trace of the seeded data, so that "not found" there would prove nothing:
    the database dump must name the seeded id, and each volume copy must hold a file."""
    if rid is None:
        return []          # not seeded: the gate already fails on that
    missing = []
    for name, f in copies:
        if name.startswith("database") and not nfr1_search(f, {"id": [rid.encode()]}):
            missing.append(f"{name}: the seeded id {rid} is not in it")
        elif name.startswith("volume") and not _nfr1_holds_a_file(f):
            missing.append(f"{name}: it holds no file")
    return missing


def _nfr1_copies(run: "Run", sess: StagingSession, stores: Path, log: Path) -> tuple[list[tuple[str, Path]], str | None]:
    """Copies of every store and log of the session: (name, file), or the store that could not be copied."""
    c = run.contract
    out: list[tuple[str, Path]] = []
    if "postgres" in sess.services:
        f = stores / "postgres.sql"
        if capture_to(["docker", "exec", sess.services["postgres"], "pg_dump", "-U", "gmshield", "-d", "gmshield",
                       "--no-owner"], f, log, 600) != 0:
            return out, "pg_dump of the database failed"
        out.append(("database (pg_dump)", f))
    if "redis" in sess.services:
        f = stores / "redis.rdb"
        cname = sess.services["redis"]
        # In Redis's own tmpfs /data (not a world-writable /tmp), streamed out with cat:
        # docker cp cannot read a tmpfs mount.
        rdb = "/data/gmshield-nfr1.rdb"
        if sh(["docker", "exec", cname, "redis-cli", "--rdb", rdb], log, 600) != 0 or \
                capture_to(["docker", "exec", cname, "cat", rdb], f, log, 600) != 0 or not f.is_file():
            return out, "the Redis RDB (redis-cli --rdb) could not be taken"
        out.append(("Redis (RDB)", f))
    for m in c.mounts:
        f = stores / f"volume-{m.name}.tar"
        if capture_to(["docker", "cp", f"{sess.app}:{m.target}", "-"], f, log, 1200) != 0:
            return out, f"the volume '{m.name}' ({m.target}) could not be copied"
        out.append((f"volume '{m.name}' ({m.target})", f))
    logs = {"app log": sess.app, **{f"{svc} log": cn for svc, cn in sess.services.items()},
            **{f"companion {alias} log": cn for alias, cn in sess.companions.items()}}
    for name, cname in logs.items():
        f = stores / f"{name.replace(' ', '-')}.log"
        try:
            container_logs(cname, f)
        except Exception as e:
            return out, f"the {name} could not be read: {type(e).__name__}"
        out.append((name, f))
    return out, None


def nfr1_check(run: "Run", sess: StagingSession):
    """NFR-1: store a random known text through the app, read it back, then search a copy of every store
    (pg_dump, the RDB, each mounted volume) and every log of the session for it, plain and encoded."""
    work = run.work / "nfr1"
    stores = work / "stores"            # copies only: the seed request and answers stay out of the search
    stores.mkdir(parents=True, exist_ok=True)
    outdir = run.dir / "nfr1"
    outdir.mkdir(parents=True, exist_ok=True)
    log = outdir / "nfr1.log"
    text = nfr1_text()
    seeded, read_back, why, rid = _nfr1_seed(run, sess, text, work, log)
    copies, err = _nfr1_copies(run, sess, stores, log)
    needles = nfr1_needles(text)
    searched = []
    for name, f in copies:
        searched.append({"store": name, "bytes": f.stat().st_size, "found": nfr1_search(f, needles)})
    found_in = [f"{x['store']} ({', '.join(x['found'])})" for x in searched if x["found"]]
    m = {"seeded": seeded, "read_back": read_back, "seed_problem": why, "stores": searched, "found_in": found_in,
         "missing_evidence": _nfr1_missing_evidence(copies, rid), "encodings": sorted(needles)}
    write_json(outdir / "nfr1.json", m)
    files = ["nfr1/nfr1.json", "nfr1/nfr1.log"]
    if err:
        found = f"; already FOUND in {'; '.join(found_in)}" if found_in else ""
        return "error", {**m, "error": f"{err}; NFR-1 cannot be shown{found}"}, files, \
            f"{err}; NFR-1 cannot be shown{found}"
    verdict = ("FOUND in " + "; ".join(found_in)) if found_in else f"not found in {len(searched)} store(s) and log(s)"
    return "ok", m, files, f"{'seeded and read back' if read_back else why}; {verdict}"


def nfr1_not_run(run: "Run"):
    """Recorded when the staging session never reached the check."""
    if not run.contract.nfr1:
        return _skip("no [nfr1] table in .gmshield/pipeline.toml")
    return _error("the staging session ended before the NFR-1 check could run (see the DAST stage)")


# ------------------------------------------------------------------ integration tests

def integration_tests(run: "Run"):
    """develop (full): build the contract's [test].target stage and run it beside throwaway services."""
    c = run.contract
    if not c.integration_target:
        return _skip("no integration tests declared ([test].target)")
    if not c.has_dockerfile:
        return _skip("no Dockerfile yet")
    outdir = run.dir / "integration-tests"
    outdir.mkdir(parents=True, exist_ok=True)
    log = outdir / "integration-tests.log"
    files = ["integration-tests/integration-tests.log"]
    tag = f"gmshield-ci/{c.service}-{c.integration_target}:{run.sha}"
    net = f"gmshield-ci-{run.id}-it"
    containers: list[str] = []
    try:
        if _labelled_build(run, log, c.integration_target, tag) != 0:
            return _error(f"stage '{c.integration_target}' failed to build", files)
        if not _network(run, net, log):
            return _error("cannot create the integration-test network", files)
        containers, err = start_services(run, net, c.test_services, "it", outdir, log)
        if err:
            return _error(f"test service {err}", files + [f"integration-tests/{s}.log" for s in c.test_services
                                                          if (outdir / f"{s}.log").exists()])
        limit = run.s.limit("integration_tests", 1800)
        rc = run.docker.run("integration", tag, [], log=log, timeout=limit, network=net,
                            env={"GMSHIELD_MODE": "test"}, user=None)
        files += _service_logs(c.test_services, containers, outdir)
        if rc == 124:
            return _error(f"integration tests timed out after {limit}s", files)
        if rc != 0:
            return _error(f"integration tests failed (exit {rc})", files)
        return "ok", {"exit_code": 0, "services": c.test_services}, files, "passed"
    finally:
        _remove(*containers)
        sh(["docker", "network", "rm", net], None, 60)
        sh(["docker", "rmi", tag], None, 120)


def dast_production(run: "Run"):
    """main: passive baseline scan of the freshly deployed production container."""
    c = run.contract
    if not c.http:
        return _skip("no HTTP port declared")
    if not run.deployed:
        return _skip("nothing deployed")
    return _zap(run, c.prod_networks(run.s)[0], f"{c.health_scheme}://{run.prod_name}:{c.port}",
                run.dir / "dast-post-deploy", active=False)


def dast_public(run: "Run"):
    """main: passive baseline scan of the public address (launch step D8), as a visitor meets it.

    It goes out through the internet and Cloudflare to [dast].public_url, from gmshield-outbound (the network whose
    egress rules let only public addresses on 443 and 587 out), signed out and without [dast].auth_header: a
    credential of the server's never leaves it. Only after the production scan of the same run passed.
    """
    c = run.contract
    if not c.dast_public_url:
        return _skip("no public address ([dast].public_url)")
    if not run.deployed:
        return _skip("nothing deployed")
    return _zap(run, config.OUTBOUND_NETWORK, c.dast_public_url, run.dir / "dast-public", active=False,
                send_auth=False)


# ------------------------------------------------------------------ main-only stages

def promotion(run: "Run"):
    rec = run.promotions.get(run.repo.name, {}).get(run.tree)
    if rec:
        where = f"the hotfix checks ({rec['hotfix']})" if rec.get("hotfix") else "develop"
        return "ok", {"promoted": True, **rec}, [], f"same code passed {where} in run {rec['run']}"
    return "ok", {"promoted": False}, [], "this exact code has not passed the develop quality gate"


def publish(run: "Run"):
    if not run.image_built:
        return _skip("no image")
    log = run.dir / "publish.log"
    for cmd in (["docker", "tag", run.local_image, run.prod_image], ["docker", "push", run.prod_image]):
        if sh(cmd, log, 900) != 0:
            return _error(f"{cmd[1]} failed", ["publish.log"])
    digests = (inspect(run.prod_image, "{{range .RepoDigests}}{{println .}}{{end}}") or "").split()
    repo = run.prod_image.rsplit(":", 1)[0]
    digest = next((d for d in digests if d.startswith(repo + "@")), None)
    return "ok", {"image": run.prod_image, "digest": digest}, ["publish.log"], digest or run.prod_image


PREVIOUS_SUFFIX = "-previous"


def _previous_name(run: "Run") -> str:
    return run.prod_name + PREVIOUS_SUFFIX


def _certs_dir(run: "Run") -> Path | None:
    """The service's own certificates folder (tls.crt, tls.key, ca.crt), never another service's."""
    return run.s.certs_dir / run.contract.service if run.contract.certs else None


# ---------------------------------------------------------------- secrets as files (security report F17 part B)
#
# <home>/secrets/<service>.env stays the one place where an app's settings and secrets are kept and changed. When a
# production container of a service on SECRET_FILES is created, the file is split: each listed name with a value
# becomes a file of its own in a new folder for that container, <home>/run-secrets/<service>-<run>-<random>/ (the
# folder 755 and its files 644, owned by roberto: the app's user 10001 reads them; the parent is 700, so nobody else
# on the host does), mounted read-only at SECRETS_TARGET; every other line reaches the container through a filtered
# env file, deleted as soon as `docker create` has read it. A folder is never reused or renamed: the container kept
# as gmshield-<service>-previous keeps its own, so a rollback restarts it with the secrets it had. A folder is
# deleted only when no container, running or stopped, mounts it (prune_secret_folders).

def split_env_file(text: str, names) -> tuple[list[str], dict[str, str]]:
    """(the lines that stay environment variables, {listed name: value}), read as `docker --env-file` reads them:
    leading white space dropped, empty lines and `#` lines skipped, the name before the first `=`, the value after
    it exactly as it is (the last line of a name wins, as in Docker). A listed name without `=` (Docker would copy
    it from the pipeline's own environment) is dropped. Every other line is kept as it is, so Docker still reports
    a malformed one."""
    if text.startswith("\ufeff"):
        text = text[1:]
    kept: list[str] = []
    values: dict[str, str] = {}
    for raw in text.split("\n"):
        raw = raw.removesuffix("\r")                 # Docker reads a CRLF line end as a line end
        line = raw.lstrip()
        if not line or line.startswith("#"):
            continue
        key, eq, value = line.partition("=")
        if key in names:
            if eq:
                values[key] = value
            continue
        kept.append(raw)
    return kept, values


def write_secret_folder(s, service: str, run_id: str, env_file: Path | None, names) -> tuple[Path, Path | None]:
    """(a new folder holding one file per listed name with a value, the filtered env file or None without an env
    file). Nothing is printed; the caller deletes the filtered file once the container is created."""
    parent = s.run_secrets_dir
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent.chmod(0o700)
    parent = parent.resolve()          # the path Docker reports as the mount's source
    kept, values = split_env_file(env_file.read_text(encoding="utf-8"), names) if env_file else ([], {})
    folder = Path(tempfile.mkdtemp(prefix=f"{service}-{run_id}-", dir=parent))      # 700 until it is complete
    for name, value in values.items():
        if value == "":
            continue                   # an empty value is an unset setting: no file (part A reads none as unset)
        path = folder / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write((value + "\n").encode("utf-8"))
        path.chmod(0o644)              # the app's user 10001 reads it inside the container; the parent keeps others out
    folder.chmod(0o755)
    filtered = None
    if env_file is not None:
        fd, name = tempfile.mkstemp(prefix=f".{service}-", suffix=".env", dir=parent)   # mode 600
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("".join(line + "\n" for line in kept))
        filtered = Path(name)
    return folder, filtered


def prune_secret_folders(s, log: Path | None = None) -> list[str]:
    """Delete every folder of <home>/run-secrets that no container, running or stopped, mounts, and any filtered env
    file a crash left there. Docker is asked first; when it cannot say which folders are mounted, nothing is
    deleted. Returns the names deleted. Never raises: a rollback or a cleanup goes on whatever happens here."""
    try:
        return _prune_secret_folders(s, log)
    except Exception:                  # noqa: BLE001 - a rollback or a discard must go on whatever happens here
        return []


def _prune_secret_folders(s, log: Path | None) -> list[str]:
    parent = s.run_secrets_dir
    if not parent.is_dir():
        return []
    rc, ids = capture(["docker", "ps", "-aq", "--no-trunc"])
    if rc != 0:
        return []
    used: set[str] = set()
    if ids.split():
        rc, out = capture(["docker", "inspect", "--format", "{{range .Mounts}}{{println .Source}}{{end}}",
                           *ids.split()])
        if rc != 0:
            return []
        used = {line.strip() for line in out.splitlines() if line.strip()}
        used |= {os.path.realpath(u) for u in used}
    removed = []
    for entry in sorted(parent.iterdir()):
        if entry.is_dir() and not entry.is_symlink():
            if str(entry) in used or os.path.realpath(entry) in used:
                continue
            shutil.rmtree(entry, ignore_errors=True)
            if entry.exists():
                continue               # not deleted: the next prune tries again
        else:
            try:
                entry.unlink(missing_ok=True)
            except OSError:
                continue
        removed.append(entry.name)
    if removed and log is not None:
        with open(log, "a") as fh:
            fh.write(f"\nsecrets folders no container mounts, deleted: {' '.join(removed)}\n")
    return removed


def _start_prod(run: "Run", log: Path) -> tuple[int, str]:
    """Create and start the new production container. Returns (exit code, reason on failure)."""
    c = run.contract
    nets = c.prod_networks(run.s)
    sh(["docker", "rm", "-f", run.prod_name], log, 120)
    env_file: Path | None = run.s.secrets_dir / f"{c.service}.env"   # server-only secrets, never in git
    if not env_file.is_file():
        env_file = None
    names = SECRET_FILES.get(c.service)
    folder = filtered = None
    if names is not None:
        try:
            folder, filtered = write_secret_folder(run.s, c.service, run.id, env_file, names)
        except UnicodeDecodeError:
            return 1, f"{env_file} is not UTF-8"
        except OSError as e:                                     # a path and a reason, never a value
            return 1, f"cannot write the secrets folder ({e.strerror or type(e).__name__})"
        env_file = filtered
    try:
        argv = container_args(c, run.s, "production", name=run.prod_name, image=run.prod_image, network=nets[0],
                              env_file=env_file, certs_dir=_certs_dir(run), secrets_dir=folder,
                              create=len(nets) > 1)
        rc = sh(argv, log, 300)
    finally:
        if filtered is not None:
            filtered.unlink(missing_ok=True)                     # Docker has read it, or will never need it
    if rc != 0 or len(nets) == 1:
        return rc, "" if rc == 0 else f"docker exit {rc}"
    for n in nets[1:]:
        rc = sh(["docker", "network", "connect", n, run.prod_name], log, 60)
        if rc != 0:
            return rc, f"cannot connect to network {n}"
    rc = sh(["docker", "start", run.prod_name], log, 120)
    return rc, "" if rc == 0 else f"docker start exit {rc}"


def _ca_cert(run: "Run") -> Path | None:
    certs = _certs_dir(run)
    return certs / "ca.crt" if certs is not None and run.contract.health_scheme == "https" else None


def _healthy(run: "Run", log: Path) -> bool:
    c = run.contract
    if c.http:
        return _probe(run, c.prod_networks(run.s)[0],
                      f"{c.health_scheme}://{run.prod_name}:{c.port}{c.health_path}", log, _ca_cert(run))
    return container_healthy(run.prod_name)


def _missing_networks(nets: list[str]) -> list[str]:
    return [n for n in nets if capture(["docker", "network", "inspect", n])[0] != 0]


def _set_previous_aside(run: "Run", log: Path) -> str | None:
    """Stop the current container and keep it, unchanged, as gmshield-<service>-previous.

    Returns an error when it cannot be set aside (it is then left running under its own name).
    """
    prev = _previous_name(run)
    run.previous_kept = run.previous_running = False
    kept_image = inspect(prev, "{{.Config.Image}}")
    if kept_image is not None:
        # Left aside by an interrupted deploy: the last good version, so it stays the version to
        # return to; a current container beside it was never verified and is removed.
        sh(["docker", "rm", "-f", run.prod_name], log, 120)
        run.previous_image = kept_image
        run.previous_kept = run.previous_running = True
        return None
    run.previous_image = inspect(run.prod_name, "{{.Config.Image}}")
    if run.previous_image is None:
        return None
    run.previous_running = inspect(run.prod_name, "{{.State.Running}}") == "true"
    if sh(["docker", "stop", run.prod_name], log, 120) != 0:
        if run.previous_running:
            sh(["docker", "start", run.prod_name], log, 120)
        return "cannot stop the current container"
    if sh(["docker", "rename", run.prod_name, prev], log, 60) != 0:
        if run.previous_running:
            sh(["docker", "start", run.prod_name], log, 120)
        return "cannot rename the current container"
    run.previous_kept = True
    return None


CERTS_SCRIPT = RUNNER_DIR / "deploy" / "certs.sh"


def cert_warnings(s) -> list[str]:
    """`deploy/certs.sh check` (Story 1.6): one warning per certificate of the private authority that
    expires within 30 days. Run only where the authority is installed; it never blocks a deploy."""
    if not (s.home / "ca").is_dir() and not s.certs_dir.is_dir():
        return []
    rc, out = capture(["env", f"GMSHIELD_HOME={s.home}", "bash", str(CERTS_SCRIPT), "check"], timeout=60)
    warnings = [l.removeprefix("WARNING: ") for l in out.splitlines() if l.startswith("WARNING: ")]
    if rc != 0:
        warnings.append(f"the certificate check failed (exit {rc})")
    return warnings


def deploy(run: "Run"):
    if not run.image_built:
        return _skip("no image")
    warnings = cert_warnings(run.s)
    outcome, metrics, files, detail = _deploy(run)
    if warnings:
        metrics = {**metrics, "warnings": [*(metrics.get("warnings") or []), *warnings]}
    return outcome, metrics, files, detail


def redeploy(run: "Run"):
    """`redeploy <repo>` (security report F5): the production container created again from the image it already
    runs, with the env file and the certificates as they are now. A container keeps the settings it was created
    with, so this is how a replaced secret reaches an app without a release. Nothing is built, published or
    tagged; the checks before anything changes, the health check, the previous container kept aside and the
    rollback are the deploy stage's own (`deploy`)."""
    c = run.contract
    if not c.has_dockerfile:
        return _error(f"{run.repo.name} has no Dockerfile, so no production container; nothing changed")
    prev = _previous_name(run)
    kept = inspect(prev, "{{.Config.Image}}")
    current = inspect(run.prod_name, "{{.Config.Image}}")
    if kept is not None:
        # A deploy or a redeploy was interrupted after the container was set aside (a dropped SSH session
        # is enough). Of this same release, the redeploy goes on from there: the deploy stage takes the
        # kept container for the version to return to and removes a current one, which was never verified
        # (_set_previous_aside). Of another release, which of the two stands is for a run of main to decide.
        if kept != run.prod_image or current not in (None, run.prod_image):
            return _error(f"{prev} exists and the two containers are of different releases ({prev}: {kept}; "
                          f"{run.prod_name}: {current or 'none'}): a deploy was interrupted. Run main first "
                          f"(python3 -m gmshield_ci run {c.service} main); nothing changed")
    elif current is None:
        return _error(f"no production container {run.prod_name} (the name is gmshield-<[service].name> of the "
                      f"contract): {run.repo.name} was never released here; nothing changed")
    elif current != run.prod_image:
        return _error(f"{run.prod_name} runs {current}, not {run.prod_image}; nothing changed")
    if image_id(run.prod_image) is None:
        return _error(f"the image {run.prod_image} is no longer on this server; nothing changed")
    run.image_built = True          # nothing was built: the image the deploy stage asks for is already here
    outcome, metrics, files, detail = deploy(run)
    if outcome == "ok":
        detail = f"{run.prod_name} created again from {run.prod_image}"
        if kept is not None:
            detail += f" (continued from {prev}, left by an interrupted deploy)"
    return outcome, {**metrics, "redeploy": True, "continued": kept is not None}, files, detail


def _deploy(run: "Run"):
    c = run.contract
    log = run.dir / "deploy.log"
    # Checked before anything changes: production keeps running when the contract cannot be met.
    missing = _missing_networks(c.prod_networks(run.s))
    if missing:
        return _error(f"network {', '.join(missing)} does not exist; production unchanged", [])
    certs = _certs_dir(run)
    if certs is not None and not certs.is_dir():
        return _error(f"{certs} missing (needed by certs = true); production unchanged", [])
    ca = _ca_cert(run)
    if ca is not None and not ca.is_file():
        return _error(f"{ca} missing (needed by health_scheme = \"https\"); production unchanged", [])
    err = _set_previous_aside(run, log)
    if err:
        return _error(f"{err}; production unchanged", ["deploy.log"])
    rc, why = _start_prod(run, log)
    if rc == 0 and _healthy(run, log):
        run.deployed = True
        return "ok", {"container": run.prod_name, "image": run.prod_image,
                      "previous": run.previous_image}, ["deploy.log"], f"{run.prod_name} -> {run.prod_image}"
    try:
        container_logs(run.prod_name, run.dir / "deploy-app.log")
    except Exception as e:                                       # never skip the rollback for a log
        (run.dir / "deploy-app.log").write_text(f"could not collect the logs: {e}\n")
    rolled = rollback(run, log)
    return _error(f"new version {why or 'unhealthy'}; {rolled}", ["deploy.log", "deploy-app.log"])


def rollback(run: "Run", log: Path) -> str:
    """Remove the new container and bring back the previous one exactly as it was (same container,
    same settings), renamed back and started if it was running."""
    sh(["docker", "rm", "-f", run.prod_name], log, 120)
    if not run.previous_kept:
        run.rolled_back = True
        prune_secret_folders(run.s, log)             # the removed container's folder; the kept one keeps its own
        return "no previous version; container removed"
    ok = sh(["docker", "rename", _previous_name(run), run.prod_name], log, 60) == 0
    if ok and run.previous_running:
        ok = sh(["docker", "start", run.prod_name], log, 120) == 0
    run.rolled_back = ok
    run.previous_kept = not ok
    prune_secret_folders(run.s, log)
    return f"rolled back to {run.previous_image}" if ok else "ROLLBACK FAILED"


def discard_previous(run: "Run") -> None:
    """The release stands: the previous container is no longer needed."""
    if run.previous_kept:
        sh(["docker", "rm", "-f", _previous_name(run)], run.dir / "deploy.log", 120)
        run.previous_kept = False
        prune_secret_folders(run.s, run.dir / "deploy.log")    # its folder, with the secrets it was created with


def mark_prod(run: "Run"):
    """After a fully passed release, move the :prod tag to this image."""
    if not run.image_built:
        return
    prod_tag = run.prod_image.rsplit(":", 1)[0] + ":prod"
    log = run.dir / "publish.log"
    sh(["docker", "tag", run.prod_image, prod_tag], log, 120)
    sh(["docker", "push", prod_tag], log, 600)


def image_id(ref: str) -> str | None:
    rc, out = capture(["docker", "image", "inspect", "--format", "{{.Id}}", ref])
    return out if rc == 0 else None


def write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, default=str))
