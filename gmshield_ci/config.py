"""Settings (where things live, what to watch) and the per-repo pipeline contract."""
from __future__ import annotations

import hashlib
import math
import os
import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

RUNNER_DIR = Path(__file__).resolve().parent.parent


def read_toml(path: Path) -> dict:
    with open(path, "rb") as fh:
        return tomllib.load(fh)


@dataclass(frozen=True)
class Repo:
    name: str
    url: str


@dataclass
class Settings:
    home: Path
    org: str
    branches: tuple[str, ...]
    registry: str
    prod_network: str
    ci_slice: str
    repos: list[Repo]
    images: dict[str, str]
    semgrep_rulesets: list[str]
    limits: dict
    gates: dict
    housekeeping: dict = field(default_factory=dict)   # tools.toml [housekeeping]
    hotfix_prefix: str = "hotfix/"                     # repos.toml: branches run by the hotfix flow ("" turns it off)
    sync_after_release: bool = True                    # repos.toml: open the sync pull request into develop

    @property
    def mirrors(self) -> Path: return self.home / "mirrors"
    @property
    def work(self) -> Path: return self.home / "work"
    @property
    def state_dir(self) -> Path: return self.home / "state"
    @property
    def artifacts(self) -> Path: return self.home / "artifacts"
    @property
    def cache(self) -> Path: return self.home / "cache"
    @property
    def secrets_dir(self) -> Path: return self.home / "secrets"
    @property
    def certs_dir(self) -> Path: return self.home / "certs"         # <certs_dir>/<service>/ when certs = true
    @property
    def run_secrets_dir(self) -> Path: return self.home / "run-secrets"   # one folder per production container (F17)

    @property
    def instance(self) -> str:
        """Identifies this pipeline installation (by its home folder) on a shared Docker host,
        so cleaning up after a crash never touches another installation's or a test's containers."""
        return hashlib.sha1(str(self.home.resolve()).encode()).hexdigest()[:12]

    def limit(self, key: str, default: int) -> int:
        return int(self.limits.get(key, default))


def load_settings() -> Settings:
    """Environment overrides exist for testing: GMSHIELD_HOME, GMSHIELD_REPOS, GMSHIELD_GATES."""
    home = Path(os.environ.get("GMSHIELD_HOME", str(Path.home() / "gmshield-ci")))
    cfg = read_toml(Path(os.environ.get("GMSHIELD_REPOS", str(RUNNER_DIR / "repos.toml"))))
    tools = read_toml(RUNNER_DIR / "tools.toml")
    gates = read_toml(Path(os.environ.get("GMSHIELD_GATES", str(RUNNER_DIR / "gates.toml"))))
    org = cfg["org"]
    repos = [Repo(r["name"], r.get("url") or f"https://github.com/{org}/{r['name']}.git")
             for r in cfg.get("repo", [])]
    return Settings(
        home=home, org=org,
        branches=tuple(cfg.get("branches", ["develop", "main"])),
        registry=cfg.get("registry", "localhost:5000"),
        prod_network=cfg.get("prod_network", "gmshield-app"),
        ci_slice=cfg.get("ci_slice", "ci.slice"),
        repos=repos, images=tools["images"],
        semgrep_rulesets=tools.get("semgrep", {}).get("rulesets", ["p/default"]),
        limits=tools.get("limits", {}), gates=gates, housekeeping=tools.get("housekeeping", {}),
        hotfix_prefix=str(cfg.get("hotfix_prefix", "hotfix/")),
        sync_after_release=bool(cfg.get("sync_after_release", True)),
    )


# ---------------------------------------------------------------- per-repo contract

class ContractError(ValueError):
    """A .gmshield/pipeline.toml the pipeline refuses; the message names the offending key."""


SLICES = ("containers.slice", "ai.slice")      # [deploy].slice; staging always runs in the CI slice
TUNNEL_NETWORK = "gmshield-tunnel"             # cloudflared's alone (security report F2): refused in [deploy].networks
OUTBOUND_NETWORK = "gmshield-outbound"         # TCP 443 and 587 and DNS to public addresses: the public scan's route
SERVICES = ("postgres", "redis")               # throwaway services for staging and integration tests
MODE_VAR = "GMSHIELD_MODE"                     # set by the pipeline only (test and staging runs)
CERTS_TARGET = "/run/gmshield/certs"           # where the certificates folder appears in the app
SECRETS_TARGET = "/run/gmshield/secrets"       # where a production container's secrets folder appears (F17)
# Security report F17 part B: the names each app reads from SECRETS_TARGET, by contract [service].name, equal to the
# app's own list (part A). In production these leave the env file's lines for files of their own; any other line
# of <home>/secrets/<service>.env stays an environment variable. Keep each equal to its app's list:
#   backend  StartupSettings.SECRETS        worker  settings.FILE_SECRETS        frontend  settings.ts FILE_SECRETS
SECRET_FILES: dict[str, tuple[str, ...]] = {
    "backend": ("GMSHIELD_DB_PASSWORD", "GMSHIELD_REDIS_PASSWORD", "GMSHIELD_VAULT_MASTER_KEY",
                "GMSHIELD_VAULT_INDEX_KEY", "GMSHIELD_GOOGLE_CLIENT_ID", "GMSHIELD_GOOGLE_CLIENT_SECRET",
                "GMSHIELD_FRONTEND_CREDENTIAL", "GMSHIELD_WORKER_CREDENTIAL", "GMSHIELD_MAIL_APP_PASSWORD",
                "GMSHIELD_VAULT_PREVIOUS_MASTER_KEY"),
    "worker": ("GMSHIELD_WORKER_CREDENTIAL", "GMSHIELD_REDIS_PASSWORD", "GMSHIELD_QDRANT_API_KEY",
               "GMSHIELD_AZURE_OPENAI_API_KEY", "GMSHIELD_ANTHROPIC_API_KEY", "GMSHIELD_OPENAI_API_KEY"),
    "frontend": ("GMSHIELD_FRONTEND_CREDENTIAL",),
}
RESERVED_ALIASES = ("app", "probe", "zap", *SERVICES)

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")          # mount names, networks, users, stages
_ENV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# URL paths reach the probe's `sh -c` command inside single quotes: no quote, space, backslash, `$` or
# backtick may appear, so the quoting cannot be broken (`;`, `&` and `?` are harmless inside it).
_URL_PATH = re.compile(r"/[A-Za-z0-9._~%:@+,;=/-]*(\?[A-Za-z0-9._~%:@+,;=/&?-]*)?")
_CPUS = re.compile(r"[0-9]+(\.[0-9]+)?")
# One header line: an HTTP token as the name, then printable ASCII (no CR, LF or other control character).
_AUTH_HEADER = re.compile(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?)")
_ALIAS = re.compile(r"[a-z0-9][a-z0-9-]*")
_PLAIN_PATH = re.compile(r"/[A-Za-z0-9._~%:@+,;=/-]*")      # a URL path without a query ([dast.sign_in].keep_out)
_PATH = re.compile(r"/[A-Za-z0-9_./-]*")                   # absolute container paths, no ':' or ','
_TMPFS = re.compile(r"/[A-Za-z0-9_./-]*(:[A-Za-z0-9_=,.-]+)?")
_MEMORY = re.compile(r"([1-9][0-9]*)([bkmg]?)")
MIN_MEMORY = 6 * 1024 * 1024                               # Docker refuses less than 6 MiB
MIN_CPUS = 0.01
# [deploy].pids_limit (docker --pids-limit): the processes and threads one container may hold. Without the key a
# container still gets DEFAULT_PIDS_LIMIT; measured live on 2026-12-05: backend 50, frontend 11, worker 10.
DEFAULT_PIDS_LIMIT = 1024
MIN_PIDS_LIMIT = 16
MAX_PIDS_LIMIT = 32768
_USER = re.compile(r"[A-Za-z0-9_.-]+(:[A-Za-z0-9_.-]+)?")
_CAP = re.compile(r"[A-Z][A-Z_]*")


@dataclass(frozen=True)
class Mount:
    name: str          # source: Docker volume gmshield-<service>-<name> (production), a run-labelled one (staging)
    target: str        # absolute path inside the container
    read_only: bool = False


@dataclass(frozen=True)
class Companion:
    target: str        # Dockerfile stage built and run beside the app in staging
    alias: str         # its name on the run's network


SIGN_IN_KINDS = ("google-stand-in", "header")


@dataclass(frozen=True)
class SignIn:
    """[dast.sign_in] (Story 10.8 part B): how the active staging scan signs in. Never used in production."""
    kind: str                                       # "google-stand-in" or "header"
    check_path: str                                 # GET with the session must answer 200, before and after the scan
    keep_out: tuple[str, ...] = ()                  # paths ZAP requests without the session
    header_name: str = ""                           # kind "header" only
    header_value: str = field(default="", repr=False)   # never printed


@dataclass
class Contract:
    """What an app repo tells the pipeline, from .gmshield/pipeline.toml (all optional)."""
    present: bool = False
    service: str = ""
    port: int = 0                 # HTTP port inside the container; 0 = no HTTP (no DAST)
    health_path: str = "/"
    health_scheme: str = "http"   # "https": probes verify the app's certificate against ca.crt
    dockerfile: str = "Dockerfile"
    context: str = "."
    test_target: str = "test"     # Dockerfile stage that runs unit tests
    dast_path: str = "/"
    openapi: str = ""             # e.g. /v3/api-docs -> ZAP API scan on develop
    dast_auth_name: str = ""      # [dast].auth_header "Name: value": every ZAP request carries it
    dast_auth_value: str = ""     # never printed (ContractError, summary and command lines alike)
    dast_sign_in: SignIn | None = None   # [dast.sign_in]: the active staging scan signs in; None = it does not
    dast_public_url: str = ""     # [dast].public_url "https://<host>": main also scans it through the internet (D8)
    host_port: int = 0            # 127.0.0.1:<host_port> in production; 0 = not published
    env: dict = field(default_factory=dict)
    self_update: bool = False     # GMshield-pipeline only: deploying = updating the runner itself
    # [deploy]: resources, placement and hardening (production and staging alike)
    memory: str = ""              # e.g. "512m"; "" = no limit
    cpus: str = ""                # e.g. "1.5"; "" = no limit
    pids_limit: int = DEFAULT_PIDS_LIMIT   # processes and threads the container may hold; every container has one
    slice: str = ""               # production cgroup slice; "" = Docker's default
    networks: list[str] = field(default_factory=list)   # production networks; [] = the pipeline's prod network
    mounts: list[Mount] = field(default_factory=list)    # Docker named volumes, never host paths
    tmpfs: list[str] = field(default_factory=list)
    certs: bool = False           # <home>/certs/<service>/ read-only at CERTS_TARGET
    read_only: bool = False
    user: str = ""
    cap_drop: list[str] = field(default_factory=list)
    # [staging]
    staging_env: dict = field(default_factory=dict)
    staging_services: list[str] = field(default_factory=list)
    companions: list[Companion] = field(default_factory=list)
    # [nfr1] (Story 1.7): the NFR-1 gate seeds a known text through these routes in staging
    nfr1: bool = False
    nfr1_seed_path: str = ""      # POST {"text": ...} -> {"id": ...}
    nfr1_readback_path: str = ""  # GET, with {id} replaced -> a JSON object whose every value is the text
    # [test]
    integration_target: str = ""  # Dockerfile stage run as integration tests; "" = stage skipped
    test_services: list[str] = field(default_factory=list)
    dockerfile_stages: list[str] = field(default_factory=list)
    has_dockerfile: bool = False

    @property
    def http(self) -> bool:
        return self.port > 0

    @property
    def hardened(self) -> bool:
        """Any hardening option set: then no-new-privileges is added as well."""
        return self.read_only or bool(self.user) or bool(self.cap_drop)

    def prod_networks(self, s: Settings) -> list[str]:
        return list(self.networks) or [s.prod_network]


_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*\S+(?:\s+AS\s+([A-Za-z0-9_.-]+))?", re.IGNORECASE | re.MULTILINE)


def _table(data: dict, key: str) -> dict:
    v = data.get(key, {})
    if not isinstance(v, dict):
        raise ContractError(f"[{key}] must be a table")
    return v


def _str(t: dict, sect: str, key: str, default: str, pattern: re.Pattern | None = None) -> str:
    v = t.get(key, default)
    if not isinstance(v, str):
        raise ContractError(f"[{sect}].{key} must be a string")
    if v and pattern is not None and not pattern.fullmatch(v):
        raise ContractError(f"[{sect}].{key} = {v!r} is not allowed")
    return v


def _bool(t: dict, sect: str, key: str) -> bool:
    v = t.get(key, False)
    if not isinstance(v, bool):
        raise ContractError(f"[{sect}].{key} must be true or false")
    return v


def _list(t: dict, sect: str, key: str) -> list:
    v = t.get(key, [])
    if not isinstance(v, list):
        raise ContractError(f"[{sect}].{key} must be a list")
    return v


def _strings(t: dict, sect: str, key: str, pattern: re.Pattern) -> list[str]:
    out = []
    for v in _list(t, sect, key):
        if not isinstance(v, str) or not pattern.fullmatch(v) or ".." in v:
            raise ContractError(f"[{sect}].{key}: {v!r} is not allowed")
        out.append(v)
    return out


def _env(t: dict, sect: str) -> dict:
    v = t.get("env", {})
    if not isinstance(v, dict):
        raise ContractError(f"[{sect}].env must be a table")
    for k, x in v.items():
        if not _ENV_KEY.fullmatch(k):
            raise ContractError(f"[{sect}].env: {k!r} is not a variable name ([A-Za-z_][A-Za-z0-9_]*)")
        if k == MODE_VAR:
            raise ContractError(f"[{sect}].env.{MODE_VAR}: set by the pipeline only, never in a contract")
        if isinstance(x, (dict, list)):
            raise ContractError(f"[{sect}].env.{k} must be a plain value")
    return {k: str(x) for k, x in v.items()}


def _port(t: dict, sect: str, key: str) -> int:
    v = t.get(key, 0)
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 65535:
        raise ContractError(f"[{sect}].{key} = {v!r}: an integer from 0 to 65535")
    return v


def _url_path(t: dict, sect: str, key: str) -> str:
    v = t.get(key, "/")
    if not isinstance(v, str) or not _URL_PATH.fullmatch(v):
        raise ContractError(f"[{sect}].{key} = {v!r}: a URL path such as \"/health\" "
                            "(letters, digits and ._~%:@+,;=/- only)")
    return v


_PUBLIC_URL = re.compile(r"https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)/?")


def _public_url(t: dict) -> str:
    """[dast].public_url (launch step D8): "" when absent, else "https://<host>" without a port or a path."""
    v = t.get("public_url", "")
    if v == "":
        return ""
    m = _PUBLIC_URL.fullmatch(v) if isinstance(v, str) else None
    if not m or "." not in m.group(1) or len(m.group(1)) > 253:
        raise ContractError(f"[dast].public_url = {v!r}: the public address as \"https://<host>\" "
                            "(a lower-case dotted host name, no port, path or query)")
    return f"https://{m.group(1)}"


def _auth_header(t: dict) -> tuple[str, str]:
    """[dast].auth_header: ("", "") when absent; the value never appears in an error."""
    v = t.get("auth_header", "")
    if v == "":
        return "", ""
    m = _AUTH_HEADER.fullmatch(v) if isinstance(v, str) else None
    if not m:
        raise ContractError("[dast].auth_header: one header line \"Name: value\" (an HTTP token as the name, "
                            "printable ASCII as the value, no line break)")
    return m.group(1), m.group(2)


def _sign_in(dast: dict) -> SignIn | None:
    """[dast.sign_in]: None when absent. Errors name the key, never a value (the header may hold a session)."""
    if "sign_in" not in dast:
        return None
    t = dast["sign_in"]
    sect = "[dast.sign_in]"
    if not isinstance(t, dict):
        raise ContractError(f"{sect} must be a table")
    unknown = set(t) - {"kind", "header", "check_path", "keep_out"}
    if unknown:
        raise ContractError(f"{sect}: unknown key {sorted(unknown)[0]!r} (known: kind, header, check_path, keep_out)")
    kind = t.get("kind")
    if kind not in SIGN_IN_KINDS:
        raise ContractError(f"{sect}.kind: one of {', '.join(repr(k) for k in SIGN_IN_KINDS)}")
    name = value = ""
    if kind == "header":
        m = _AUTH_HEADER.fullmatch(t["header"]) if isinstance(t.get("header"), str) else None
        if not m:
            raise ContractError(f"{sect}.header: required with kind \"header\", one header line \"Name: value\" "
                                "(an HTTP token as the name, printable ASCII as the value, no line break)")
        name, value = m.group(1), m.group(2)
    elif "header" in t:
        raise ContractError(f"{sect}.header: not allowed with kind \"google-stand-in\" (the session is its own)")
    check = t.get("check_path")
    if not isinstance(check, str) or not _PLAIN_PATH.fullmatch(check) or ".." in check:
        raise ContractError(f"{sect}.check_path: required, a URL path without a query such as \"/api/v1/account\" "
                            "(letters, digits and ._~%:@+,;=/- only; \"..\" is refused)")
    keep_out = t.get("keep_out", [])
    if not isinstance(keep_out, list) or \
            any(not isinstance(p, str) or not _PLAIN_PATH.fullmatch(p) or ".." in p for p in keep_out):
        raise ContractError(f"{sect}.keep_out: a list of URL paths without a query, such as [\"/api/v1/session\"] "
                            "(\"..\" is refused)")
    return SignIn(kind, check, tuple(dict.fromkeys(keep_out)), name, value)


def _path_char(ch: str) -> str:
    """One character of a kept-out path: itself, or its %XX encoding with the hex digits in either case."""
    literal = ch if ch.isalnum() else "\\" + ch
    code = "".join(f"[{d.lower()}{d}]" if d.isalpha() else d for d in f"{ord(ch):02X}")
    return f"(?:{literal}|%{code})"


_SLASHES = "(?:/|%2[fF])+"            # one or more slashes, each maybe encoded
_PARAM = "(?:;[^/?#]*)?"              # an optional ";..." path parameter after a segment


def _path_regex(path: str) -> str:
    """A kept-out path as the backend may still read it after normalising: each character as itself or encoded,
    one or more slashes for each "/", an optional ";..." after each segment, and an optional trailing slash."""
    segments = path.split("/")[1:]
    body = "".join(_SLASHES + "".join(_path_char(ch) for ch in seg) + _PARAM for seg in segments if seg)
    return (body or _SLASHES) + f"(?:{_SLASHES}{_PARAM})?"


def keep_out_regex(paths: Sequence[str]) -> str:
    """ZAP's replacer `url` regex for every URL except the paths kept out, with or without a query or fragment, on any
    host, port and scheme, also in the spellings the backend normalises (see _path_regex). The replacer matches the
    whole URL (Java Matcher.matches); the pattern is anchored and uses only what Java and Python read alike (a
    lookahead, classes, escapes of non-letters), so Python's re.fullmatch behaves as ZAP does."""
    if not paths:
        return ".*"
    alts = "|".join(_path_regex(p) for p in sorted(paths, key=len, reverse=True))
    return rf"^(?![A-Za-z][A-Za-z0-9+.-]*://[^/?#]*(?:{alts})(?:[?#].*)?$).*$"


def _target(v: str) -> str:
    """A container path as Docker sees it: repeated slashes and '.' segments do not count."""
    return posixpath.normpath(re.sub(r"/+", "/", v))


def _memory(t: dict) -> str:
    v = _str(t, "deploy", "memory", "", None).lower()           # Docker accepts 512M as 512m
    if v:
        m = _MEMORY.fullmatch(v)
        unit = {"": 1, "b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}
        if not m or int(m.group(1)) * unit[m.group(2)] < MIN_MEMORY:
            raise ContractError(f"[deploy].memory = {v!r}: a size such as \"512m\", at least 6m")
    return v


def _cpus(t: dict) -> str:
    v = t.get("cpus", "")
    if v == "":
        return ""
    if isinstance(v, bool) or not isinstance(v, (int, float, str)) or \
            (isinstance(v, str) and not _CPUS.fullmatch(v)):
        raise ContractError(f"[deploy].cpus = {v!r}: a number such as 1.5")
    f = float(v)
    if not math.isfinite(f) or not MIN_CPUS <= f <= 64:
        raise ContractError(f"[deploy].cpus = {v!r}: from {MIN_CPUS} to 64")
    return format(round(f, 2), "g")


def _pids_limit(t: dict) -> int:
    v = t.get("pids_limit", DEFAULT_PIDS_LIMIT)
    if isinstance(v, bool) or not isinstance(v, int) or not MIN_PIDS_LIMIT <= v <= MAX_PIDS_LIMIT:
        raise ContractError(f"[deploy].pids_limit = {v!r}: a whole number from {MIN_PIDS_LIMIT} to {MAX_PIDS_LIMIT}")
    return v


def _services(t: dict, sect: str) -> list[str]:
    out = []
    for v in _list(t, sect, "services"):
        if v not in SERVICES:
            raise ContractError(f"[{sect}].services: unknown service {v!r} (known: {', '.join(SERVICES)})")
        if v not in out:
            out.append(v)
    return out


def _parse(c: Contract, data: dict) -> None:
    svc, build = _table(data, "service"), _table(data, "build")
    dast, deploy = _table(data, "dast"), _table(data, "deploy")
    staging, test = _table(data, "staging"), _table(data, "test")
    nfr1 = _table(data, "nfr1")
    name = svc.get("name", c.service)
    if not isinstance(name, str):
        raise ContractError("[service].name must be a string")
    c.service = re.sub(r"[^a-z0-9-]", "-", name.lower())
    if not c.service.strip("-"):
        raise ContractError(f"[service].name = {name!r}: needs at least one letter or digit")
    c.port = _port(svc, "service", "port")
    c.health_path = _url_path(svc, "service", "health_path")
    c.health_scheme = _str(svc, "service", "health_scheme", "http")
    if c.health_scheme not in ("http", "https"):
        raise ContractError(f"[service].health_scheme = {c.health_scheme!r}: use \"http\" or \"https\"")
    c.dockerfile = str(build.get("dockerfile", "Dockerfile"))
    c.context = str(build.get("context", "."))
    c.test_target = str(build.get("test_target", "test"))
    c.dast_path = _url_path(dast, "dast", "path")
    c.openapi = str(dast.get("openapi", ""))
    c.dast_auth_name, c.dast_auth_value = _auth_header(dast)
    c.dast_sign_in = _sign_in(dast)
    c.dast_public_url = _public_url(dast)
    c.host_port = _port(deploy, "deploy", "host_port")
    c.env = _env(deploy, "deploy")
    c.self_update = bool(deploy.get("self_update", False))

    c.memory = _memory(deploy)
    c.cpus = _cpus(deploy)
    c.pids_limit = _pids_limit(deploy)
    c.slice = _str(deploy, "deploy", "slice", "")
    if c.slice and c.slice not in SLICES:
        raise ContractError(f"[deploy].slice: unknown slice {c.slice!r} (allowed: {', '.join(SLICES)})")
    c.networks = _strings(deploy, "deploy", "networks", _NAME)
    for n in c.networks:
        if n in ("host", "none"):
            raise ContractError(f"[deploy].networks: {n!r} is not allowed")
        if n == TUNNEL_NETWORK:
            raise ContractError(f"[deploy].networks: {n!r} is cloudflared's alone (a Compose service of "
                                "infra/compose.yaml): no app joins it")
    if len(set(c.networks)) != len(c.networks):
        raise ContractError("[deploy].networks: a network is listed twice")
    c.tmpfs = _strings(deploy, "deploy", "tmpfs", _TMPFS)
    for t in c.tmpfs:
        if _target(t.split(":", 1)[0]) == "/":
            raise ContractError(f"[deploy].tmpfs: {t!r} would cover the whole filesystem")
    c.certs = _bool(deploy, "deploy", "certs")
    c.read_only = _bool(deploy, "deploy", "read_only")
    c.user = _str(deploy, "deploy", "user", "", _USER)
    c.cap_drop = _strings(deploy, "deploy", "cap_drop", _CAP)
    for i, m in enumerate(_list(deploy, "deploy", "mounts")):
        key = f"[deploy].mounts[{i}]"
        if not isinstance(m, dict) or set(m) - {"name", "target", "read_only"}:
            raise ContractError(f"{key} must be a table with name, target and optionally read_only")
        name, target, ro = m.get("name"), m.get("target"), m.get("read_only", False)
        if not isinstance(name, str) or not _NAME.fullmatch(name) or ".." in name:
            raise ContractError(f"{key}.name = {name!r}: a plain name, never a path")
        if not isinstance(target, str) or not _PATH.fullmatch(target) or ".." in target or _target(target) == "/":
            raise ContractError(f"{key}.target = {target!r}: an absolute path inside the container")
        if not isinstance(ro, bool):
            raise ContractError(f"{key}.read_only must be true or false")
        c.mounts.append(Mount(name, target, ro))
    if len({m.name for m in c.mounts}) != len(c.mounts):
        raise ContractError("[deploy].mounts: a name is used twice")
    targets = [("[deploy].mounts", m.target) for m in c.mounts] + \
        [("[deploy].tmpfs", t.split(":", 1)[0]) for t in c.tmpfs] + \
        ([("[deploy].certs", CERTS_TARGET)] if c.certs else [])
    seen: dict[str, str] = {}
    for key, t in targets:
        n = _target(t)
        if n in seen:
            raise ContractError(f"{key}: target {t!r} is already used by {seen[n]}")
        seen[n] = key
    if c.health_scheme == "https" and not c.certs:
        raise ContractError("[service].health_scheme = \"https\" needs [deploy].certs = true")

    c.staging_env = _env(staging, "staging")
    c.staging_services = _services(staging, "staging")
    for i, comp in enumerate(_list(staging, "staging", "companions")):
        key = f"[staging].companions[{i}]"
        if not isinstance(comp, dict) or set(comp) - {"target", "alias"}:
            raise ContractError(f"{key} must be a table with target and alias")
        target, alias = comp.get("target"), comp.get("alias")
        if not isinstance(target, str) or not _NAME.fullmatch(target):
            raise ContractError(f"{key}.target = {target!r} is not a Dockerfile stage name")
        if not isinstance(alias, str) or not _ALIAS.fullmatch(alias) or alias in RESERVED_ALIASES:
            raise ContractError(f"{key}.alias = {alias!r} is not allowed")
        c.companions.append(Companion(target.lower(), alias))
    if len({x.alias for x in c.companions}) != len(c.companions):
        raise ContractError("[staging].companions: an alias is used twice")

    c.integration_target = _str(test, "test", "target", "", _NAME).lower()
    c.test_services = _services(test, "test")

    if "nfr1" in data:
        _nfr1(c, nfr1)


NFR1_ID = "{id}"


def _nfr1(c: Contract, t: dict) -> None:
    """[nfr1]: both routes are required, and the gate runs in the staging copy (an HTTP port is needed)."""
    unknown = set(t) - {"seed_path", "readback_path"}
    if unknown:
        raise ContractError(f"[nfr1]: unknown key {sorted(unknown)[0]!r} (known: seed_path, readback_path)")
    for key in ("seed_path", "readback_path"):
        if key not in t:
            raise ContractError(f"[nfr1].{key} is required")
    c.nfr1_seed_path = _url_path(t, "nfr1", "seed_path")
    readback = t["readback_path"]
    if not isinstance(readback, str) or readback.count(NFR1_ID) != 1 or \
            not _URL_PATH.fullmatch(readback.replace(NFR1_ID, "id")):
        raise ContractError(f"[nfr1].readback_path = {readback!r}: a URL path with {NFR1_ID} once, "
                            "e.g. \"/internal/v1/probe/{id}\"")
    c.nfr1_readback_path = readback
    if not c.http:
        raise ContractError("[nfr1] needs [service].port: the gate seeds through the staging copy's HTTP routes")
    c.nfr1 = True


def default_service(repo_name: str) -> str:
    """The service name a repository has unless its contract sets [service].name: the production container is
    gmshield-<service>. `redeploy` finds the container by this name before it can read any contract."""
    return re.sub(r"^gmshield-", "", repo_name.lower())


def load_contract(src: Path, repo_name: str) -> Contract:
    """Raises ContractError when the contract asks for something the pipeline refuses."""
    c = Contract(service=default_service(repo_name))
    path = src / ".gmshield" / "pipeline.toml"
    if path.is_file():
        try:
            data = read_toml(path)
        except tomllib.TOMLDecodeError as e:
            raise ContractError(f".gmshield/pipeline.toml is not valid TOML: {e}") from None
        c.present = True
        try:
            _parse(c, data)
        except (TypeError, ValueError) as e:
            if isinstance(e, ContractError):
                raise
            raise ContractError(f".gmshield/pipeline.toml: {e}") from None
    df = (src / c.context / c.dockerfile).resolve()
    if df.is_file() and src.resolve() in df.parents:
        c.has_dockerfile = True
        c.dockerfile_stages = [m.group(1).lower() for m in _FROM.finditer(df.read_text(errors="replace"))
                               if m.group(1)]
        wanted = [(f"[staging].companions[{i}].target", x.target) for i, x in enumerate(c.companions)]
        if c.integration_target:
            wanted.append(("[test].target", c.integration_target))
        for key, stage in wanted:
            if stage not in c.dockerfile_stages:
                raise ContractError(f"{key} = {stage!r}: the Dockerfile has no such stage")
    return c


def volume_name(c: Contract, m: Mount, run_id: str = "") -> str:
    """The Docker named volume behind a mount: fixed per service in production, per run in staging."""
    return f"gmshield-ci-{run_id}-{c.service}-{m.name}" if run_id else f"gmshield-{c.service}-{m.name}"


# ---------------------------------------------------------------- docker run arguments

PROD_STOP_TIMEOUT = 60   # seconds; see container_args
# The log the production container of each app keeps (security report F12): 5 files of 50 MB, where Docker's default
# on the server is 3 of 10 MB, so the trail the monitor's security.events check reads outlives a busy day. The driver
# is named for the container (a container option, not a daemon setting): the two options are json-file's, and with
# another default driver docker create would refuse them and every release would fail. Staging containers are
# throwaway and keep the daemon's default.
PROD_LOG_DRIVER = "json-file"
PROD_LOG_OPTS = ("max-size=50m", "max-file=5")


def container_args(c: Contract, s: Settings, role: str, *, name: str, image: str, network: str,
                   labels: Sequence[str] = (), env_file: Path | None = None, run_id: str = "",
                   certs_dir: Path | None = None, secrets_dir: Path | None = None, create: bool = False,
                   alias: str | None = "app", extra_env: dict | None = None) -> list[str]:
    """The one place that turns a contract into `docker run` (or `docker create`) arguments. Pure.

    role "production": the live container on `network` (the first of its networks); `create` makes it
    `docker create` so further networks can be connected before `docker start`.
    role "staging": the throwaway copy on a run's internal network, inside the CI slice, with
    GMSHIELD_MODE=test; `labels` are the run's labels; `alias` is its name on that network ("app" for the
    copy DAST attacks, the test-mode hostname in the end-to-end test, None for none); `extra_env` overrides
    the contract's variables there (the end-to-end test points a production address at its stand-in).
    Each mount is a Docker named volume (volume_name): `gmshield-<service>-<name>` in production, the
    run's throwaway volume in staging (`run_id`, created beforehand with the run's labels). `certs_dir`
    (the service's own certificates folder) is mounted read-only at CERTS_TARGET. `secrets_dir` (production only:
    the container's own folder of secret files, security report F17 part B) is mounted read-only at SECRETS_TARGET;
    staging runs in test mode, which refuses secret files.
    """
    verb = ["docker", "create"] if create else ["docker", "run"]
    detach = [] if create else ["-d"]
    if role == "production":
        # PROD_STOP_TIMEOUT: docker stop (a deploy), a restart and the host's shutdown give the app this long
        # after SIGTERM before SIGKILL, instead of Docker's 10 s: the backend first finishes its requests,
        # then sends the mails still queued (up to 20 s).
        cmd = [*verb, *detach, "--name", name, "--network", network, "--restart", "unless-stopped",
               "--stop-timeout", str(PROD_STOP_TIMEOUT), "--label", f"gmshield.service={c.service}", "--label", f"gmshield.sha={image.rsplit(':', 1)[-1]}"]
        if c.http and c.host_port:
            cmd += ["-p", f"127.0.0.1:{c.host_port}:{c.port}"]
        for k, v in c.env.items():
            cmd += ["-e", f"{k}={v}"]
        if env_file is not None:
            cmd += ["--env-file", str(env_file)]
    elif role == "staging":
        cmd = [*verb, "--name", name, *labels, "--cgroup-parent", s.ci_slice, *detach, "--network", network]
        for k, v in {**c.env, **c.staging_env, **(extra_env or {}), MODE_VAR: "test"}.items():
            cmd += ["-e", f"{k}={v}"]
        if alias:
            cmd += ["--network-alias", alias]
    else:
        raise ValueError(f"unknown role {role!r}")
    if secrets_dir is not None and role != "production":
        raise ValueError("a secrets folder is for production containers only (test mode refuses secret files)")
    # Never without one (security report F7): a runaway or hostile process cannot fork until the host has no
    # process left for the other containers.
    cmd += ["--pids-limit", str(c.pids_limit)]
    if role == "production":
        cmd += ["--log-driver", PROD_LOG_DRIVER]
        for opt in PROD_LOG_OPTS:
            cmd += ["--log-opt", opt]
    if c.read_only:
        cmd += ["--read-only"]
    if c.user:
        cmd += ["--user", c.user]
    for cap in c.cap_drop:
        cmd += ["--cap-drop", cap]
    if c.hardened:
        cmd += ["--security-opt", "no-new-privileges"]
    if c.memory:
        cmd += ["--memory", c.memory]
    if c.cpus:
        cmd += ["--cpus", c.cpus]
    if role == "production" and c.slice:
        cmd += ["--cgroup-parent", c.slice]
    for t in c.tmpfs:
        cmd += ["--tmpfs", t]
    if c.mounts and role == "staging" and not run_id:
        raise ValueError("staging mounts need the run id (their volumes are per run)")
    for m in c.mounts:
        cmd += ["-v", f"{volume_name(c, m, run_id if role == 'staging' else '')}:{m.target}:"
                      f"{'ro' if m.read_only else 'rw'}"]
    if certs_dir is not None:
        cmd += ["-v", f"{certs_dir}:{CERTS_TARGET}:ro"]
    if secrets_dir is not None:
        cmd += ["-v", f"{secrets_dir}:{SECRETS_TARGET}:ro"]
    return cmd + [image]
