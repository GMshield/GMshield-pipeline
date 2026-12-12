"""The pipeline contract: every option, its validation, the docker arguments it produces, and the
runtime behaviour around them (with Docker replaced by a recorder). Run: python3 -m unittest -v"""
import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from gmshield_ci import config, dockerops, gitops, pipeline, sonar, stages
from gmshield_ci.config import ContractError, container_args, load_contract

FIX = Path(__file__).parent / "fixtures"
SHA = "0123456789abcdef0123456789abcdef01234567"
RUN_ID = "20261113-120000-01234567"


def settings(home: Path = Path("/srv/ci"), **limits) -> config.Settings:
    return config.Settings(
        home=home, org="GMshield", branches=("develop", "main"), registry="localhost:5000",
        prod_network="gmshield-app", ci_slice="ci.slice", repos=[],
        images={"zap": "zap@sha256:1", "postgres": "postgres@sha256:2", "redis": "redis@sha256:3",
                "jdk27": "jdk@sha256:4", "sonar_scanner": "scanner@sha256:5"},
        semgrep_rulesets=[], limits=limits, gates={})


def contract_from(text: str, dockerfile: str | None = None, repo: str = "GMshield-x") -> config.Contract:
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ".gmshield").mkdir()
        (Path(d) / ".gmshield" / "pipeline.toml").write_text(text)
        if dockerfile is not None:
            (Path(d) / "Dockerfile").write_text(dockerfile)
        return load_contract(Path(d), repo)


def fixture_contract(name: str) -> config.Contract:
    return contract_from((FIX / "contracts" / f"{name}.toml").read_text(), repo=f"GMshield-{name}")


def prod_args(c, s=None, env_file=None, **kw):
    s = s or settings()
    return container_args(c, s, "production", name=f"gmshield-{c.service}",
                          image=f"localhost:5000/gmshield-{c.service}:{SHA}", network=c.prod_networks(s)[0],
                          env_file=env_file, **kw)


def staging_args(c, s=None, **kw):
    s = s or settings()
    labels = dockerops.Docker(s.ci_slice, RUN_ID, "inst").labels
    return container_args(c, s, "staging", name=f"gmshield-ci-{RUN_ID}-app", image=f"gmshield-ci/{c.service}:{SHA}",
                          network=f"gmshield-ci-{RUN_ID}", labels=labels, **kw)


# Security report F12, production only: json-file named for the container, 5 files of 50 MB.
LOG_ALLOWANCE = ["--log-driver", "json-file", "--log-opt", "max-size=50m", "--log-opt", "max-file=5"]


def old_prod(service, port, host_port, env=(), env_file=None):
    """Production arguments exactly as the pipeline built them before the contract grew, plus the process limit
    every container gets (security report F7) and the log allowance of every production one (F12)."""
    cmd = ["docker", "run", "-d", "--name", f"gmshield-{service}", "--network", "gmshield-app",
           "--restart", "unless-stopped", "--stop-timeout", "60",   # 60 s to stop since the mail queue
           "--label", f"gmshield.service={service}", "--label", f"gmshield.sha={SHA}"]
    if port and host_port:
        cmd += ["-p", f"127.0.0.1:{host_port}:{port}"]
    for k, v in env:
        cmd += ["-e", f"{k}={v}"]
    if env_file:
        cmd += ["--env-file", env_file]
    return cmd + ["--pids-limit", "1024", *LOG_ALLOWANCE, f"localhost:5000/gmshield-{service}:{SHA}"]


def old_staging(service, env=()):
    """Staging arguments as Docker.run built them before, plus two additions: GMSHIELD_MODE=test and the process
    limit every container gets."""
    cmd = ["docker", "run", "--name", f"gmshield-ci-{RUN_ID}-app", "--label", "gmshield-ci=1",
           "--label", "gmshield-ci.instance=inst", "--label", f"gmshield-ci.run={RUN_ID}",
           "--cgroup-parent", "ci.slice", "-d", "--network", f"gmshield-ci-{RUN_ID}"]
    for k, v in env:
        cmd += ["-e", f"{k}={v}"]
    return cmd + ["-e", "GMSHIELD_MODE=test", "--network-alias", "app", "--pids-limit", "1024",
                  f"gmshield-ci/{service}:{SHA}"]


# ------------------------------------------------------------------ today's contracts: unchanged arguments

class GoldenArgsTest(unittest.TestCase):
    def test_backend(self):
        c = fixture_contract("backend")
        self.assertEqual(prod_args(c), old_prod("backend", 8080, 8080))
        self.assertEqual(prod_args(c, env_file=Path("/srv/ci/secrets/backend.env")),
                         old_prod("backend", 8080, 8080, env_file="/srv/ci/secrets/backend.env"))
        self.assertEqual(staging_args(c), old_staging("backend"))

    def test_frontend(self):
        c = fixture_contract("frontend")
        self.assertEqual(prod_args(c), old_prod("frontend", 3000, 3000))
        self.assertEqual(staging_args(c), old_staging("frontend"))

    def test_worker(self):
        c = fixture_contract("worker")
        self.assertFalse(c.http)
        self.assertEqual(prod_args(c), old_prod("worker", 0, 0))

    def test_sample_app(self):
        c = load_contract(FIX / "sample-app", "GMshield-sample")
        self.assertEqual(prod_args(c), old_prod("sample", 8080, 18080))
        self.assertEqual(staging_args(c), old_staging("sample"))

    def test_env_order_is_kept(self):
        c = contract_from('[service]\nname="x"\nport=80\n[deploy]\nenv={ B = "2", A = "1" }\n')
        self.assertEqual(prod_args(c), old_prod("x", 80, 0, env=[("B", "2"), ("A", "1")]))
        self.assertEqual(staging_args(c), old_staging("x", env=[("B", "2"), ("A", "1")]))

    def test_staging_matches_docker_run_of_before(self):
        """The old staging call went through Docker.run; replay it and compare."""
        c = fixture_contract("backend")
        seen = []
        with mock.patch.object(dockerops, "sh", lambda cmd, *a, **k: seen.append(cmd) or 0):
            dockerops.Docker("ci.slice", RUN_ID, "inst").run(
                "app", f"gmshield-ci/backend:{SHA}", [], log=Path("/dev/null"), timeout=120,
                network=f"gmshield-ci-{RUN_ID}", env=dict(c.env), user=None, detach=True,
                extra=["--network-alias", "app"])
        new = staging_args(c)
        i = new.index("GMSHIELD_MODE=test")
        new = new[:i - 1] + new[i + 1:]
        j = new.index("--pids-limit")                 # the other addition since: every container's process limit
        self.assertEqual(new[:j] + new[j + 2:], seen[0])

    def test_template_shows_the_defaults(self):
        c = contract_from((config.RUNNER_DIR / "templates" / "pipeline.toml").read_text(), repo="GMshield-backend")
        d = config.Contract(present=True, service="backend")
        self.assertEqual(c, d)

    def test_defaults(self):
        c = fixture_contract("backend")
        self.assertEqual((c.health_scheme, c.memory, c.cpus, c.slice, c.networks, c.mounts, c.tmpfs, c.certs,
                          c.read_only, c.user, c.cap_drop, c.staging_env, c.staging_services, c.companions,
                          c.integration_target, c.test_services),
                         ("http", "", "", "", [], [], [], False, False, "", [], {}, [], [], "", []))
        self.assertEqual(c.prod_networks(settings()), ["gmshield-app"])


# ------------------------------------------------------------------ one test per option

HARDENED = '''
[service]
name = "api"
port = 8443
health_scheme = "https"
[deploy]
read_only = true
user = "10001:10001"
cap_drop = ["ALL"]
memory = "768m"
cpus = 1.5
slice = "containers.slice"
tmpfs = ["/tmp", "/run/app:size=16m"]
networks = ["gmshield-app", "gmshield-data"]
mounts = [{ name = "uploads", target = "/data/uploads" }, { name = "seed", target = "/seed", read_only = true }]
certs = true
'''


class OptionTest(unittest.TestCase):
    def opt(self, deploy: str, service: str = "port = 80"):
        return contract_from(f'[service]\nname="x"\n{service}\n[deploy]\n{deploy}\n')

    def extra(self, c, role="production", **kw):
        """The arguments an option adds after the ones every container gets."""
        base = (prod_args if role == "production" else staging_args)(contract_from('[service]\nname="x"\nport=80\n'))
        got = (prod_args if role == "production" else staging_args)(c, **kw)
        self.assertEqual(got[:len(base) - 1], base[:-1])
        self.assertEqual(got[-1], base[-1])
        return got[len(base) - 1:-1]

    def test_health_scheme(self):
        self.assertEqual(self.opt("certs = true", 'port = 80\nhealth_scheme = "https"').health_scheme, "https")
        with self.assertRaisesRegex(ContractError, r"\[service\].health_scheme"):
            self.opt("", 'port = 80\nhealth_scheme = "ftp"')
        with self.assertRaisesRegex(ContractError, "needs \\[deploy\\].certs"):
            self.opt("", 'port = 80\nhealth_scheme = "https"')

    def test_memory(self):
        self.assertEqual(self.extra(self.opt('memory = "512m"')), ["--memory", "512m"])
        for bad in ('"lots"', '"-1g"', "512"):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].memory"):
                self.opt(f"memory = {bad}")

    def test_cpus(self):
        self.assertEqual(self.extra(self.opt("cpus = 2")), ["--cpus", "2"])
        self.assertEqual(self.extra(self.opt("cpus = 0.5")), ["--cpus", "0.5"])
        for bad in ("0", "true", '"many"', "[1]"):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].cpus"):
                self.opt(f"cpus = {bad}")

    def limit(self, c, role="production"):
        args = (prod_args if role == "production" else staging_args)(c)
        return [args[i + 1] for i, a in enumerate(args) if a == "--pids-limit"]

    def test_pids_limit(self):
        """Security report F7: a contract may set its own limit; production and staging get the same one."""
        c = self.opt("pids_limit = 300")
        self.assertEqual(c.pids_limit, 300)
        self.assertEqual((self.limit(c), self.limit(c, "staging")), (["300"], ["300"]))
        for edge in (16, 32768):
            self.assertEqual(self.limit(self.opt(f"pids_limit = {edge}")), [str(edge)])

    def test_every_container_has_a_pids_limit_even_without_the_key(self):
        c = self.opt("")
        self.assertEqual(c.pids_limit, config.DEFAULT_PIDS_LIMIT)
        self.assertEqual((self.limit(c), self.limit(c, "staging")), (["1024"], ["1024"]))
        for name in ("backend", "frontend", "worker"):            # today's contracts: no key, limited all the same
            self.assertEqual(self.limit(fixture_contract(name)), ["1024"], name)

    def test_every_production_container_keeps_5_log_files_of_50_mb_and_staging_keeps_the_default(self):
        """Security report F12: no contract key; today's contracts and an empty one get the same allowance, and
        without it the arguments are the ones of before."""
        for c in (self.opt(""), *(fixture_contract(name) for name in ("backend", "frontend", "worker"))):
            for args in (prod_args(c), prod_args(c, create=True)):
                self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "--log-opt"],
                                 ["max-size=50m", "max-file=5"], c.service)
                i = args.index("--log-driver")                    # named, so the daemon's default cannot refuse them
                self.assertEqual(args[i - 2:i], ["--pids-limit", "1024"])
                self.assertEqual(args[i:i + 6], LOG_ALLOWANCE)
                self.assertEqual(args.count("--log-driver"), 1)
        for c in (self.opt(""), fixture_contract("backend")):
            self.assertNotIn("--log-opt", staging_args(c))
            self.assertNotIn("--log-driver", staging_args(c))

    def test_a_bad_pids_limit_is_refused(self):
        for bad in ("0", "-1", "15", "32769", '"300"', "300.0", "0.5", "true", "[300]", '""'):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].pids_limit", msg=bad):
                self.opt(f"pids_limit = {bad}")

    def test_slice(self):
        self.assertEqual(self.extra(self.opt('slice = "ai.slice"')), ["--cgroup-parent", "ai.slice"])
        self.assertEqual(self.extra(self.opt('slice = "ai.slice"'), "staging"), [])   # staging: CI slice only
        for bad in ("ci.slice", "system.slice", "../x"):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].slice.*unknown slice"):
                self.opt(f'slice = "{bad}"')

    def test_networks(self):
        c = self.opt('networks = ["gmshield-app", "gmshield-data"]')
        self.assertEqual(c.prod_networks(settings()), ["gmshield-app", "gmshield-data"])
        args = prod_args(c, create=True)
        self.assertEqual(args[:3], ["docker", "create", "--name"])
        self.assertNotIn("-d", args)
        self.assertEqual(args[args.index("--network") + 1], "gmshield-app")
        self.assertEqual(staging_args(c)[staging_args(c).index("--network") + 1], f"gmshield-ci-{RUN_ID}")
        for bad in ('["host"]', '["none"]', '["a", "a"]', '["a b"]', '[1]', '"net"', '["gmshield-app", "gmshield-tunnel"]'):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].networks"):
                self.opt(f"networks = {bad}")
        with self.assertRaisesRegex(ContractError, r"'gmshield-tunnel' is cloudflared's alone"):
            self.opt('networks = ["gmshield-tunnel"]')

    def test_mounts(self):
        c = self.opt('mounts = [{ name = "uploads", target = "/data" }, { name = "seed", target = "/s", read_only = true }]')
        self.assertEqual(self.extra(c), ["-v", "gmshield-x-uploads:/data:rw", "-v", "gmshield-x-seed:/s:ro"])
        self.assertEqual(self.extra(c, "staging", run_id=RUN_ID),
                         ["-v", f"gmshield-ci-{RUN_ID}-x-uploads:/data:rw", "-v", f"gmshield-ci-{RUN_ID}-x-seed:/s:ro"])
        for bad in ('"../etc"', '"a/b"', '"/abs"', '".."', '"a..b"', "1"):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].mounts\[0\].name"):
                self.opt(f'mounts = [{{ name = {bad}, target = "/data" }}]')
        for bad in ('"data"', '"/"', '"/."', '"//"', '"/./"', '"/a/../b"', '"/a:rw"', '"/a,b"'):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].mounts\[0\].target"):
                self.opt(f'mounts = [{{ name = "d", target = {bad} }}]')
        with self.assertRaisesRegex(ContractError, r"mounts\[0\]"):
            self.opt('mounts = [{ name = "d", target = "/d", source = "/etc" }]')
        with self.assertRaisesRegex(ContractError, "used twice"):
            self.opt('mounts = [{ name = "d", target = "/d" }, { name = "d", target = "/e" }]')

    def test_tmpfs(self):
        self.assertEqual(self.extra(self.opt('tmpfs = ["/tmp", "/run:size=16m,mode=1777"]')),
                         ["--tmpfs", "/tmp", "--tmpfs", "/run:size=16m,mode=1777"])
        for bad in ('["tmp"]', '["/a b"]', '[3]'):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].tmpfs"):
                self.opt(f"tmpfs = {bad}")

    def test_certs(self):
        c = self.opt("certs = true")
        self.assertEqual(self.extra(c, certs_dir=Path("/srv/ci/certs")),
                         ["-v", "/srv/ci/certs:/run/gmshield/certs:ro"])
        with self.assertRaisesRegex(ContractError, r"\[deploy\].certs"):
            self.opt('certs = "yes"')

    def test_read_only(self):
        self.assertEqual(self.extra(self.opt("read_only = true")),
                         ["--read-only", "--security-opt", "no-new-privileges"])
        with self.assertRaisesRegex(ContractError, r"\[deploy\].read_only"):
            self.opt("read_only = 1")

    def test_user(self):
        self.assertEqual(self.extra(self.opt('user = "10001:10001"')),
                         ["--user", "10001:10001", "--security-opt", "no-new-privileges"])
        for bad in ('"a b"', '"1:2:3"', "10001"):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].user"):
                self.opt(f"user = {bad}")

    def test_cap_drop(self):
        self.assertEqual(self.extra(self.opt('cap_drop = ["ALL"]')),
                         ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"])
        for bad in ("[1]", '["all"]', '["NET_RAW --privileged"]', '"ALL"'):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].cap_drop"):
                self.opt(f"cap_drop = {bad}")

    def test_no_privilege_escalation_options_exist(self):
        """Unknown [deploy] keys are not passed through: nothing can ask for --privileged or --cap-add."""
        c = self.opt('privileged = true\ncap_add = ["SYS_ADMIN"]\nnetwork_mode = "host"')
        joined = " ".join(prod_args(c) + staging_args(c))
        for flag in ("--privileged", "--cap-add", "--network host", "SYS_ADMIN"):
            self.assertNotIn(flag, joined)

    def test_staging_env(self):
        c = self.opt('env = { A = "prod" }\n[staging]\nenv = { A = "staging", B = "2" }')
        args = staging_args(c)
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "-e"],
                         ["A=staging", "B=2", "GMSHIELD_MODE=test"])
        self.assertNotIn("B=2", prod_args(c))

    def test_staging_services(self):
        c = self.opt('[staging]\nservices = ["postgres", "redis", "postgres"]')
        self.assertEqual(c.staging_services, ["postgres", "redis"])
        with self.assertRaisesRegex(ContractError, r"\[staging\].services: unknown service 'mysql'"):
            self.opt('[staging]\nservices = ["mysql"]')

    def test_staging_companions(self):
        c = self.opt('[[staging.companions]]\ntarget = "Stand-In-Backend"\nalias = "stand-in-backend"')
        self.assertEqual(c.companions, [config.Companion("stand-in-backend", "stand-in-backend")])
        for bad in ('target = "x"\nalias = "app"', 'target = "x"\nalias = "Bad_Alias"',
                    'target = "a b"\nalias = "x"', 'target = "x"'):
            with self.assertRaisesRegex(ContractError, r"\[staging\].companions\[0\]"):
                self.opt(f"[[staging.companions]]\n{bad}")

    def test_test_target_and_services(self):
        c = self.opt('[test]\ntarget = "integration"\nservices = ["postgres"]')
        self.assertEqual((c.integration_target, c.test_services), ("integration", ["postgres"]))
        with self.assertRaisesRegex(ContractError, r"\[test\].services"):
            self.opt('[test]\nservices = ["kafka"]')
        with self.assertRaisesRegex(ContractError, r"\[test\].target"):
            self.opt('[test]\ntarget = "../x"')

    def test_hardened_production_args(self):
        c = contract_from(HARDENED, repo="GMshield-api")
        args = prod_args(c, certs_dir=Path("/srv/ci/certs/api"), create=True)
        self.assertEqual(args, [
            "docker", "create", "--name", "gmshield-api", "--network", "gmshield-app", "--restart", "unless-stopped",
            "--stop-timeout", "60", "--label", "gmshield.service=api", "--label", f"gmshield.sha={SHA}",
            "--pids-limit", "1024", *LOG_ALLOWANCE,
            "--read-only", "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", "768m", "--cpus", "1.5", "--cgroup-parent", "containers.slice",
            "--tmpfs", "/tmp", "--tmpfs", "/run/app:size=16m",
            "-v", "gmshield-api-uploads:/data/uploads:rw", "-v", "gmshield-api-seed:/seed:ro",
            "-v", "/srv/ci/certs/api:/run/gmshield/certs:ro", f"localhost:5000/gmshield-api:{SHA}"])

    def test_staging_has_production_hardening_in_ci_slice(self):
        c = contract_from(HARDENED, repo="GMshield-api")
        args = staging_args(c, run_id=RUN_ID, certs_dir=Path("/w/certs"))
        for flag in ("--read-only", "--cap-drop", "--memory", "--cpus", "--tmpfs", "--security-opt"):
            self.assertIn(flag, args)
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "--cgroup-parent"], ["ci.slice"])

    def test_staging_mounts_need_the_run(self):
        c = self.opt('mounts = [{ name = "d", target = "/d" }]')
        with self.assertRaises(ValueError):
            staging_args(c)


class ReviewPatchTest(unittest.TestCase):
    """Validation added after the first review: each refusal names its key."""
    def opt(self, deploy: str = "", service: str = "port = 80", rest: str = "", dockerfile=None):
        return contract_from(f'[service]\nname="x"\n{service}\n[deploy]\n{deploy}\n{rest}', dockerfile)

    def test_env_keys_must_be_variable_names(self):
        for sect in ("deploy", "staging"):
            for bad in ('"GMSHIELD_MODE=prod"', '"A B"', '"1A"', '"A-B"', '""'):
                with self.assertRaisesRegex(ContractError, rf"\[{sect}\].env"):
                    self.opt(rest=f"[{sect}]\nenv = {{ {bad} = \"x\" }}" if sect == "staging" else "",
                             deploy=f"env = {{ {bad} = \"x\" }}" if sect == "deploy" else "")
        with self.assertRaisesRegex(ContractError, r"\[deploy\].env.A must be a plain value"):
            self.opt('env = { A = [1] }')
        self.assertEqual(self.opt('env = { _A1 = 1 }').env, {"_A1": "1"})

    def test_cpus_minimum_and_normalised(self):
        for given, want in (("0.01", "0.01"), ('"1.50"', "1.5"), ("2.0", "2"), ('"3"', "3"), ("64", "64")):
            self.assertEqual(self.opt(f"cpus = {given}").cpus, want)
        for bad in ("0.0001", "0.009", '" 2"', '"1e1"', '"inf"', "inf", "nan", "65", "-1"):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].cpus"):
                self.opt(f"cpus = {bad}")

    def test_memory_minimum(self):
        for ok in ('"6m"', '"6291456"', '"6144k"', '"1g"', '"512m"'):
            self.assertEqual(self.opt(f"memory = {ok}").memory, ok.strip('"'))
        self.assertEqual((self.opt('memory = "512M"').memory, self.opt('memory = "1G"').memory), ("512m", "1g"))
        for bad in ('"1b"', '"5m"', '"6291455"', '" 512m"', '"512mb"', '"0m"', '"5M"'):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].memory"):
                self.opt(f"memory = {bad}")

    def test_duplicate_or_root_targets(self):
        cases = [
            ('mounts = [{ name = "a", target = "/d" }, { name = "b", target = "/d/" }]', r"\[deploy\].mounts: target"),
            ('mounts = [{ name = "a", target = "/d" }]\ntmpfs = ["/d:size=1m"]', r"\[deploy\].tmpfs: target '/d'"),
            ('tmpfs = ["/t", "//t"]', r"\[deploy\].tmpfs: target"),
            ('certs = true\ntmpfs = ["/run/gmshield/certs"]', r"\[deploy\].certs: target"),
            ('certs = true\nmounts = [{ name = "a", target = "/run/gmshield/./certs" }]', r"\[deploy\].certs"),
        ]
        for deploy, key in cases:
            with self.assertRaisesRegex(ContractError, key):
                self.opt(deploy)
        for bad in ('"/"', '"/."', '"//"', '"/:size=1m"'):
            with self.assertRaisesRegex(ContractError, r"\[deploy\].tmpfs"):
                self.opt(f"tmpfs = [{bad}]")
        self.assertEqual(self.opt('tmpfs = ["/run/gmshield"]\ncerts = true').tmpfs, ["/run/gmshield"])

    def test_ports(self):
        for key, sect in (("port", "service"), ("host_port", "deploy")):
            for bad in ("inf", "nan", '"80"', "8080.0", "-1", "65536", "true"):
                text = (f'[service]\nname="x"\n{key} = {bad}\n' if sect == "service"
                        else f'[service]\nname="x"\nport = 80\n[deploy]\n{key} = {bad}\n')
                with self.assertRaisesRegex(ContractError, rf"\[{sect}\].{key}"):
                    contract_from(text)
        self.assertEqual(self.opt("host_port = 65535", "port = 0").host_port, 65535)

    def test_service_name(self):
        for bad in ('""', '"---"', '"!!"', "1"):
            with self.assertRaisesRegex(ContractError, r"\[service\].name"):
                contract_from(f"[service]\nname = {bad}\n")
        self.assertEqual(contract_from('[service]\nname = "My App"\n').service, "my-app")

    def test_stages_must_exist_in_the_dockerfile(self):
        df = "FROM a AS test\nFROM a AS integration\nFROM b\n"
        with self.assertRaisesRegex(ContractError, r"\[staging\].companions\[0\].target = 'stand-in'.*no such stage"):
            self.opt(rest='[[staging.companions]]\ntarget = "stand-in"\nalias = "s"', dockerfile=df)
        with self.assertRaisesRegex(ContractError, r"\[test\].target = 'it'.*no such stage"):
            self.opt(rest='[test]\ntarget = "it"', dockerfile=df)
        self.assertEqual(self.opt(rest='[test]\ntarget = "Integration"', dockerfile=df).integration_target,
                         "integration")
        self.assertEqual(self.opt(rest='[test]\ntarget = "it"').integration_target, "it")   # no Dockerfile yet
        flagged = "FROM --platform=$BUILDPLATFORM a AS build\nfrom --platform=linux/amd64 --x=y b as Stand-In\nFROM c\n"
        c = self.opt(rest='[[staging.companions]]\ntarget = "stand-in"\nalias = "s"', dockerfile=flagged)
        self.assertEqual(c.dockerfile_stages, ["build", "stand-in"])

    def test_url_paths(self):
        for ok in ("/", "/actuator/health", "/api/health?full=1&x=y", "/a%20b", "/v3/api-docs:x"):
            self.assertEqual(self.opt(service=f'port = 80\nhealth_path = "{ok}"').health_path, ok)
            self.assertEqual(self.opt(rest=f'[dast]\npath = "{ok}"').dast_path, ok)
        for bad in ("health", "/a'b", "/a b", "/$(id)", "/a`b`", "/a;b'", '/a\\"', "", "/a\\nb"):
            with self.assertRaisesRegex(ContractError, r"\[service\].health_path"):
                self.opt(service=f'port = 80\nhealth_path = "{bad}"')
            with self.assertRaisesRegex(ContractError, r"\[dast\].path"):
                self.opt(rest=f'[dast]\npath = "{bad}"')


class ForbiddenTest(unittest.TestCase):
    def test_gmshield_mode_in_any_env_table(self):
        for text, key in (('[deploy]\nenv = { GMSHIELD_MODE = "test" }', r"\[deploy\].env.GMSHIELD_MODE"),
                          ('[staging]\nenv = { GMSHIELD_MODE = "prod" }', r"\[staging\].env.GMSHIELD_MODE")):
            with self.assertRaisesRegex(ContractError, key):
                contract_from(text)

    def test_invalid_toml_and_tables(self):
        with self.assertRaisesRegex(ContractError, "not valid TOML"):
            contract_from("[deploy\n")
        with self.assertRaisesRegex(ContractError, r"\[staging\] must be a table"):
            contract_from('staging = "x"')
        with self.assertRaisesRegex(ContractError, r"\[service\].port"):
            contract_from('[service]\nport = "eighty"')

    def test_resolve_fails_naming_the_key(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src"

            def export(mirror, sha, dest):
                (dest / ".gmshield").mkdir(parents=True)
                (dest / ".gmshield" / "pipeline.toml").write_text('[deploy]\nslice = "system.slice"\n')

            run = types.SimpleNamespace(mirror=Path(d), sha=SHA, src=src, repo=types.SimpleNamespace(name="GMshield-x"),
                                        contract=config.Contract())
            with mock.patch.object(pipeline.gitops, "export", export):
                outcome, metrics, _, detail = pipeline._resolve(run)
        self.assertEqual(outcome, "error")
        self.assertIn("[deploy].slice", detail)
        self.assertEqual(run.contract.service, "")          # nothing else learns from a refused contract


# ------------------------------------------------------------------ [dast].auth_header (Story 1.10)

class DastAuthHeaderTest(unittest.TestCase):
    VALUE = "Bearer gmshield-test-mode-frontend-credential-not-a-secret"

    def dast(self, line):
        return contract_from(f'[service]\nname="api"\nport=8080\n[dast]\nopenapi = "/v3/api-docs/public"\n{line}\n')

    def test_absent_or_empty_is_no_header(self):
        for line in ("", 'auth_header = ""'):
            c = self.dast(line)
            self.assertEqual((c.dast_auth_name, c.dast_auth_value), ("", ""))

    def test_one_header_line_is_split_into_name_and_value(self):
        c = self.dast(f'auth_header = "Authorization: {self.VALUE}"')
        self.assertEqual((c.dast_auth_name, c.dast_auth_value), ("Authorization", self.VALUE))
        c = self.dast('auth_header = "X-Api-Key:abc"')
        self.assertEqual((c.dast_auth_name, c.dast_auth_value), ("X-Api-Key", "abc"))

    def test_refuses_anything_but_one_header_line_without_printing_it(self):
        for bad in ('"Authorization"', '"Authorization: "', '": value"', '"Bad Name: x"',
                    '"Authorization: Bearer secret-value\\nX-Other: 1"', '"Authorization: Bearer secret-value\\r"',
                    '"Authorization: Bearer secret-value\\u0000"', '"Authorization: Bearer s\\u00e9cret-value"', "42",
                    '["Authorization: x"]'):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ContractError, r"\[dast\].auth_header") as refused:
                    self.dast(f"auth_header = {bad}")
                self.assertNotIn("secret-value", str(refused.exception))

    def zap_run(self, contract, tmp):
        report = (FIX / "reports" / "zap.json").read_bytes()

        class ZapDocker(FakeDocker):
            def run(self, name, image, args, **kw):
                (kw["mounts"][0][0] / "zap.json").write_bytes(report)
                return super().run(name, image, args, **kw)

        run = types.SimpleNamespace(s=settings(tmp), contract=contract, docker=ZapDocker(), src=tmp / "src")
        outcome, metrics, files, summary = stages._zap(run, "net", "http://app:8080", tmp / "dast", True)
        self.assertEqual(outcome, "ok")
        [(name, _, args, kw)] = run.docker.calls
        return args, kw, summary

    def test_zap_carries_the_header_on_every_request_and_never_prints_the_value(self):
        with tempfile.TemporaryDirectory() as d:
            args, kw, summary = self.zap_run(self.dast(f'auth_header = "Authorization: {self.VALUE}"'), Path(d))
        self.assertEqual(kw["env"], {"ZAP_AUTH_HEADER": "Authorization"})
        self.assertEqual(kw["secret_env"], {"ZAP_AUTH_HEADER_VALUE": self.VALUE})
        self.assertNotIn(self.VALUE, " ".join(args))
        self.assertNotIn(self.VALUE, summary)

    def test_zap_runs_without_the_image_healthcheck(self):
        # The image's check always fails on the scan's random port; roberto-server restarts unhealthy
        # containers every 5 minutes, which began the scan again until the stage's limit.
        with tempfile.TemporaryDirectory() as d:
            _, kw, _ = self.zap_run(self.dast(""), Path(d))
        self.assertIn("--no-healthcheck", kw["extra"])

    def test_the_zap_image_probe_runs_without_the_image_healthcheck(self):
        with tempfile.TemporaryDirectory() as d:
            run = types.SimpleNamespace(s=settings(Path(d)), docker=FakeDocker())
            self.assertTrue(stages._probe(run, "net", "http://app:8080/actuator/health", Path(d) / "probe.log"))
        [(name, image, _, kw)] = run.docker.calls
        self.assertEqual((name, image), ("probe", "zap@sha256:1"))
        self.assertIn("--no-healthcheck", kw["extra"])

    def test_an_attempt_of_the_probe_ends_after_ten_seconds_answered_or_not(self):
        # 2026-12-10: the backend accepted the first HTTPS request as its listener opened and never answered it;
        # curl without a time limit held the whole probe, and the run failed with a backend that had started.
        with tempfile.TemporaryDirectory() as d:
            run = types.SimpleNamespace(s=settings(Path(d)), docker=FakeDocker())
            ca = Path(d) / "ca.crt"
            stages._probe(run, "net", "http://app:8080/actuator/health", Path(d) / "probe.log")
            stages._probe(run, "net", "https://app:8443/actuator/health", Path(d) / "probe.log", ca)
        plain, verified = (args[2] for _, _, args, _ in run.docker.calls)
        self.assertIn("do curl -fsS -m 10 -o /dev/null 'http://app:8080/actuator/health' && exit 0; sleep 3; done",
                      plain)
        self.assertIn("do curl -fsS -m 10 --cacert /certs/ca.crt -o /dev/null 'https://app:8443/actuator/health' "
                      "&& exit 0; sleep 3; done", verified)

    def test_the_public_address_is_https_and_a_host_alone(self):
        self.assertEqual(self.dast("").dast_public_url, "")
        self.assertEqual(self.dast('public_url = ""').dast_public_url, "")
        for given, kept in (("https://gmshield.app", "https://gmshield.app"),
                            ("https://gmshield.app/", "https://gmshield.app"),
                            ("https://app.gmshield.app", "https://app.gmshield.app")):
            with self.subTest(given=given):
                self.assertEqual(self.dast(f'public_url = "{given}"').dast_public_url, kept)
        for bad in ('"http://gmshield.app"', '"https://gmshield.app:8443"', '"https://gmshield.app/sign-in"',
                    '"https://gmshield.app/?x=1"', '"https://GMshield.app"', '"https://localhost"',
                    '"gmshield.app"', '"https://-x.app"', "1"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ContractError, r"\[dast\].public_url"):
                    self.dast(f"public_url = {bad}")

    def test_a_scan_without_the_server_s_header_sends_none_even_when_the_contract_has_one(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            report = (FIX / "reports" / "zap.json").read_bytes()

            class ZapDocker(FakeDocker):
                def run(self, name, image, args, **kw):
                    (kw["mounts"][0][0] / "zap.json").write_bytes(report)
                    return super().run(name, image, args, **kw)

            run = types.SimpleNamespace(s=settings(tmp), contract=self.dast(f'auth_header = "Authorization: {self.VALUE}"'),
                                        docker=ZapDocker(), src=tmp / "src")
            outcome, _, _, _ = stages._zap(run, "net", "https://gmshield.app", tmp / "dast", False, send_auth=False)
        self.assertEqual(outcome, "ok")
        [(_, _, args, kw)] = run.docker.calls
        self.assertNotIn("env", kw)
        self.assertNotIn("secret_env", kw)
        self.assertNotIn(self.VALUE, " ".join(args))

    def test_zap_without_the_key_passes_no_header(self):
        with tempfile.TemporaryDirectory() as d:
            _, kw, _ = self.zap_run(self.dast(""), Path(d))
        self.assertNotIn("env", kw)
        self.assertNotIn("secret_env", kw)

    def test_the_value_reaches_docker_through_its_environment_not_its_command_line(self):
        seen = []
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(dockerops, "sh", lambda cmd, log, timeout, env=None: seen.append((cmd, env)) or 0):
            dockerops.Docker("ci.slice", RUN_ID, "inst").run(
                "zap", "zap@sha256:1", ["zap-api-scan.py"], log=Path(d) / "zap.log", timeout=60,
                env={"ZAP_AUTH_HEADER": "Authorization"}, secret_env={"ZAP_AUTH_HEADER_VALUE": self.VALUE})
        [(cmd, env)] = seen
        self.assertIn("ZAP_AUTH_HEADER=Authorization", cmd)
        self.assertIn("ZAP_AUTH_HEADER_VALUE", cmd)
        self.assertNotIn(self.VALUE, " ".join(cmd))
        self.assertEqual(env, {"ZAP_AUTH_HEADER_VALUE": self.VALUE})


# ------------------------------------------------------------------ runtime behaviour, Docker recorded

class FakeDocker(dockerops.Docker):
    def __init__(self, rc=None):
        super().__init__("ci.slice", RUN_ID, "inst")
        self.calls = []
        self.rc = rc or {}

    def run(self, name, image, args, **kw):
        self.calls.append((name, image, args, kw))
        return self.rc.get(name, 0)


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cmds = []
        self.capture_rc = {}
        self.fail_once = set()
        self.inspected = {("gmshield-api", "{{.Config.Image}}"): "localhost:5000/gmshield-api:old",
                          ("gmshield-api", "{{.State.Running}}"): "true"}
        self.patches = [
            mock.patch.object(stages, "sh", self.fake_sh),
            mock.patch.object(stages, "capture", self.fake_capture),
            mock.patch.object(stages, "container_logs", lambda name, dest: Path(dest).write_text("log")),
            mock.patch.object(stages, "inspect", lambda obj, fmt: self.inspected.get((obj, fmt))),
            mock.patch.object(stages, "_zap", lambda run, net, base, outdir, active, session=None, send_auth=True:
                              ("ok", {"base": base, "net": net, "active": active, "send_auth": send_auth,
                                      "outdir": outdir.name}, [], "zap")),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def fake_sh(self, cmd, log=None, timeout=600, env=None, cwd=None):
        self.cmds.append(cmd)
        if cmd[0] == "openssl":
            return subprocess.run(cmd, capture_output=True).returncode
        key = " ".join(cmd[:3])
        rc = self.capture_rc.get(key, 0)
        if key in self.fail_once:
            self.capture_rc.pop(key, None)
        return rc

    def fake_capture(self, cmd, timeout=120):
        self.cmds.append(cmd)
        if "check" in cmd and str(stages.CERTS_SCRIPT) in cmd:           # the real certificate check
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return p.returncode, p.stdout.strip()
        if cmd[:3] == ["docker", "network", "inspect"]:
            return self.capture_rc.get(f"inspect {cmd[3]}", 0), ""
        if cmd[:2] == ["docker", "exec"]:
            return self.capture_rc.get("exec", 0), "PONG" if "redis-cli" in cmd else "accepting connections"
        return 0, ""

    def run_for(self, text, dockerfile="FROM a AS test\nFROM a AS stand-in-backend\nFROM a AS integration\nFROM b\n",
                **limits):
        s = settings(self.tmp / "home", **limits)
        c = contract_from(text, dockerfile, repo="GMshield-api")
        d = self.tmp / "artifacts"
        d.mkdir(exist_ok=True)
        return types.SimpleNamespace(
            s=s, contract=c, id=RUN_ID, sha=SHA, dir=d, work=self.tmp / "work", src=self.tmp / "src",
            docker=FakeDocker(), local_image=f"gmshield-ci/api:{SHA}", prod_image=f"localhost:5000/gmshield-api:{SHA}",
            prod_name="gmshield-api", image_built=True, deployed=False, rolled_back=False, previous_image=None,
            previous_kept=False, previous_running=False, repo=types.SimpleNamespace(url="file:///x"),
            log=lambda msg: None, lock=__import__("threading").Lock(), records=[], titles={})

    def docker_cmds(self, verb):
        return [c for c in self.cmds if c[:2] == ["docker", verb]]

    # -- hardened production with two networks
    def certs(self, ca=True):
        d = self.tmp / "home" / "certs" / "api"
        d.mkdir(parents=True)
        if ca:
            (d / "ca.crt").write_text("ca")
        return d

    def prod_cmds(self):
        """Every docker command that touches containers, in order (network inspects excluded)."""
        return [c for c in self.cmds if c[:1] == ["docker"] and c[1] in ("rm", "stop", "rename", "create", "run",
                                                                           "start", "network")
                and c[:3] != ["docker", "network", "inspect"]]

    def test_deploy_creates_connects_then_starts(self):
        certs = self.certs()
        run = self.run_for(HARDENED)
        outcome, _, _, detail = stages.deploy(run)
        self.assertEqual(outcome, "ok", detail)
        inspects = [c[3] for c in self.cmds if c[:3] == ["docker", "network", "inspect"]]
        self.assertEqual(inspects, ["gmshield-app", "gmshield-data"])
        docker = [c for c in self.cmds if c[:1] == ["docker"]]
        self.assertEqual(docker.index(["docker", "network", "inspect", "gmshield-data"]), 1)   # checked first
        verbs = [c[:2] + ([c[2]] if c[1] == "network" else []) for c in self.prod_cmds()]
        self.assertEqual(verbs, [["docker", "stop"], ["docker", "rename"], ["docker", "rm"],
                                 ["docker", "create"], ["docker", "network", "connect"], ["docker", "start"]])
        self.assertIn(["docker", "rename", "gmshield-api", "gmshield-api-previous"], self.cmds)
        self.assertEqual(self.docker_cmds("network")[-1], ["docker", "network", "connect", "gmshield-data", "gmshield-api"])
        create = self.docker_cmds("create")[0]
        self.assertIn("gmshield-api-uploads:/data/uploads:rw", create)               # named volumes, no host path
        self.assertIn(f"{certs}:/run/gmshield/certs:ro", create)                     # this service's folder only
        self.assertFalse((self.tmp / "home" / "mounts").exists())
        self.assertTrue(run.previous_kept)                                           # kept until the release stands
        name, image, args, kw = run.docker.calls[-1]                 # the HTTPS probe
        self.assertEqual(kw["network"], "gmshield-app")              # the app's own network only
        self.assertIn("--cacert /certs/ca.crt", args[2])
        self.assertIn("https://gmshield-api:8443/", args[2])
        self.assertEqual(kw["mounts"], [(certs / "ca.crt", "/certs/ca.crt", "ro")])

    def test_missing_network_is_named_and_production_untouched(self):
        self.capture_rc["inspect gmshield-data"] = 1
        run = self.run_for('[service]\nport = 80\n[deploy]\nnetworks = ["gmshield-app", "gmshield-data"]\n')
        outcome, _, _, detail = stages.deploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("gmshield-data", detail)
        self.assertEqual(self.prod_cmds(), [])

    def test_connect_failure_restores_the_previous_container(self):
        self.capture_rc["docker network connect"] = 1
        self.fail_once.add("docker network connect")
        run = self.run_for('[service]\nport = 80\n[deploy]\nnetworks = ["gmshield-app", "gmshield-data"]\n')
        outcome, _, _, detail = stages.deploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("cannot connect to network gmshield-data", detail)
        self.assertIn("rolled back to localhost:5000/gmshield-api:old", detail)
        cmds = self.prod_cmds()
        i = cmds.index(["docker", "network", "connect", "gmshield-data", "gmshield-api"])
        self.assertEqual(cmds[i + 1:], [["docker", "rm", "-f", "gmshield-api"],
                                        ["docker", "rename", "gmshield-api-previous", "gmshield-api"],
                                        ["docker", "start", "gmshield-api"]])   # the same container, not rebuilt
        self.assertEqual(len(self.docker_cmds("create")), 1)
        self.assertTrue(run.rolled_back)
        self.assertFalse(run.previous_kept)

    def test_unhealthy_restores_a_stopped_previous_as_stopped(self):
        self.inspected[("gmshield-api", "{{.State.Running}}")] = "false"
        run = self.run_for('[service]\nport = 80\n')
        run.docker.rc = {"probe": 1}
        outcome, _, files, detail = stages.deploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("unhealthy", detail)
        self.assertIn("deploy-app.log", files)
        self.assertEqual(self.prod_cmds()[-2:], [["docker", "rm", "-f", "gmshield-api"],
                                                 ["docker", "rename", "gmshield-api-previous", "gmshield-api"]])

    def test_no_previous_container_removes_the_new_one(self):
        self.inspected.clear()
        run = self.run_for('[service]\nport = 80\n')
        run.docker.rc = {"probe": 1}
        outcome, _, _, detail = stages.deploy(run)
        self.assertIn("no previous version; container removed", detail)
        self.assertEqual(self.docker_cmds("stop") + self.docker_cmds("rename"), [])
        self.assertEqual(self.prod_cmds()[-1], ["docker", "rm", "-f", "gmshield-api"])

    def test_previous_left_by_an_interrupted_deploy_is_the_rollback_target(self):
        self.inspected = {("gmshield-api-previous", "{{.Config.Image}}"): "localhost:5000/gmshield-api:older"}
        run = self.run_for('[service]\nport = 80\n')
        run.docker.rc = {"probe": 1}
        _, _, _, detail = stages.deploy(run)
        self.assertIn("rolled back to localhost:5000/gmshield-api:older", detail)
        self.assertNotIn(["docker", "rm", "-f", "gmshield-api-previous"], self.cmds)
        self.assertEqual(self.prod_cmds()[-2:], [["docker", "rename", "gmshield-api-previous", "gmshield-api"],
                                                 ["docker", "start", "gmshield-api"]])

    def test_both_containers_present_keeps_previous_as_the_target(self):
        """An interrupted deploy left the last good container aside: it stays the rollback target."""
        self.inspected[("gmshield-api-previous", "{{.Config.Image}}")] = "localhost:5000/gmshield-api:good"
        run = self.run_for('[service]\nport = 80\n')
        run.docker.rc = {"probe": 1}
        _, _, _, detail = stages.deploy(run)
        self.assertIn("rolled back to localhost:5000/gmshield-api:good", detail)
        self.assertNotIn(["docker", "rm", "-f", "gmshield-api-previous"], self.cmds)
        self.assertEqual(self.docker_cmds("stop") + [c for c in self.cmds if c[:3] == ["docker", "rename", "gmshield-api"]], [])
        self.assertEqual(self.prod_cmds()[0], ["docker", "rm", "-f", "gmshield-api"])   # the unverified one goes
        self.assertEqual(self.prod_cmds()[-2:], [["docker", "rename", "gmshield-api-previous", "gmshield-api"],
                                                 ["docker", "start", "gmshield-api"]])

    def test_rename_back_fails(self):
        self.capture_rc["docker rename gmshield-api-previous"] = 1
        run = self.run_for('[service]\nport = 80\n')
        run.docker.rc = {"probe": 1}
        _, _, _, detail = stages.deploy(run)
        self.assertIn("ROLLBACK FAILED", detail)
        self.assertEqual((run.rolled_back, run.previous_kept), (False, True))

    def test_restart_of_previous_fails(self):
        self.capture_rc["docker start gmshield-api"] = 1
        run = self.run_for('[service]\nport = 80\n')
        run.docker.rc = {"probe": 1}
        _, _, _, detail = stages.deploy(run)
        self.assertIn("ROLLBACK FAILED", detail)
        self.assertEqual((run.rolled_back, run.previous_kept), (False, True))

    def test_stop_fails_production_unchanged(self):
        self.capture_rc["docker stop gmshield-api"] = 1
        for running, starts in (("true", [["docker", "start", "gmshield-api"]]), ("false", [])):
            self.cmds.clear()
            self.inspected[("gmshield-api", "{{.State.Running}}")] = running
            run = self.run_for('[service]\nport = 80\n')
            outcome, _, _, detail = stages.deploy(run)
            self.assertEqual(outcome, "error")
            self.assertIn("cannot stop the current container; production unchanged", detail)
            self.assertEqual(self.docker_cmds("start"), starts)       # a stopped container is not started
            self.assertEqual(self.docker_cmds("rename") + self.docker_cmds("create") + self.docker_cmds("run"), [])

    def test_log_collection_failure_still_rolls_back(self):
        def boom(name, dest):
            raise subprocess.TimeoutExpired("docker logs", 60)
        run = self.run_for('[service]\nport = 80\n')
        run.docker.rc = {"probe": 1}
        with mock.patch.object(stages, "container_logs", boom):
            outcome, _, _, detail = stages.deploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("rolled back to localhost:5000/gmshield-api:old", detail)
        self.assertTrue(run.rolled_back)
        self.assertIn("could not collect the logs", (run.dir / "deploy-app.log").read_text())

    def test_current_container_that_cannot_be_set_aside_keeps_running(self):
        self.capture_rc["docker rename gmshield-api"] = 1
        run = self.run_for('[service]\nport = 80\n')
        outcome, _, _, detail = stages.deploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("production unchanged", detail)
        self.assertEqual(self.docker_cmds("create") + self.docker_cmds("run"), [])
        self.assertEqual(self.docker_cmds("start"), [["docker", "start", "gmshield-api"]])

    def test_deploy_warns_about_a_certificate_close_to_expiry_and_proceeds(self):
        home = self.tmp / "home"
        env = {"GMSHIELD_HOME": str(home), "PATH": "/usr/bin:/bin"}
        res = subprocess.run(["bash", str(stages.CERTS_SCRIPT), "issue"], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        leaf = home / "certs" / "redis"
        csr, ext = self.tmp / "csr", self.tmp / "ext"
        ext.write_text("subjectAltName=DNS:redis\n")
        for cmd in (["openssl", "req", "-new", "-key", str(leaf / "tls.key"), "-subj", "/CN=redis", "-out", str(csr)],
                    ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(home / "ca" / "ca.crt"), "-CAkey",
                     str(home / "ca" / "ca.key"), "-set_serial", "9", "-days", "20", "-extfile", str(ext),
                     "-out", str(leaf / "tls.crt")]):
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        run = self.run_for('[service]\nport = 80\n')
        outcome, metrics, _, _ = stages.deploy(run)
        self.assertEqual(outcome, "ok")
        self.assertEqual(len(metrics["warnings"]), 1)
        self.assertIn(f"{leaf / 'tls.crt'} expires on", metrics["warnings"][0])
        rec = stages.execute(types.SimpleNamespace(log=lambda m: None, lock=__import__("threading").Lock(),
                                                   records=[], titles={}, s=run.s),
                             "deploy", "Deploy (prd)", None, lambda r: (outcome, metrics, [], "ok"))[0]
        self.assertEqual(rec.status, "passed")
        self.assertEqual(rec.warnings, metrics["warnings"])

    def test_deploy_without_the_authority_runs_no_certificate_check(self):
        run = self.run_for('[service]\nport = 80\n')
        outcome, metrics, _, _ = stages.deploy(run)
        self.assertEqual(outcome, "ok")
        self.assertNotIn("warnings", metrics)
        self.assertFalse([c for c in self.cmds if str(stages.CERTS_SCRIPT) in c])

    def test_discard_previous(self):
        run = self.run_for('[service]\nport = 80\n')
        self.assertEqual(stages.deploy(run)[0], "ok")
        stages.discard_previous(run)
        self.assertEqual(self.cmds[-1], ["docker", "rm", "-f", "gmshield-api-previous"])
        self.assertFalse(run.previous_kept)
        n = len(self.cmds)
        stages.discard_previous(run)
        self.assertEqual(len(self.cmds), n)

    # -- redeploy (security report F5): the same image again, the env file as it is now
    def redeploy_run(self, text='[service]\nport = 80\n'):
        run = self.run_for(text)
        run.image_built = False                                  # a redeploy builds nothing
        run.repo = types.SimpleNamespace(url="file:///x", name="GMshield-api")
        self.inspected[("gmshield-api", "{{.Config.Image}}")] = run.prod_image
        return run

    def test_redeploy_creates_the_container_again_from_its_own_image_with_the_env_file(self):
        secrets = self.tmp / "home" / "secrets"
        secrets.mkdir(parents=True)
        (secrets / "api.env").write_text("GMSHIELD_X=new\n")
        run = self.redeploy_run()
        outcome, metrics, _, detail = stages.redeploy(run)
        self.assertEqual(outcome, "ok", detail)
        self.assertTrue(metrics["redeploy"])
        self.assertTrue(run.deployed)
        verbs = [c[:2] for c in self.prod_cmds()]
        self.assertEqual(verbs, [["docker", "stop"], ["docker", "rename"], ["docker", "rm"], ["docker", "run"]])
        created = self.docker_cmds("run")[0]
        self.assertEqual(created[-1], run.prod_image)                       # the image it ran, not another
        self.assertEqual(created[created.index("--env-file") + 1], str(secrets / "api.env"))
        self.assertNotIn("GMSHIELD_X=new", " ".join(created))               # the file's path, never its text
        self.assertIn(f"gmshield.sha={SHA}", created)                       # the same release label
        self.assertTrue(run.previous_kept)                                  # kept until the flow discards it
        for verb in ("build", "buildx", "tag", "push", "pull"):
            self.assertEqual(self.docker_cmds(verb), [], verb)

    def test_redeploy_unhealthy_brings_the_previous_container_back(self):
        run = self.redeploy_run()
        run.docker.rc = {"probe": 1}
        outcome, _, files, detail = stages.redeploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn(f"rolled back to {run.prod_image}", detail)
        self.assertIn("deploy-app.log", files)
        self.assertEqual(self.prod_cmds()[-3:], [["docker", "rm", "-f", "gmshield-api"],
                                                 ["docker", "rename", "gmshield-api-previous", "gmshield-api"],
                                                 ["docker", "start", "gmshield-api"]])
        self.assertEqual((run.rolled_back, run.previous_kept, run.deployed), (True, False, False))

    def test_redeploy_is_refused_before_anything_changes(self):
        cases = {
            "no production container gmshield-api": lambda run: self.inspected.clear(),
            "a deploy was interrupted": lambda run: self.inspected.update(
                {("gmshield-api-previous", "{{.Config.Image}}"): "localhost:5000/gmshield-api:good"}),
            "runs localhost:5000/gmshield-api:other": lambda run: self.inspected.update(
                {("gmshield-api", "{{.Config.Image}}"): "localhost:5000/gmshield-api:other"}),
            "has no Dockerfile": lambda run: setattr(run.contract, "has_dockerfile", False),
        }
        for why, arrange in cases.items():
            with self.subTest(why):
                self.cmds.clear()
                self.inspected = {("gmshield-api", "{{.State.Running}}"): "true"}
                run = self.redeploy_run()
                arrange(run)
                outcome, _, _, detail = stages.redeploy(run)
                self.assertEqual(outcome, "error")
                self.assertIn(why, detail)
                self.assertIn("nothing changed", detail)
                self.assertEqual(self.prod_cmds(), [])
                self.assertFalse(run.image_built)

    def test_redeploy_goes_on_from_a_previous_container_of_the_same_release(self):
        """A redeploy interrupted after the container was set aside: no current one, or one never verified."""
        for current in (None, "same"):
            with self.subTest(current=current):
                self.cmds.clear()
                self.inspected = {}
                run = self.redeploy_run()
                self.inspected = {("gmshield-api-previous", "{{.Config.Image}}"): run.prod_image}
                if current:
                    self.inspected[("gmshield-api", "{{.Config.Image}}")] = run.prod_image
                outcome, metrics, _, detail = stages.redeploy(run)
                self.assertEqual(outcome, "ok", detail)
                self.assertTrue(metrics["continued"])
                self.assertIn("continued from gmshield-api-previous", detail)
                self.assertEqual([c[:2] for c in self.prod_cmds()],          # nothing stopped or renamed: the
                                 [["docker", "rm"], ["docker", "rm"], ["docker", "run"]])   # kept one stays aside
                self.assertNotIn(["docker", "rm", "-f", "gmshield-api-previous"], self.cmds)
                self.assertTrue(run.previous_kept)

    def test_redeploy_is_refused_when_the_image_is_gone(self):
        run = self.redeploy_run()
        with mock.patch.object(stages, "image_id", lambda ref: None):
            outcome, _, _, detail = stages.redeploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("is no longer on this server; nothing changed", detail)
        self.assertEqual(self.prod_cmds(), [])

    def test_missing_ca_is_a_deploy_error(self):
        self.certs(ca=False)
        run = self.run_for('[service]\nport = 443\nhealth_scheme = "https"\n[deploy]\ncerts = true\n')
        outcome, _, _, detail = stages.deploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("certs/api/ca.crt missing", detail)
        self.assertEqual(self.prod_cmds(), [])

    def test_missing_service_certs_folder_is_a_deploy_error(self):
        """Docker would otherwise create an empty, root-owned folder in its place."""
        (self.tmp / "home" / "certs").mkdir(parents=True)
        run = self.run_for('[service]\nport = 80\n[deploy]\ncerts = true\n')
        outcome, _, _, detail = stages.deploy(run)
        self.assertEqual(outcome, "error")
        self.assertIn("certs/api missing", detail)
        self.assertEqual(self.prod_cmds(), [])

    def test_default_deploy_uses_docker_run(self):
        run = self.run_for('[service]\nport = 80\n')
        self.assertEqual(stages.deploy(run)[0], "ok")
        self.assertEqual(self.docker_cmds("run")[0][:3], ["docker", "run", "-d"])
        self.assertEqual(self.docker_cmds("start"), [])
        self.assertEqual(run.docker.calls[-1][3]["network"], "gmshield-app")

    def test_post_deploy_dast_uses_first_network(self):
        run = self.run_for('[service]\nport = 80\n[deploy]\nnetworks = ["gmshield-app", "gmshield-data"]\n')
        run.deployed = True
        _, m, _, _ = stages.dast_production(run)
        self.assertEqual((m["net"], m["base"]), ("gmshield-app", "http://gmshield-api:80"))

    def test_the_public_scan_goes_out_through_outbound_signed_out_and_without_the_server_s_header(self):
        run = self.run_for('[service]\nport = 3000\n[dast]\npublic_url = "https://gmshield.app"\n'
                           '[deploy]\nnetworks = ["gmshield-edge", "gmshield-app"]\n')
        run.deployed = True
        outcome, m, _, _ = stages.dast_public(run)
        self.assertEqual(outcome, "ok")
        self.assertEqual(m, {"base": "https://gmshield.app", "net": "gmshield-outbound", "active": False,
                             "send_auth": False, "outdir": "dast-public"})

    def test_no_public_scan_without_an_address_or_a_deploy(self):
        run = self.run_for('[service]\nport = 3000\n')
        run.deployed = True
        self.assertEqual(stages.dast_public(run)[0], "skipped")
        run = self.run_for('[service]\nport = 3000\n[dast]\npublic_url = "https://gmshield.app"\n')
        self.assertEqual(stages.dast_public(run)[0], "skipped")

    # -- staging
    STAGING = ('[service]\nport = 80\n[staging]\nservices = ["postgres", "redis"]\n'
               '[[staging.companions]]\ntarget = "stand-in-backend"\nalias = "stand-in-backend"\n')

    def test_staging_services_companion_then_app(self):
        run = self.run_for(self.STAGING)
        outcome, _, _, detail = stages.dast_staging(run)
        self.assertEqual(outcome, "ok", detail)
        names = [c[0] for c in run.docker.calls]
        self.assertEqual(names, ["staging-postgres", "staging-redis", "companion-stand-in-backend", "probe"])
        pg = run.docker.calls[0]
        self.assertEqual(pg[3]["network"], f"gmshield-ci-{RUN_ID}")
        self.assertEqual(pg[3]["env"], {"POSTGRES_DB": "gmshield", "POSTGRES_USER": "gmshield",
                                        "POSTGRES_PASSWORD": "gmshield-test-mode"})
        self.assertEqual(pg[3]["extra"][:2], ["--network-alias", "postgres"])
        self.assertEqual(run.docker.calls[1][3]["extra"][:2], ["--network-alias", "redis"])
        build = next(c for c in self.cmds if c[:3] == ["docker", "buildx", "build"])
        self.assertIn("stand-in-backend", build[build.index("--target") + 1])
        app = next(c for c in self.docker_cmds("run"))
        self.assertIn("GMSHIELD_MODE=test", app)
        ready = [c for c in self.cmds if c[:2] == ["docker", "exec"]]
        self.assertTrue(any("pg_isready" in c for c in ready) and any("redis-cli" in c for c in ready))
        removed = self.docker_cmds("rm")[-1]
        self.assertEqual(removed[:4], ["docker", "rm", "-f", "-v"])
        for n in ("app", "staging-postgres", "staging-redis", "companion-stand-in-backend"):
            self.assertIn(f"gmshield-ci-{RUN_ID}-{n}", removed)
        self.assertIn(["docker", "network", "rm", f"gmshield-ci-{RUN_ID}"], self.cmds)
        self.assertIn(["docker", "rmi", f"gmshield-ci/api-stand-in-backend:{SHA}"], self.cmds)
        self.assertIn(f"gmshield-ci.run={RUN_ID}", build)                    # crash cleanup finds the image
        comp = run.docker.calls[2][3]
        self.assertEqual(comp["env"], {"GMSHIELD_MODE": "test"})

    def test_staging_mounts_are_run_labelled_volumes(self):
        run = self.run_for('[service]\nport = 80\n[deploy]\nuser = "10001"\n'
                           'mounts = [{ name = "uploads", target = "/data" }]\n')
        outcome, _, _, detail = stages.dast_staging(run)
        self.assertEqual(outcome, "ok", detail)
        vol = f"gmshield-ci-{RUN_ID}-api-uploads"
        create = self.docker_cmds("volume")[0]
        self.assertEqual(create[:3], ["docker", "volume", "create"])
        self.assertEqual(create[-1], vol)
        self.assertIn(f"gmshield-ci.run={RUN_ID}", create)
        self.assertIn(f"{vol}:/data:rw", self.docker_cmds("run")[0])
        self.assertIn(["docker", "volume", "rm", "-f", vol], self.cmds)
        self.assertFalse((run.work / "mounts").exists())

    def test_staging_volume_failure(self):
        self.capture_rc["docker volume create"] = 1
        run = self.run_for('[service]\nport = 80\n[deploy]\nmounts = [{ name = "uploads", target = "/data" }]\n')
        outcome, _, _, detail = stages.dast_staging(run)
        self.assertEqual((outcome, detail), ("error", "cannot create the staging volume for mount 'uploads'"))
        self.assertEqual(self.docker_cmds("run"), [])

    def test_staging_service_not_ready(self):
        self.capture_rc["exec"] = 1
        run = self.run_for(self.STAGING, startup=0)
        outcome, _, files, detail = stages.dast_staging(run)
        self.assertEqual(outcome, "error")
        self.assertIn("not ready", detail)
        self.assertIn("dast/postgres.log", files)
        self.assertNotIn("probe", [c[0] for c in run.docker.calls])
        self.assertIn(["docker", "network", "rm", f"gmshield-ci-{RUN_ID}"], self.cmds)

    def test_companion_build_failure(self):
        self.capture_rc["docker buildx build"] = 1
        run = self.run_for(self.STAGING)
        outcome, _, _, detail = stages.dast_staging(run)
        self.assertEqual((outcome, detail), ("error", "companion 'stand-in-backend' failed to build"))

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_staging_https_uses_a_throwaway_ca(self):
        run = self.run_for('[service]\nport = 443\nhealth_scheme = "https"\n[deploy]\ncerts = true\n')
        outcome, m, _, detail = stages.dast_staging(run)
        self.assertEqual(outcome, "ok", detail)
        certs = run.work / "staging-certs"
        self.assertEqual(sorted(p.name for p in certs.iterdir()), ["ca.crt", "tls.crt", "tls.key"])
        self.assertFalse((certs / "ca.key").exists())
        verify = subprocess.run(["openssl", "verify", "-CAfile", certs / "ca.crt", certs / "tls.crt"],
                                capture_output=True, text=True)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        text = subprocess.run(["openssl", "x509", "-noout", "-ext", "subjectAltName", "-in", certs / "tls.crt"],
                              capture_output=True, text=True).stdout
        self.assertIn("DNS:app", text)
        app = self.docker_cmds("run")[0]
        self.assertIn(f"{certs}:/run/gmshield/certs:ro", app)
        probe = run.docker.calls[-1]
        self.assertIn("--cacert /certs/ca.crt", probe[2][2])
        self.assertIn("https://app:443/", probe[2][2])
        self.assertEqual(probe[3]["mounts"], [(certs / "ca.crt", "/certs/ca.crt", "ro")])
        self.assertEqual(m["base"], "https://app:443")

    # -- integration tests
    IT = '[service]\nport = 80\n[test]\ntarget = "integration"\nservices = ["postgres"]\n'

    def test_integration_tests_pass(self):
        run = self.run_for(self.IT)
        outcome, m, _, detail = stages.integration_tests(run)
        self.assertEqual(outcome, "ok", detail)
        build = next(c for c in self.cmds if c[:3] == ["docker", "buildx", "build"])
        self.assertEqual(build[build.index("--target") + 1], "integration")
        self.assertIn(f"gmshield-ci.run={RUN_ID}", build)
        svc, test = run.docker.calls
        self.assertEqual((svc[0], svc[3]["network"]), ("it-postgres", f"gmshield-ci-{RUN_ID}-it"))
        self.assertEqual((test[0], test[1]), ("integration", f"gmshield-ci/api-integration:{SHA}"))
        self.assertEqual((test[3]["network"], test[3]["env"]), (f"gmshield-ci-{RUN_ID}-it", {"GMSHIELD_MODE": "test"}))
        self.assertEqual(test[3]["timeout"], 1800)
        create = next(c for c in self.cmds if c[:3] == ["docker", "network", "create"])
        self.assertIn("--internal", create)
        self.assertIn(["docker", "network", "rm", f"gmshield-ci-{RUN_ID}-it"], self.cmds)

    def test_integration_tests_fail_or_time_out(self):
        for rc, words in ((1, "failed (exit 1)"), (124, "timed out after 60s")):
            run = self.run_for(self.IT, integration_tests=60)
            run.docker.rc = {"integration": rc}
            outcome, _, files, detail = stages.integration_tests(run)
            self.assertEqual(outcome, "error")
            self.assertIn(words, detail)
            self.assertIn("integration-tests/postgres.log", files)

    def test_integration_tests_skipped_without_target(self):
        run = self.run_for('[service]\nport = 80\n')
        self.assertEqual(stages.integration_tests(run)[0], "skipped")
        self.assertEqual(self.cmds, [])


class FlowTest(unittest.TestCase):
    def test_develop_full_runs_integration_tests_after_image(self):
        order = []
        run = types.SimpleNamespace(mode="full", old=None, sha=SHA, records=[], notes=[], id=RUN_ID, tree="t",
                                    repo=types.SimpleNamespace(name="GMshield-x"),
                                    contract=types.SimpleNamespace(service="x"),
                                    s=types.SimpleNamespace(state_dir=Path(tempfile.mkdtemp())))
        self.addCleanup(shutil.rmtree, run.s.state_dir, ignore_errors=True)
        with mock.patch.object(pipeline, "_source_checks", lambda *a, **k: None), \
                mock.patch.object(pipeline.stages, "execute", lambda run, key, *a: order.append(key) or []):
            pipeline.develop_flow(run)
        self.assertEqual(order, ["sonar", "image", "integration_tests", "dast", "nfr1"])


class MainFlowTest(unittest.TestCase):
    """The kept previous container: discarded once the release stands, restored after a failed DAST."""
    def flow(self, dast_status: str, rollback_on_fail: bool = True, public: tuple[str, str] = ("passed", "ok"),
             public_rollback: bool = True):
        calls = []
        run = types.SimpleNamespace(
            records=[], notes=[], deployed=False, contract=types.SimpleNamespace(has_dockerfile=True, self_update=False),
            repo=types.SimpleNamespace(name="GMshield-x"), dir=Path("/nonexistent"),
            s=types.SimpleNamespace(state_dir=Path("/nonexistent"),
                                    gates={"dast_main": {"rollback_on_fail": rollback_on_fail},
                                           "dast_public": {"rollback_on_fail": public_rollback}}))
        self.run = run

        def execute(run, key, title, gate, fn, *a):
            if key == "deploy":
                run.deployed = True
            calls.append(key) if key == "dast_public" else None
            status, outcome = {"dast_prod": (dast_status, "ok"), "dast_public": public}.get(key, ("passed", "ok"))
            r = stages.Record(key, title, gate, status=status, outcome=outcome)
            run.records.append(r)
            return [r]
        with mock.patch.object(pipeline, "_read", lambda *a: {}), \
                mock.patch.object(pipeline.stages, "execute", execute), \
                mock.patch.object(pipeline.stages, "rollback", lambda run, log: calls.append("rollback") or "rolled"), \
                mock.patch.object(pipeline.stages, "discard_previous", lambda run: calls.append("discard")), \
                mock.patch.object(pipeline.stages, "mark_prod", lambda run: None), \
                mock.patch.object(pipeline, "_sync_develop", lambda run: None):   # tests/test_hotfix.py covers it
            pipeline.main_flow(run)
        return calls

    def test_passed_dast_discards_the_previous_container(self):
        self.assertEqual(self.flow("passed"), ["dast_public", "discard"])

    def test_failed_dast_restores_it(self):
        self.assertEqual(self.flow("failed"), ["rollback"])

    def test_failed_dast_without_rollback_discards_it(self):
        self.assertEqual(self.flow("failed", rollback_on_fail=False), ["dast_public", "discard"])

    def test_a_skipped_public_scan_keeps_the_new_version(self):
        self.assertEqual(self.flow("passed", public=("skipped", "skipped")), ["dast_public", "discard"])

    def test_findings_on_the_public_address_restore_the_previous_container(self):
        self.assertEqual(self.flow("passed", public=("failed", "ok")), ["dast_public", "rollback"])
        self.assertIn("public address failed", " ".join(self.run.notes))

    def test_findings_on_the_public_address_without_rollback_keep_the_new_version(self):
        self.assertEqual(self.flow("passed", public=("failed", "ok"), public_rollback=False),
                         ["dast_public", "discard"])

    def test_a_public_scan_that_could_not_run_keeps_the_new_version_and_fails_the_run(self):
        self.assertEqual(self.flow("passed", public=("failed", "error")), ["dast_public", "discard"])
        self.assertIn("could not be scanned", " ".join(self.run.notes))
        self.assertFalse(pipeline._passed(self.run))


class FakeHost:
    """Docker as `redeploy` meets it: containers by name, each with its image, its labels, whether it runs, and the
    text its env file had when the container was created (a container keeps the settings it was created with)."""

    def __init__(self):
        self.containers, self.images, self.cmds, self.healthy = {}, set(), [], True
        self.failing = []                                    # predicates: a matching command fails, changing nothing

    def add(self, name, image, sha, env, running=True):
        self.containers[name] = {"image": image, "labels": {"gmshield.sha": sha}, "running": running, "env": env}
        self.images.add(image)

    def sh(self, cmd, log=None, timeout=600, env=None, cwd=None):
        self.cmds.append(cmd)
        if log:                                              # as dockerops.sh: the command line goes to the log
            with open(log, "a") as fh:
                fh.write(f"\n$ {' '.join(cmd)}\n")
        verb = cmd[1] if cmd[:1] == ["docker"] and len(cmd) > 1 else ""
        if any(fails(cmd) for fails in self.failing):
            return 1
        if verb == "rm":
            self.containers.pop(cmd[-1], None)
        elif verb == "stop":
            self.containers[cmd[2]]["running"] = False
        elif verb == "start":
            self.containers[cmd[2]]["running"] = True
        elif verb == "rename":
            if cmd[3] in self.containers or cmd[2] not in self.containers:      # as Docker: the name is taken
                return 1
            self.containers[cmd[3]] = self.containers.pop(cmd[2])
        elif verb in ("run", "create"):
            if "--rm" in cmd:                                # the health probe, a throwaway container
                return 0 if self.healthy else 1
            env_file = cmd[cmd.index("--env-file") + 1] if "--env-file" in cmd else None
            labels = dict(cmd[i + 1].split("=", 1) for i, x in enumerate(cmd) if x == "--label")
            sources = [cmd[i + 1].split(":")[0] for i, x in enumerate(cmd) if x == "-v"]
            self.containers[cmd[cmd.index("--name") + 1]] = {
                "image": cmd[-1], "labels": labels, "running": verb == "run", "args": cmd,
                "env": Path(env_file).read_text() if env_file else "", "sources": sources}
        return 0

    MOUNTS = "{{range .Mounts}}{{println .Source}}{{end}}"

    def capture(self, cmd, timeout=120):
        self.cmds.append(cmd)
        if any(fails(cmd) for fails in self.failing):
            return 1, ""
        if cmd == ["docker", "ps", "-aq", "--no-trunc"]:
            return 0, "\n".join(self.containers)
        if cmd[:4] == ["docker", "inspect", "--format", self.MOUNTS]:
            if any(n not in self.containers for n in cmd[4:]):
                return 1, ""
            return 0, "\n".join(s for n in cmd[4:] for s in self.containers[n].get("sources", []))
        if cmd[:3] == ["docker", "inspect", "--format"]:
            c = self.containers.get(cmd[4])
            if c is None:
                return 1, ""
            return 0, {"{{.Config.Image}}": c["image"], "{{.State.Running}}": "true" if c["running"] else "false",
                       pipeline.SHA_LABEL: c["labels"].get("gmshield.sha", "")}.get(cmd[3], "")
        if cmd[:3] == ["docker", "image", "inspect"]:
            return (0, "sha256:1") if cmd[-1] in self.images else (1, "")
        return 0, ""

    def changes(self):
        """Every docker command that changes a container or an image."""
        return [c for c in self.cmds if c[:1] == ["docker"] and c[1] in (
            "rm", "stop", "start", "rename", "run", "create", "build", "buildx", "tag", "push", "pull", "rmi")
            and "--rm" not in c]                             # but for the health probe


class RedeployCase(unittest.TestCase):
    """A real mirror of GMshield-api, a released container of it and a recorded Docker (FakeHost)."""
    OLD, NEW = "old-" + "1" * 60, "new-" + "2" * 60          # the secret's two values; neither may ever be shown

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.s = settings(self.tmp / "home")
        self.s.repos = [config.Repo("GMshield-api", "file:///nowhere")]      # never fetched: the mirror has the commit
        work = self.tmp / "checkout"
        (work / ".gmshield").mkdir(parents=True)
        (work / "Dockerfile").write_text("FROM scratch\n")
        self.released = self.commit(work, '[service]\nport = 80\n[deploy]\nenv = { GMSHIELD_RELEASE = "one" }\n')
        self.head = self.commit(work, '[service]\nport = 80\n[deploy]\nenv = { GMSHIELD_RELEASE = "two" }\n')
        self.s.mirrors.mkdir(parents=True)
        subprocess.run(["git", "clone", "-q", "--bare", str(work), str(self.s.mirrors / "GMshield-api.git")], check=True)
        self.env_file = self.s.secrets_dir / "api.env"
        self.env_file.parent.mkdir(parents=True)
        self.env_file.write_text(f"GMSHIELD_SECRET={self.NEW}\n")           # replaced since the container was created
        self.image = f"localhost:5000/gmshield-api:{self.released}"
        self.host = FakeHost()
        self.host.add("gmshield-api", self.image, self.released, f"GMSHIELD_SECRET={self.OLD}\n")
        for target, name, fake in ((dockerops, "sh", self.host.sh), (dockerops, "capture", self.host.capture),
                                   (stages, "sh", self.host.sh), (stages, "capture", self.host.capture),
                                   (pipeline, "sh", self.host.sh), (pipeline, "capture", self.host.capture)):
            p = mock.patch.object(target, name, fake)
            p.start()
            self.addCleanup(p.stop)

    def commit(self, work, contract):
        (work / ".gmshield" / "pipeline.toml").write_text(contract)
        git = ["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@localhost"]
        if not (work / ".git").exists():
            subprocess.run(["git", "init", "-q", str(work)], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "release"], check=True)
        return subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    def redeploy(self, repo="api"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = pipeline.redeploy(self.s, repo)
        return rc, out.getvalue()

    def runs(self):
        hist = self.s.artifacts / "GMshield-api" / "main" / "history.jsonl"
        return [json.loads(l) for l in hist.read_text().splitlines()] if hist.exists() else []

    def shown(self, out):
        """Everything a redeploy wrote: its output and every file of its record."""
        files = [f for f in self.s.artifacts.rglob("*") if f.is_file()] if self.s.artifacts.exists() else []
        return out + "".join(f.read_text(errors="replace") for f in files)


class RedeployTest(RedeployCase):
    """`python3 -m gmshield_ci redeploy <repo>` (security report F5) from the command to the record, against a
    real mirror and a recorded Docker: the same image and release, the env file as it is now, the deploy stage's
    health check and rollback, and an outcome recorded with the runs of main, marked as a redeploy."""

    def test_healthy_the_new_container_holds_the_new_value_and_the_release_is_the_same(self):
        rc, out = self.redeploy()
        self.assertEqual(rc, 0, out)
        new = self.host.containers["gmshield-api"]
        self.assertEqual(new["env"], f"GMSHIELD_SECRET={self.NEW}\n")       # the env file as it is now
        self.assertEqual((new["image"], new["labels"]["gmshield.sha"], new["running"]),
                         (self.image, self.released, True))                 # same image, same release
        self.assertNotIn("gmshield-api-previous", self.host.containers)     # the previous one is discarded
        self.assertIn("GMSHIELD_RELEASE=one", new["args"])                  # the running release's contract,
        self.assertNotIn("GMSHIELD_RELEASE=two", new["args"])               # not the head of main's
        verbs = [c[1] for c in self.host.changes()]
        self.assertEqual(verbs, ["stop", "rename", "rm", "run", "rm"])       # nothing built, tagged or pushed
        self.assertFalse((self.s.artifacts / "GMshield-api" / "releases").exists())     # no release
        self.assertFalse((self.s.state_dir / "state.json").exists())        # the branch's result is not a redeploy's
        self.assertFalse((self.s.state_dir / "promotions.json").exists())
        [row] = self.runs()
        self.assertEqual((row["mode"], row["result"], row["sha"], row["release"]),
                         ("redeploy", "passed", self.released, None))
        summary = (self.s.artifacts / "GMshield-api" / "main" / row["run"] / "summary.md").read_text()
        self.assertIn("REDEPLOY PASSED", summary)
        self.assertIn("Nothing was built or published; the release is the same.", summary)
        self.assertIn("| redeploy |", (self.s.artifacts / "README.md").read_text())
        self.assertIn("mode redeploy", out)
        for value in (self.OLD, self.NEW):
            self.assertNotIn(value, self.shown(out))

    def test_unhealthy_the_previous_container_is_back_with_the_old_env(self):
        self.host.healthy = False
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        back = self.host.containers["gmshield-api"]
        self.assertEqual(back["env"], f"GMSHIELD_SECRET={self.OLD}\n")      # exactly the container that ran before
        self.assertTrue(back["running"])
        self.assertNotIn("gmshield-api-previous", self.host.containers)
        self.assertIn("the previous container is running again, with the env file it was created with", out)
        [row] = self.runs()
        self.assertEqual((row["mode"], row["result"]), ("redeploy", "failed"))
        data = json.loads((self.s.artifacts / "GMshield-api" / "main" / row["run"] / "summary.json").read_text())
        self.assertTrue(data["rolled_back"])
        self.assertIn("with the env file it was created with (the old values)", " ".join(data["notes"]))
        for value in (self.OLD, self.NEW):
            self.assertNotIn(value, self.shown(out))

    def test_a_stopped_container_that_fails_comes_back_stopped(self):
        self.host.containers["gmshield-api"]["running"] = False
        self.host.healthy = False
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertFalse(self.host.containers["gmshield-api"]["running"])
        self.assertIn("the previous container is back, stopped as it was", out)

    def test_an_app_that_was_never_released_is_refused_and_nothing_changes(self):
        self.host.containers.clear()
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("refused: there is no production container gmshield-api released by this pipeline", out)
        self.assertIn("Nothing changed.", out)
        self.assertEqual(self.host.changes(), [])
        self.assertEqual(self.runs(), [])

    def test_a_container_without_the_release_label_is_refused(self):
        self.host.containers["gmshield-api"]["labels"] = {}                 # started by hand, not by the pipeline
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("refused", out)
        self.assertEqual(self.host.changes(), [])

    def test_during_a_run_it_says_try_again_and_nothing_changes(self):
        with pipeline.single_instance(self.s) as ok:
            self.assertTrue(ok)
            rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("try again", out)
        self.assertEqual(self.host.cmds, [])
        self.assertEqual(self.runs(), [])
        self.assertEqual(self.redeploy()[0], 0)                             # the lock is free again: it runs

    def test_an_unknown_repo_is_exit_2(self):
        rc, out = self.redeploy("nonsense")
        self.assertEqual(rc, 2)
        self.assertIn("unknown repo nonsense; known: GMshield-api", out)
        self.assertEqual(self.host.cmds, [])

    def test_a_previous_container_of_another_release_is_refused(self):
        self.host.add("gmshield-api-previous", "localhost:5000/gmshield-api:good", "0" * 40, "GMSHIELD_SECRET=x\n",
                      running=False)
        before = json.dumps(self.host.containers, sort_keys=True)
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertEqual(json.dumps(self.host.containers, sort_keys=True), before)
        self.assertIn("gmshield-api and gmshield-api-previous are of different releases", out)
        self.assertIn("python3 -m gmshield_ci run api main", out)
        self.assertIn("Nothing changed.", out)
        self.assertEqual(self.host.changes(), [])
        self.assertEqual(self.runs(), [])

    def interrupted(self, unverified=False):
        """What a redeploy leaves when it is stopped after the container was set aside (a dropped SSH session):
        the last good container stopped under -previous, and no current one or one that was never verified."""
        good = self.host.containers.pop("gmshield-api")
        good["running"] = False
        self.host.containers["gmshield-api-previous"] = good
        if unverified:
            self.host.add("gmshield-api", self.image, self.released, "GMSHIELD_SECRET=half\n")

    def test_an_interrupted_redeploy_goes_on_and_the_new_container_stands(self):
        for unverified in (False, True):
            with self.subTest(unverified=unverified):
                self.interrupted(unverified)
                rc, out = self.redeploy()
                self.assertEqual(rc, 0, out)
                self.assertIn("Going on from it", out)
                new = self.host.containers["gmshield-api"]
                self.assertEqual((new["env"], new["image"], new["labels"]["gmshield.sha"], new["running"]),
                                 (f"GMSHIELD_SECRET={self.NEW}\n", self.image, self.released, True))
                self.assertIn("GMSHIELD_RELEASE=one", new["args"])           # the kept container's release
                self.assertNotIn("gmshield-api-previous", self.host.containers)
                self.assertEqual(self.runs()[-1]["result"], "passed")
                self.host.containers["gmshield-api"]["env"] = f"GMSHIELD_SECRET={self.OLD}\n"   # for the next case

    def test_an_interrupted_redeploy_that_is_unhealthy_brings_the_kept_container_back(self):
        self.interrupted(unverified=True)
        self.host.healthy = False
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        back = self.host.containers["gmshield-api"]
        self.assertEqual((back["env"], back["running"]), (f"GMSHIELD_SECRET={self.OLD}\n", True))
        self.assertNotIn("gmshield-api-previous", self.host.containers)
        self.assertIn("Redeploy failed and was rolled back", out)

    def test_a_previous_container_this_pipeline_did_not_create_is_refused(self):
        self.interrupted()
        self.host.containers["gmshield-api-previous"]["labels"] = {}
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("gmshield-api-previous exists and was not created by this pipeline", out)
        self.assertEqual(self.host.changes(), [])

    # -- a rollback that fails: the printed command fits what exists
    def test_rollback_failed_at_the_rename_names_the_rename_and_the_start(self):
        self.host.healthy = False
        self.host.failing.append(lambda c: c[:3] == ["docker", "rename", "gmshield-api-previous"])
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("ROLLBACK FAILED: gmshield-api is down. The last good container is kept as "
                      "gmshield-api-previous. Next: docker rename gmshield-api-previous gmshield-api && "
                      "docker start gmshield-api\n", out)
        self.assertNotIn("Redeploy refused", out)
        [row] = self.runs()
        self.assertEqual((row["mode"], row["result"]), ("redeploy", "failed"))

    def test_rollback_failed_at_the_start_names_the_start_alone(self):
        self.host.healthy = False
        self.host.failing.append(lambda c: c[:2] == ["docker", "start"])
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(self.host.containers), ["gmshield-api"])    # renamed back, not running
        self.assertFalse(self.host.containers["gmshield-api"]["running"])
        self.assertIn("ROLLBACK FAILED: gmshield-api is down. The last good container has its name back "
                      "(gmshield-api) but did not start. Next: docker start gmshield-api\n", out)
        self.assertNotIn("docker rename", out)

    def test_rollback_failed_with_the_new_container_still_there_removes_it_first(self):
        self.host.healthy = False
        self.host.failing.append(lambda c: c[:2] == ["docker", "rm"] and bool(self.host.cmds.count(c) > 1))
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("Next: docker rm -f gmshield-api && docker rename gmshield-api-previous gmshield-api && "
                      "docker start gmshield-api\n", out)

    def test_a_previous_container_that_cannot_be_removed_is_named(self):
        self.host.failing.append(lambda c: c == ["docker", "rm", "-f", "gmshield-api-previous"])
        rc, out = self.redeploy()
        self.assertEqual(rc, 0, out)                                        # the new container stands
        self.assertIn("gmshield-api-previous could not be removed.", out)
        self.assertIn("remove it by hand (docker rm -f gmshield-api-previous)", out)
        self.assertEqual(self.host.containers["gmshield-api"]["env"], f"GMSHIELD_SECRET={self.NEW}\n")

    def test_healthy_says_nothing_about_a_previous_container(self):
        self.assertNotIn("could not be removed", self.redeploy()[1])

    # -- stopped before the deploy stage, or crashed: a verdict on production either way
    def test_stopped_before_the_deploy_stage_says_production_is_unchanged(self):
        def refused(mirror, sha, dest):
            raise gitops.GitError("git archive failed")
        with mock.patch.object(pipeline.gitops, "export", refused):
            rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("Redeploy stopped before the deploy stage", out)
        self.assertIn("production is unchanged.", out)
        self.assertEqual(self.host.changes(), [])
        [row] = self.runs()
        data = json.loads((self.s.artifacts / "GMshield-api" / "main" / row["run"] / "summary.json").read_text())
        self.assertIn("stopped before the deploy stage", " ".join(data["notes"]))

    def test_a_crash_says_to_look_at_docker(self):
        def crash(run):
            raise RuntimeError("boom")
        with mock.patch.object(pipeline, "redeploy_flow", crash):
            rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("Redeploy crashed: what it left is not known. Look at `docker ps -a", out)
        self.assertEqual(self.runs()[0]["result"], "failed")

    # -- the mirror: used as it is when it holds the commit, synced only when it does not
    def origin(self):
        self.s.repos[0] = config.Repo("GMshield-api", f"file://{self.tmp / 'checkout'}")

    def test_without_a_mirror_the_commit_comes_from_the_origin(self):
        shutil.rmtree(self.s.mirrors / "GMshield-api.git")
        self.origin()
        rc, out = self.redeploy()
        self.assertEqual(rc, 0, out)
        self.assertIn("GMSHIELD_RELEASE=one", self.host.containers["gmshield-api"]["args"])

    def test_a_mirror_that_cannot_be_synced_is_refused(self):
        shutil.rmtree(self.s.mirrors / "GMshield-api.git")                  # and the origin is file:///nowhere
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("refused: cannot sync the mirror of GMshield-api", out)
        self.assertIn("Nothing changed.", out)
        self.assertEqual(self.host.changes(), [])
        self.assertEqual(self.runs(), [])

    def test_a_commit_the_repository_does_not_hold_is_refused(self):
        self.origin()
        self.host.containers["gmshield-api"]["labels"]["gmshield.sha"] = "a" * 40
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("refused: commit aaaaaaaa of gmshield-api is not in GMshield-api. Nothing changed.", out)
        self.assertEqual(self.host.changes(), [])
        self.assertEqual(self.runs(), [])

    def test_a_mirror_that_holds_the_commit_is_not_synced(self):
        with mock.patch.object(pipeline.gitops, "sync_mirror", side_effect=AssertionError("synced")):
            self.assertEqual(self.redeploy()[0], 0)

    def test_the_github_status_is_never_set(self):
        self.s.repos[0] = config.Repo("GMshield-api", "https://github.com/GMshield/GMshield-api")
        calls = []
        with mock.patch.object(pipeline.github, "status", lambda *a, **k: calls.append(a)), \
                mock.patch.object(pipeline.github, "create_release", lambda *a, **k: calls.append(a)):
            for healthy in (True, False):
                self.host.healthy = healthy
                self.redeploy()
        self.assertEqual(len(self.runs()), 2)                               # both ran: a GitHub repository
        self.assertEqual(calls, [])

    def test_an_image_that_is_gone_is_refused(self):
        self.host.images.clear()
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertEqual(self.host.changes(), [])
        self.assertIn("Redeploy refused: production is unchanged.", out)

    def test_latest_stays_the_newest_run_of_the_code(self):
        branch = self.s.artifacts / "GMshield-api" / "main"
        branch.mkdir(parents=True)
        (branch / "latest").symlink_to("20261123-013201-27a892cb")
        self.assertEqual(self.redeploy()[0], 0)
        self.assertEqual((branch / "latest").readlink().name, "20261123-013201-27a892cb")

    def test_the_command_line_names_it(self):
        from gmshield_ci import __main__ as cli
        with mock.patch.object(cli, "load_settings", lambda: self.s), \
                mock.patch.object(pipeline, "redeploy", lambda s, repo: (s is self.s, repo)) as _:
            self.assertEqual(cli.main(["redeploy", "backend"]), (True, "backend"))


class SecretsAsFilesTest(RedeployCase):
    """Security report F17 part B: a production container of a service on SECRET_FILES gets the listed secrets of
    its env file as files in a folder of its own, mounted read-only; the other lines stay variables. The folder
    lives as long as a container mounts it, so a rollback restarts the previous container with its own."""
    MORE = "more-" + "3" * 60

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(config.SECRET_FILES, {"api": ("GMSHIELD_SECRET", "GMSHIELD_EMPTY", "GMSHIELD_NOT_THERE")})
        p.start()
        self.addCleanup(p.stop)
        self.env_file.write_text(f"# the api's settings\nGMSHIELD_SETTING=plain\nGMSHIELD_EMPTY=\n"
                                 f"  GMSHIELD_SECRET={self.OLD}\nGMSHIELD_SECRET={self.NEW}\r\n")
        self.folders = self.s.run_secrets_dir

    def held(self, name="gmshield-api") -> dict:
        """The files of the secrets folder the container mounts."""
        c = self.host.containers[name]
        [folder] = [Path(s) for s in c["sources"] if s.startswith(str(self.folders.resolve()))]
        return {f.name: f.read_text() for f in folder.iterdir()}

    def test_a_redeploy_from_a_container_created_before_moves_the_secret_into_a_file(self):
        rc, out = self.redeploy()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.held(), {"GMSHIELD_SECRET": self.NEW + "\n"})
        self.assertNotIn("gmshield-api-previous", self.host.containers)

    def test_unhealthy_the_container_created_before_is_back_and_the_failed_one_s_folder_is_gone(self):
        self.host.healthy = False
        rc, _ = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertEqual(self.host.containers["gmshield-api"]["env"], f"GMSHIELD_SECRET={self.OLD}\n")
        self.assertEqual(list(self.folders.iterdir()), [])

    def test_the_env_file_is_split_into_files_and_variables(self):
        rc, out = self.redeploy()
        self.assertEqual(rc, 0, out)
        new = self.host.containers["gmshield-api"]
        self.assertEqual(new["env"], "GMSHIELD_SETTING=plain\n")          # what docker create read: no listed name
        [folder] = [Path(s) for s in new["sources"] if s.startswith(str(self.folders.resolve()))]
        self.assertIn(f"{folder}:/run/gmshield/secrets:ro", new["args"])
        self.assertEqual(self.held(), {"GMSHIELD_SECRET": self.NEW + "\n"})   # the last line wins; no empty file
        self.assertEqual(self.folders.stat().st_mode & 0o777, 0o700)
        self.assertEqual(folder.stat().st_mode & 0o777, 0o755)
        self.assertEqual((folder / "GMSHIELD_SECRET").stat().st_mode & 0o777, 0o644)
        self.assertTrue(folder.name.startswith("api-"))
        self.assertEqual([f for f in self.folders.iterdir()], [folder])     # the filtered env file is deleted
        env_file = new["args"][new["args"].index("--env-file") + 1]
        self.assertFalse(Path(env_file).exists())
        self.assertNotEqual(Path(env_file), self.env_file)
        for value in (self.OLD, self.NEW):
            self.assertNotIn(value, self.shown(out))
            self.assertNotIn(value, json.dumps(self.host.cmds))            # no command line, no log

    def test_a_redeploy_with_a_new_value_gets_a_new_folder_and_the_old_one_goes_with_its_container(self):
        self.assertEqual(self.redeploy()[0], 0)
        first = self.held()
        self.env_file.write_text(self.env_file.read_text() + f"GMSHIELD_SECRET={self.MORE}\n")
        self.host.failing.append(lambda c: c == ["docker", "rm", "-f", "gmshield-api-previous"])
        rc, out = self.redeploy()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.held(), {"GMSHIELD_SECRET": self.MORE + "\n"})
        self.assertEqual(self.held("gmshield-api-previous"), first)       # kept while its container is there
        self.assertEqual(len(list(self.folders.iterdir())), 2)
        self.host.failing.clear()
        self.host.containers.pop("gmshield-api-previous")                 # removed by hand, as the note says
        rc, out = self.redeploy()                                         # the next run deletes its folder
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(list(self.folders.iterdir())), 1)
        self.assertEqual(self.held(), {"GMSHIELD_SECRET": self.MORE + "\n"})
        for value in (self.OLD, self.NEW, self.MORE):
            self.assertNotIn(value, self.shown(out))

    def test_a_rollback_restarts_the_previous_container_with_its_own_folder(self):
        self.assertEqual(self.redeploy()[0], 0)
        before = self.host.containers["gmshield-api"]
        self.env_file.write_text(f"GMSHIELD_SECRET={self.MORE}\n")
        self.host.healthy = False
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIs(self.host.containers["gmshield-api"], before)       # the same container, the same folder
        self.assertEqual(self.held(), {"GMSHIELD_SECRET": self.NEW + "\n"})
        self.assertEqual(len(list(self.folders.iterdir())), 1)            # the failed one's folder is gone

    def test_a_create_that_fails_leaves_neither_its_folder_nor_its_env_file(self):
        self.host.failing.append(lambda c: c[:2] == ["docker", "run"] and "--rm" not in c)
        rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertEqual(list(self.folders.iterdir()), [])
        self.assertIn("rolled back", out)

    def test_a_crash_after_the_folder_is_written_leaves_nothing_behind(self):
        def crash(*a, **k):
            raise RuntimeError("boom")
        with mock.patch.object(stages, "container_args", crash):
            rc, out = self.redeploy()
        self.assertEqual(rc, 1)
        self.assertIn("RuntimeError: boom", out)                         # the stage failed with the folder written
        self.assertEqual(list(self.folders.iterdir()), [])               # the run's cleanup, as after any crash

    def test_crash_leftovers_go_and_a_mounted_folder_stays(self):
        self.assertEqual(self.redeploy()[0], 0)
        [kept] = list(self.folders.iterdir())
        stray = self.folders / "api-20261201-000000-x-abc"
        stray.mkdir()
        (stray / "GMSHIELD_SECRET").write_text("x\n")
        (self.folders / ".api-left.env").write_text("GMSHIELD_SETTING=plain\n")
        self.host.failing.append(lambda c: c[:2] == ["docker", "ps"])     # Docker cannot say: nothing is deleted
        self.assertEqual(stages.prune_secret_folders(self.s), [])
        self.assertTrue(stray.is_dir())
        self.host.failing.clear()
        self.assertEqual(stages.prune_secret_folders(self.s), [".api-left.env", stray.name])
        self.assertEqual(list(self.folders.iterdir()), [kept])
        self.host.failing.append(lambda c: c[:2] == ["docker", "inspect"] and c[3] == FakeHost.MOUNTS)
        self.assertEqual(stages.prune_secret_folders(self.s), [])
        self.assertEqual(list(self.folders.iterdir()), [kept])

    def test_a_folder_that_could_not_be_deleted_is_not_reported_and_nothing_raises(self):
        stray = self.folders / "api-x"
        stray.mkdir(parents=True)
        with mock.patch.object(stages.shutil, "rmtree", lambda path, ignore_errors=False: None):
            self.assertEqual(stages.prune_secret_folders(self.s), [])
        self.assertTrue(stray.is_dir())
        with mock.patch.object(stages, "capture", side_effect=RuntimeError("boom")):
            self.assertEqual(stages.prune_secret_folders(self.s), [])   # a rollback goes on

    def test_poll_deletes_crash_leftovers_first(self):
        stray = self.folders / "api-x"
        stray.mkdir(parents=True)
        self.s.repos = []
        with mock.patch.object(pipeline, "cleanup_label", lambda label: None), \
                mock.patch.object(pipeline.housekeeping, "maybe_run", lambda s: None):
            self.assertEqual(pipeline.poll(self.s), 0)
        self.assertFalse(stray.exists())

    def test_a_service_off_the_lists_keeps_its_env_file_as_it_is(self):
        config.SECRET_FILES.pop("api")
        rc, out = self.redeploy()
        self.assertEqual(rc, 0, out)
        new = self.host.containers["gmshield-api"]
        self.assertEqual(new["args"][new["args"].index("--env-file") + 1], str(self.env_file))
        self.assertNotIn("/run/gmshield/secrets", " ".join(new["args"]))
        self.assertFalse(self.folders.exists())


class SplitEnvFileTest(unittest.TestCase):
    """Read as `docker --env-file` reads it, so the app sees the values it saw as variables."""

    def test_docker_s_reading(self):
        text = ("\ufeffGMSHIELD_A=1\n# GMSHIELD_B=comment\n\n   GMSHIELD_B= spaced value \r\nGMSHIELD_C=x=y\n"
                "GMSHIELD_D\nGMSHIELD_E\nOTHER=keep me\n  OTHER2=indented\nGMSHIELD_A=2")
        kept, values = stages.split_env_file(text, ("GMSHIELD_A", "GMSHIELD_B", "GMSHIELD_C", "GMSHIELD_D"))
        self.assertEqual(values, {"GMSHIELD_A": "2", "GMSHIELD_B": " spaced value ", "GMSHIELD_C": "x=y"})
        self.assertEqual(kept, ["GMSHIELD_E", "OTHER=keep me", "  OTHER2=indented"])   # GMSHIELD_D: listed, dropped

    def test_production_only(self):
        c = contract_from('[service]\nport = 80\n')
        self.assertIn("/srv/ci/run-secrets/api-1:/run/gmshield/secrets:ro",
                      prod_args(c, secrets_dir=Path("/srv/ci/run-secrets/api-1")))
        self.assertNotIn("/run/gmshield/secrets", " ".join(prod_args(c)))
        with self.assertRaisesRegex(ValueError, "production containers only"):
            staging_args(c, secrets_dir=Path("/srv/ci/run-secrets/api-1"))

    def test_the_lists_are_the_apps_own(self):
        self.assertEqual(set(config.SECRET_FILES), {"backend", "worker", "frontend"})
        self.assertEqual(config.SECRET_FILES["frontend"], ("GMSHIELD_FRONTEND_CREDENTIAL",))
        self.assertEqual(config.SECRET_FILES["backend"], (     # StartupSettings.SECRETS, in its order
            "GMSHIELD_DB_PASSWORD", "GMSHIELD_REDIS_PASSWORD", "GMSHIELD_VAULT_MASTER_KEY", "GMSHIELD_VAULT_INDEX_KEY",
            "GMSHIELD_GOOGLE_CLIENT_ID", "GMSHIELD_GOOGLE_CLIENT_SECRET", "GMSHIELD_FRONTEND_CREDENTIAL",
            "GMSHIELD_WORKER_CREDENTIAL", "GMSHIELD_MAIL_APP_PASSWORD", "GMSHIELD_VAULT_PREVIOUS_MASTER_KEY"))
        self.assertEqual(config.SECRET_FILES["worker"], (      # settings.FILE_SECRETS, MODEL_KEYS expanded
            "GMSHIELD_WORKER_CREDENTIAL", "GMSHIELD_REDIS_PASSWORD", "GMSHIELD_QDRANT_API_KEY",
            "GMSHIELD_AZURE_OPENAI_API_KEY", "GMSHIELD_ANTHROPIC_API_KEY", "GMSHIELD_OPENAI_API_KEY"))


class ExportTest(unittest.TestCase):
    """gitops.export never waits without a limit for a `git archive` that is stuck (it would hold the run and
    the pipeline's lock): on any error the process is killed before the pipes are closed."""
    def test_a_stuck_git_archive_is_killed(self):
        real, started = subprocess.Popen, []

        def stuck(cmd, **kw):
            started.append(real(["sleep", "600"], **kw))
            return started[-1]

        @contextlib.contextmanager
        def read_at_once(**kw):
            yield mock.Mock()

        cases = {"the archive cannot be read": (mock.Mock(side_effect=RuntimeError("bad archive")), RuntimeError),
                 "git does not end": (read_at_once, subprocess.TimeoutExpired)}
        for why, (opened, error) in cases.items():
            with self.subTest(why), tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(gitops.subprocess, "Popen", stuck), \
                    mock.patch.object(gitops.tarfile, "open", opened), \
                    mock.patch.object(gitops, "ARCHIVE_SECONDS", 0.2):
                t0 = time.monotonic()
                with self.assertRaises(error):
                    gitops.export(Path(d), SHA, Path(d) / "src")
                self.assertLess(time.monotonic() - t0, 20)
                self.assertEqual(started[-1].returncode, -9)                # killed, not waited for


class CleanupTest(unittest.TestCase):
    def test_cleanup_label_removes_containers_networks_volumes_and_stage_images(self):
        ran = []
        listed = {"ps": "c1", "network": "n1", "volume": "v1 v2", "image": "i1 i1"}
        with mock.patch.object(dockerops, "capture", lambda cmd, timeout=120: (0, listed[cmd[1]])), \
                mock.patch.object(dockerops, "sh", lambda cmd, *a, **k: ran.append(cmd) or 0):
            dockerops.cleanup_label("gmshield-ci.run=r")
        self.assertEqual(ran, [["docker", "rm", "-f", "-v", "c1"], ["docker", "network", "rm", "n1"],
                               ["docker", "volume", "rm", "-f", "v1", "v2"], ["docker", "image", "rm", "-f", "i1"]])

    def test_nothing_listed_nothing_removed(self):
        ran = []
        with mock.patch.object(dockerops, "capture", lambda cmd, timeout=120: (0, "")), \
                mock.patch.object(dockerops, "sh", lambda cmd, *a, **k: ran.append(cmd) or 0):
            dockerops.cleanup_label("gmshield-ci.run=r")
        self.assertEqual(ran, [])


class SonarTest(unittest.TestCase):
    """sonar.analyze and jdk_home with Docker and the SonarQube API replaced."""
    DIGEST = "4"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.sh_calls = []
        self.copy_ok = True
        self.scanner_rc = 0
        self.scanner_log = "INFO done\n"
        for p in (mock.patch.object(sonar, "sh", self.fake_sh),
                  mock.patch.object(sonar.Session, "ensure_up", classmethod(lambda cls, *a, **k: None)),
                  mock.patch.object(sonar, "token", lambda: "tok"),
                  mock.patch.object(sonar, "api", self.fake_api),
                  mock.patch.object(sonar.time, "sleep", lambda s: None)):
            p.start()
            self.addCleanup(p.stop)

    def fake_sh(self, cmd, log=None, timeout=600, env=None, cwd=None):
        self.sh_calls.append(cmd)
        if cmd[:2] == ["docker", "cp"] and self.copy_ok:
            dest = Path(cmd[3])
            dest.mkdir(parents=True)
            (dest / "release").write_text('JAVA_VERSION="27"')
        return 0

    def fake_api(self, method, path, params=None, auth=None, timeout=30):
        return 200, {"/api/ce/task": {"task": {"status": "SUCCESS", "analysisId": "a1"}},
                     "/api/qualitygates/project_status": {"projectStatus": {"status": "OK", "conditions": []}},
                     }.get(path, {})

    def run_obj(self):
        s = settings(self.tmp / "home", sonar=60)
        run = types.SimpleNamespace(s=s, id=RUN_ID, sha=SHA, dir=self.tmp / "art", work=self.tmp / "work",
                                    src=self.tmp / "src", repo=types.SimpleNamespace(name="GMshield-backend"))
        run.dir.mkdir()
        run.src.mkdir()
        test = self

        class Docker(FakeDocker):
            def run(self, name, image, args, **kw):
                self.calls.append((name, image, args, kw))
                kw["log"].write_text(test.scanner_log)
                if test.scanner_rc == 0:
                    (run.src / ".scannerwork").mkdir(exist_ok=True)
                    (run.src / ".scannerwork" / "report-task.txt").write_text("ceTaskId=t1\ndashboardUrl=x\n")
                return test.scanner_rc
        run.docker = Docker()
        return run

    def reports(self, run, classes=True, jars=("a.jar",)):
        r = run.dir / "unit-tests"
        if classes:
            (r / "classes").mkdir(parents=True)
        if jars is not None:
            (r / "libraries").mkdir(parents=True)
            for j in jars:
                (r / "libraries" / j).write_text("jar")

    def scan(self, run):
        outcome, metrics, files, detail = sonar.analyze(run)
        name, image, args, kw = run.docker.calls[0]
        return outcome, metrics, args, kw

    def test_jdk_home_and_libraries_passed(self):
        run = self.run_obj()
        self.reports(run)
        outcome, m, args, kw = self.scan(run)
        self.assertEqual(outcome, "ok")
        jdk = run.s.cache / "jdk" / self.DIGEST
        self.assertIn("-Dsonar.java.binaries=.gmshield-reports/classes", args)
        self.assertIn(f"-Dsonar.java.jdkHome={sonar.JDK_MOUNT}", args)
        self.assertIn((jdk, sonar.JDK_MOUNT, "ro"), kw["mounts"])
        self.assertIn("-Dsonar.java.libraries=.gmshield-reports/libraries/*.jar", args)
        self.assertIn("-Dsonar.java.test.libraries=.gmshield-reports/classes,.gmshield-reports/libraries/*.jar", args)
        self.assertEqual(m["warnings"], [])
        self.assertTrue((jdk / "release").is_file())
        self.assertIn(["docker", "rm", "-f", "-v", f"gmshield-ci-{RUN_ID}-jdk"], self.sh_calls)

    def test_jdk_cache_is_reused(self):
        run = self.run_obj()
        jdk = run.s.cache / "jdk" / self.DIGEST
        jdk.mkdir(parents=True)
        (jdk / "release").write_text("x")
        self.assertEqual(sonar.jdk_home(run, run.dir / "l.log"), jdk)
        self.assertEqual(self.sh_calls, [])

    def test_incomplete_jdk_cache_is_replaced(self):
        run = self.run_obj()
        jdk = run.s.cache / "jdk" / self.DIGEST
        jdk.mkdir(parents=True)
        (jdk / "stale").write_text("x")                      # no release file: an interrupted copy
        self.assertEqual(sonar.jdk_home(run, run.dir / "l.log"), jdk)
        self.assertTrue((jdk / "release").is_file())
        self.assertFalse((jdk / "stale").exists())

    def test_failed_copy_warns_without_gate_change(self):
        self.copy_ok = False
        run = self.run_obj()
        self.reports(run)
        outcome, m, args, _ = self.scan(run)
        self.assertEqual((outcome, m["status"]), ("ok", "OK"))
        self.assertFalse(any("jdkHome" in a for a in args))
        self.assertTrue(any("could not be prepared" in w for w in m["warnings"]))
        self.assertFalse((run.s.cache / "jdk" / self.DIGEST).exists())
        self.assertFalse((run.s.cache / "jdk" / f"{self.DIGEST}.partial").exists())

    def test_no_libraries_without_jars(self):
        for jars in ((), None):
            with self.subTest(jars=jars):
                shutil.rmtree(self.tmp, ignore_errors=True)
                self.tmp.mkdir()
                run = self.run_obj()
                self.reports(run, jars=jars)
                _, _, args, _ = self.scan(run)
                self.assertFalse(any("libraries" in a for a in args))

    def test_no_java_no_jdk(self):
        run = self.run_obj()
        _, m, args, kw = self.scan(run)
        self.assertFalse(any(a.startswith("-Dsonar.java") for a in args))
        self.assertEqual(self.sh_calls, [])
        self.assertEqual(m["warnings"], [])

    def test_unresolved_types_warn(self):
        self.scanner_log = "WARN Unresolved imports/types have been detected during analysis.\n"
        run = self.run_obj()
        self.reports(run)
        outcome, m, _, _ = self.scan(run)
        self.assertEqual((outcome, m["status"]), ("ok", "OK"))
        self.assertTrue(any("Unresolved imports/types" in w for w in m["warnings"]))

    def test_warnings_kept_when_the_scanner_fails(self):
        self.copy_ok = False
        self.scanner_rc = 2
        self.scanner_log = "WARN Unresolved imports/types\n"
        run = self.run_obj()
        self.reports(run)
        outcome, m, _, _ = self.scan(run)
        self.assertEqual(outcome, "error")
        self.assertEqual(len(m["warnings"]), 2)


class ToolsTest(unittest.TestCase):
    def test_throwaway_images_are_pinned(self):
        import tomllib
        tools = tomllib.loads((config.RUNNER_DIR / "tools.toml").read_text())
        for name in ("postgres", "redis", "jdk27"):
            self.assertRegex(tools["images"][name], r"^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
        self.assertEqual(tools["limits"]["integration_tests"], 1800)
        self.assertEqual(set(stages.SERVICE_SPECS), set(config.SERVICES))

    def test_service_credentials_match_backend_test_mode(self):
        """GMshield-backend's application-test-mode.yaml fixes these; the pipeline must match them."""
        pg = stages.SERVICE_SPECS["postgres"]["env"]
        self.assertEqual((pg["POSTGRES_DB"], pg["POSTGRES_USER"], pg["POSTGRES_PASSWORD"]),
                         ("gmshield", "gmshield", "gmshield-test-mode"))
        self.assertNotIn("--requirepass", stages.SERVICE_SPECS["redis"]["args"])


if __name__ == "__main__":
    unittest.main()
