"""Orchestration: poll GitHub, run the develop or main flow, keep state, write reports."""
from __future__ import annotations

import fcntl
import json
import re
import shutil
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import e2e, github, gitops, housekeeping, leak, report, sonar, stages
from .config import RUNNER_DIR, Contract, ContractError, Repo, Settings, default_service, load_contract
from .dockerops import Docker, capture, cleanup_label, inspect, prune_images, sh

TITLES = {"sca": "SCA & SBOM (Trivy)", "iac": "IaC misconfiguration (Trivy)"}
HOTFIX = "hotfix"                  # the flow of a hotfix branch, and the name of its artifacts folder
REQUIRED_CONTEXT = "gmshield-ci/develop"   # the status GitHub requires on a pull request into main
# The new version's unit tests, before the runner updates itself. On 2026-12-05 the suite passed 300 s on
# roberto-server (4 CPUs) and the runner kept its old version; the slow modules now run their tests side by
# side (tests/parallel.py) and take about half of this.
SELF_TEST_SECONDS = 600
REDEPLOY = "redeploy"     # Run.mode of `redeploy <repo>`: recorded with the runs of main, under this mode
SHA_LABEL = '{{index .Config.Labels "gmshield.sha"}}'      # set on every production container (config.container_args)
_SHA = re.compile(r"[0-9a-f]{40}")


def now() -> datetime:
    return datetime.now(timezone.utc)


def log(msg: str) -> None:
    print(f"{now():%Y-%m-%d %H:%M:%S}Z {msg}", flush=True)


class Run:
    def __init__(self, s: Settings, repo: Repo, branch: str, sha: str, mirror: Path, mode: str,
                 old: str | None = None, push: list[str] | None = None, ref: str | None = None):
        self.s, self.repo, self.branch, self.sha, self.mirror = s, repo, branch, sha, mirror
        self.ref = ref or branch              # the git branch: differs from `branch` in the hotfix flow only
        self.mode, self.old, self.push = mode, old, push or [sha]
        self.short = sha[:8]
        self.started = now()
        self.id = f"{self.started:%Y%m%d-%H%M%S}-{self.short}"
        self.dir = s.artifacts / repo.name / branch / self.id
        self.work = s.work / self.id
        self.src = self.work / "src"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        self.records: list[stages.Record] = []
        self.lock = threading.Lock()
        self.titles = TITLES
        self.docker = Docker(s.ci_slice, self.id, s.instance)
        self.contract = Contract()
        self.tree = ""
        self.commit: dict = {}
        self.log_opts = sha
        self.image_built = self.deployed = self.rolled_back = False
        self.previous_image: str | None = None
        self.previous_kept = self.previous_running = False   # gmshield-<service>-previous, kept for rollback
        self.promotions: dict = {}
        self.result = "running"
        self.notes: list[str] = []
        self.release_tag: str | None = None

    # names derived from the contract
    @property
    def local_image(self) -> str:
        return f"gmshield-ci/{self.contract.service}:{self.sha}"

    @property
    def prod_image(self) -> str:
        return f"{self.s.registry}/gmshield-{self.contract.service}:{self.sha}"

    @property
    def prod_name(self) -> str:
        return f"gmshield-{self.contract.service}"

    @property
    def on_github(self) -> bool:
        return self.repo.url.startswith("https://github.com/")

    def log(self, msg: str) -> None:
        line = f"{now():%H:%M:%S}Z [{self.repo.name}/{self.ref}@{self.short}] {msg}"
        print(line, flush=True)
        with open(self.dir / "pipeline.log", "a") as fh:
            fh.write(line + "\n")


# ------------------------------------------------------------------ state

def _read(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str))
    tmp.replace(path)          # atomic: a crash never leaves a half-written state file


@contextmanager
def single_instance(s: Settings):
    s.state_dir.mkdir(parents=True, exist_ok=True)
    fh = open(s.state_dir / "poll.lock", "w")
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


# ------------------------------------------------------------------ stages shared by flows

def _resolve(run: Run):
    gitops.export(run.mirror, run.sha, run.src)
    try:
        run.contract = load_contract(run.src, run.repo.name)
    except ContractError as e:
        why = f"contract refused: {e}"
        return "error", {"error": why}, [], why
    run.tree = gitops.tree(run.mirror, run.sha)
    run.commit = gitops.commit_info(run.mirror, run.sha)
    c = run.contract
    m = {"flow": f"{run.branch} ({run.mode})", "tree": run.tree, "contract": c.present,
         "dockerfile": c.has_dockerfile, "stages": c.dockerfile_stages, "service": c.service,
         "http_port": c.port, "commits_in_push": len(run.push)}
    detail = (f"contract {'found' if c.present else 'missing'}, Dockerfile {'found' if c.has_dockerfile else 'missing'}"
              f", {len(run.push)} commit(s) in push")
    return "ok", m, [], detail


def _source_checks(run: Run, with_tests: bool) -> None:
    jobs = [("secrets", "Secret scan (Gitleaks)", "secrets", stages.secrets),
            ("sast", "SAST (Semgrep)", "sast", stages.sast),
            ("sca_iac", "SCA, SBOM & IaC (Trivy)", ["sca", "iac"], stages.sca_iac)]
    if with_tests:
        jobs.insert(0, ("unit_tests", "Unit tests", "unit_tests", stages.unit_tests))
    with ThreadPoolExecutor(max_workers=2) as ex:
        for f in [ex.submit(stages.execute, run, *j) for j in jobs]:
            f.result()


def _passed(run: Run) -> bool:
    return all(r.status in ("passed", "skipped") for r in run.records)


# ------------------------------------------------------------------ flows

def develop_flow(run: Run) -> None:
    """develop: unit tests + SAST + secrets + SCA/IaC, image build+scan, active DAST and NFR-1, the end-to-end test
    and the SM-1 leak test (full runs of the backend, frontend and worker), then the gate."""
    if run.mode == "light":
        run.log_opts = f"{run.sha}^!"
        _source_checks(run, with_tests=False)
    else:
        if run.old and gitops.is_ancestor(run.mirror, run.old, run.sha):
            run.log_opts = f"{run.old}..{run.sha}"
        _source_checks(run, with_tests=True)
        stages.execute(run, "sonar", "SAST & quality (SonarQube)", "sonar", sonar.analyze)
        stages.execute(run, "image", "Container image (build, SBOM & scan)", "image", stages.image)
        stages.execute(run, "integration_tests", "Integration tests", None, stages.integration_tests)
        stages.execute(run, "dast", "DAST (OWASP ZAP, active, staging)", "dast_develop", stages.dast_staging)
        if not any(r.key == "nfr1" for r in run.records):   # the staging session records it when it runs
            stages.execute(run, "nfr1", stages.NFR1_TITLE, "nfr1", stages.nfr1_not_run)
        if run.contract.service in e2e.SERVICES:          # no gate key: ok passes, anything else fails the run
            stages.execute(run, "e2e", e2e.TITLE, None, e2e.stage)
            stages.execute(run, "leak", leak.TITLE, None, leak.stage)   # its own stack: e2e's verdict hides nothing
    run.result = "passed" if _passed(run) else "failed"
    if run.mode == "full" and run.result == "passed":
        promos = _read(run.s.state_dir / "promotions.json", {})
        promos.setdefault(run.repo.name, {})[run.tree] = {"sha": run.sha, "run": run.id, "at": now().isoformat()}
        _write(run.s.state_dir / "promotions.json", promos)
        run.notes.append("Quality gate passed: this exact code may now be merged to main.")


def _cut_from_main(run: Run):
    main = gitops.head(run.mirror, "main")
    if main and gitops.is_ancestor(run.mirror, main, run.sha):
        run.log_opts = f"{main}..{run.sha}"
        return "ok", {"main": main}, [], f"holds main's head {main[:8]}"
    why = (f"{run.ref} does not hold main's head{f' {main[:8]}' if main else ''}: cut the hotfix from main, "
           "or merge main into it, then push again")
    return "error", {"error": why}, [], why


def hotfix_flow(run: Run) -> None:
    """hotfix/*: an urgent fix cut from main, on its way to main without passing develop. Fewer checks than develop:
    the branch must hold main's head, then unit tests + secrets + SAST + SCA/IaC. No SonarQube, staging image, active
    DAST, NFR-1, end-to-end or SM-1: those run on develop when the sync pull request brings the fix there. A pass
    records the tree as promotable, so the main run that follows the merge deploys it (rebuilt and scanned image,
    health check, passive DAST and rollback, as for any release)."""
    [base] = stages.execute(run, "hotfix_base", "Hotfix base (cut from main)", None, _cut_from_main)
    if base.status == "passed":
        _source_checks(run, with_tests=True)
    run.result = "passed" if _passed(run) else "failed"
    if run.result == "passed":
        promos = _read(run.s.state_dir / "promotions.json", {})
        promos.setdefault(run.repo.name, {})[run.tree] = {"sha": run.sha, "run": run.id, "at": now().isoformat(),
                                                          "hotfix": run.ref}
        _write(run.s.state_dir / "promotions.json", promos)
        run.notes.append(f"Hotfix checks passed ({run.ref}): this exact code may now be merged to main. It skipped "
                         "SonarQube, the active DAST, NFR-1, the end-to-end test and SM-1, which run on develop "
                         "once the sync pull request is merged there.")


def _sync_develop(run: Run) -> None:
    """After a release: when develop lacks main's head (a merge commit, a hotfix), open the sync pull request."""
    if not (run.s.sync_after_release and run.on_github):
        return
    develop = gitops.head(run.mirror, "develop")
    if not develop or gitops.is_ancestor(run.mirror, run.sha, develop):
        return
    try:
        opened, what = github.open_sync(run.s.org, run.repo.name, run.sha, run.release_tag or run.short)
    except Exception as e:                    # never fails a release
        opened, what = False, f"failed ({type(e).__name__})"
    run.log(f"sync into develop: {what}")
    run.notes.append(f"Sync into develop: {what}." + ("" if opened else " develop does not have this release's "
                                                      "commit yet."))


def main_flow(run: Run) -> None:
    """main: promotion check, rebuild + image gate, publish, deploy, passive DAST, rollback or release."""
    run.promotions = _read(run.s.state_dir / "promotions.json", {})
    [promo] = stages.execute(run, "promotion", "Promotion check (passed develop)", "promotion", stages.promotion)
    if promo.status != "passed":
        run.result = "blocked"
        run.notes.append("Not deployed: merge to main only code that passed the develop pipeline.")
        return
    [img] = stages.execute(run, "image", "Container image (build, SBOM & scan)", "image", stages.image)
    if img.status == "failed":
        run.result = "failed"
        run.notes.append("Not deployed: the production image failed its gate.")
        return
    if run.contract.has_dockerfile:
        [pub] = stages.execute(run, "publish", "Publish image (local registry)", None, stages.publish)
        if pub.status == "passed":
            stages.execute(run, "deploy", "Deploy (prd)", None, stages.deploy)
        if run.deployed:
            [dast] = stages.execute(run, "dast_prod", "DAST post-deploy (prd, passive)", "dast_main",
                                    stages.dast_production)
            if dast.status == "failed" and run.s.gates.get("dast_main", {}).get("rollback_on_fail", True):
                msg = stages.rollback(run, run.dir / "deploy.log")
                run.notes.append(f"Post-deploy DAST failed: {msg}.")
            else:
                _public_scan(run)
    elif run.contract.self_update and _passed(run):
        stages.execute(run, "deploy", "Deploy (pipeline self-update)", None, _self_update)
    run.result = "passed" if _passed(run) else "failed"
    if run.result == "passed":
        stages.mark_prod(run)
        [rel] = stages.execute(run, "release", "Release", None, _release)
        if rel.status == "passed":
            _sync_develop(run)


def _public_scan(run: Run) -> None:
    """Launch step D8: the public address scanned through the internet once production stands. Findings over the
    [dast_public] gate roll back like [dast_main]'s; a scan that could not run (the internet, Cloudflare) fails the
    run and keeps the new version, since that says nothing about it."""
    [pub] = stages.execute(run, "dast_public", "DAST post-deploy (public address, passive)", "dast_public",
                           stages.dast_public)
    could_not_run = pub.outcome == "error"
    if pub.status == "failed" and not could_not_run and \
            run.s.gates.get("dast_public", {}).get("rollback_on_fail", True):
        msg = stages.rollback(run, run.dir / "deploy.log")
        run.notes.append(f"Post-deploy DAST of the public address failed: {msg}.")
        return
    if pub.status == "failed" and could_not_run:
        run.notes.append("The public address could not be scanned: the new version stands, but this run is not a "
                         "release. Look at dast-public/zap.log, then merge again or rerun main.")
    stages.discard_previous(run)    # the new version stands; the kept previous one goes


def redeploy_flow(run: Run) -> None:
    """`redeploy <repo>` (security report F5): the production container created again from the image it runs,
    with the env file and the certificates as they are now. No build, no gate, no publish, no post-deploy scan,
    no :prod tag and no release: only the deploy stage, with its health check and its rollback."""
    stages.execute(run, "deploy", "Redeploy (prd, same image, env file as it is now)", None, stages.redeploy)
    name, prev = run.prod_name, run.prod_name + stages.PREVIOUS_SUFFIX
    if run.deployed:
        stages.discard_previous(run)    # the new container stands; the one with the old settings goes
        run.notes.append(f"Redeploy: {name} was created again from the image it ran, with the env file "
                         "and the certificates as they are now. Nothing was built or published; the release is "
                         "the same.")
        if _exists(prev):               # the removal's exit code is not looked at: ask Docker
            run.notes.append(f"{prev} could not be removed. It holds the old settings, and the next deploy would "
                             f"take it for the last good version: remove it by hand (docker rm -f {prev}).")
    elif run.rolled_back:
        state = "is running again" if run.previous_running else "is back, stopped as it was"
        run.notes.append(f"Redeploy failed and was rolled back: the previous container {state}, with the env file "
                         "it was created with (the old values). If a data service or the backend no longer accepts "
                         "those, it stays unhealthy until a redeploy passes.")
    elif run.previous_kept:
        # The command that fits what exists: the rollback may have stopped at the rename or only at the start.
        if _exists(prev):
            rm = f"docker rm -f {name} && " if _exists(name) else ""
            where, how = f"is kept as {prev}", f"{rm}docker rename {prev} {name} && docker start {name}"
        elif _exists(name):
            where, how = f"has its name back ({name}) but did not start", f"docker start {name}"
        else:
            where, how = "is not there under either name", f"docker ps -a --filter name={name}"
        run.notes.append(f"Redeploy failed and the ROLLBACK FAILED: {name} is down. The last good container "
                         f"{where}. Next: {how}")
    else:
        run.notes.append("Redeploy refused: production is unchanged.")
    run.result = "passed" if _passed(run) else "failed"


def _exists(container: str) -> bool:
    return inspect(container, "{{.Config.Image}}") is not None


def _self_update(run: Run):
    """GMshield-pipeline on main: fast-forward the live runner, after the new code's tests pass."""
    if not (RUNNER_DIR / ".git").exists():
        return "skipped", {}, [], "runner is not a git checkout"
    _, url = capture(["git", "-C", str(RUNNER_DIR), "remote", "get-url", "origin"])
    norm = lambda u: u.rstrip("/").removesuffix(".git").lower()
    if norm(url) != norm(run.repo.url):
        return "skipped", {}, [], "runner is not a checkout of this repository"
    log = run.dir / "self-update.log"
    if sh([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."], log, SELF_TEST_SECONDS,
          cwd=run.src) != 0:
        return "error", {"error": "new pipeline version failed its unit tests; runner not updated"}, \
            ["self-update.log"], "unit tests failed; runner kept"
    _, old = capture(["git", "-C", str(RUNNER_DIR), "rev-parse", "HEAD"])
    if sh(["git", "-C", str(RUNNER_DIR), "fetch", "-q", "origin", "main"], log, 300) != 0 or \
            sh(["git", "-C", str(RUNNER_DIR), "merge", "-q", "--ff-only", run.sha], log, 120) != 0:
        return "error", {"error": "runner could not fast-forward"}, ["self-update.log"], "fast-forward failed"
    return "ok", {"from": old, "to": run.sha}, ["self-update.log"], \
        f"runner {old[:8]} -> {run.short} (active from the next poll)"


def _release(run: Run):
    tag = f"r{run.started:%Y.%m.%d-%H%M}-{run.short}"
    run.release_tag = tag
    rel = run.s.artifacts / run.repo.name / "releases" / tag
    rel.mkdir(parents=True, exist_ok=True)
    link = rel / "run"
    if not link.exists():
        link.symlink_to(Path("..") / ".." / run.branch / run.id)
    info = {"tag": tag, "repo": run.repo.name, "sha": run.sha, "tree": run.tree, "commit": run.commit,
            "image": run.prod_image if run.image_built else None, "run": run.id, "at": now().isoformat()}
    stages.write_json(rel / "release.json", info)
    (rel / "RELEASE.md").write_text(
        f"# {run.repo.name} {tag}\n\n- Commit: `{run.sha}` {run.commit.get('subject', '')}\n"
        f"- Image: `{info['image'] or 'none (no Dockerfile)'}`\n- Pipeline run: [run/summary.md](run/summary.md)\n")
    gh = (github.create_release(run.s.org, run.repo.name, tag, run.sha, run.commit.get("subject", ""))
          if run.on_github else "skipped (not a GitHub repository)")
    return "ok", {"tag": tag, "github": gh}, [f"../../releases/{tag}/RELEASE.md"], \
        f"{tag}{' (GitHub release created)' if gh == 'created' else ''}"


def execute_run(s: Settings, repo: Repo, branch: str, sha: str, mirror: Path, mode: str = "full",
                old: str | None = None, push: list[str] | None = None, ref: str | None = None) -> Run:
    run = Run(s, repo, branch, sha, mirror, mode, old, push, ref)
    t0 = time.monotonic()
    run.log(f"run {run.id} started ({mode})")
    # A hotfix reports under the context a pull request into main requires: its pass is what allows that merge.
    context = REQUIRED_CONTEXT if branch == HOTFIX else f"gmshield-ci/{branch}"
    report_status = mode == "full" and run.on_github
    if report_status:
        github.status(s.org, repo.name, sha, "pending", context, f"roberto-server pipeline running ({run.id})")
    try:
        [res] = stages.execute(run, "resolve", "Resolve flow", None, _resolve)
        if res.status != "passed":
            run.result = "failed"
            if mode == REDEPLOY:
                run.notes.append("Redeploy stopped before the deploy stage (the release's files or its contract "
                                 "could not be read): production is unchanged.")
        elif mode == REDEPLOY:
            redeploy_flow(run)
        elif branch == "main":
            main_flow(run)
        elif branch == HOTFIX:
            hotfix_flow(run)
        else:
            develop_flow(run)
    except Exception:
        run.result = "failed"
        run.log("pipeline crashed:\n" + traceback.format_exc())
        if mode == REDEPLOY:
            run.notes.append("Redeploy crashed: what it left is not known. Look at `docker ps -a --filter "
                             "name=gmshield-`, then run the redeploy again: it goes on from a container left "
                             "aside as gmshield-<service>-previous.")
    finally:
        run.seconds = round(time.monotonic() - t0, 1)
        try:
            report.write_run(run)
        except Exception:
            run.log("report failed:\n" + traceback.format_exc())
        run.docker.cleanup()
        stages.prune_secret_folders(s)        # secrets folders no container mounts (a crash, a failed create)
        shutil.rmtree(run.work, ignore_errors=True)
        if run.contract.service:
            prune_images(f"gmshield-ci/{run.contract.service}", s.limit("keep_images_per_service", 3))
        sh(["docker", "image", "prune", "-f", "--filter", "dangling=true"], None, 300)
    warned = len(report.warnings_of(run.records))
    if report_status:
        state = {"passed": "success", "blocked": "failure"}.get(run.result, "failure")
        blockers = [r.title for r in run.records if r.status == "failed"]
        what = "HOTFIX checks (reduced) " if branch == HOTFIX else ""
        desc = f"{what}{run.result.upper()} on roberto-server" + (f": {', '.join(blockers)}" if blockers else "")
        if warned and not blockers:
            desc += f" ({warned} warning{'s' if warned != 1 else ''}, see the run summary)"
        github.status(s.org, repo.name, sha, state, context, desc[:140])
    run.log(f"run {run.id} finished: {run.result.upper()} in {run.seconds}s"
            + (f", {warned} warning(s)" if warned else ""))
    return run


# ------------------------------------------------------------------ polling

def process(s: Settings, repo: Repo, branch: str, mirror: Path, last: str | None, sha: str) -> Run:
    if branch == "develop":
        push = gitops.new_commits(mirror, last, sha)
        limit = s.limit("max_intermediate_commits", 20)
        for c in push[:-1][-limit:]:          # every earlier commit of the push gets a light scan
            execute_run(s, repo, branch, c, mirror, "light", push=[c])
        return execute_run(s, repo, branch, sha, mirror, "full", old=last, push=push)
    return execute_run(s, repo, branch, sha, mirror, "full", old=last)


def hotfix_refs(s: Settings, mirror: Path, seen: dict) -> list[tuple[str, str]]:
    """(branch, head) of each hotfix branch the poll must run: its head is new to `seen` and main does not hold it
    yet (a branch just created at main, or already merged, has nothing to check). At most `max_hotfix_branches`."""
    if not s.hotfix_prefix:
        return []
    main = gitops.head(mirror, "main")
    out = []
    for ref in gitops.branches(mirror, s.hotfix_prefix):
        sha = gitops.head(mirror, ref)
        if not sha or seen.get(ref) == sha:
            continue
        if main and gitops.is_ancestor(mirror, sha, main):
            continue
        out.append((ref, sha))
    return out[:s.limit("max_hotfix_branches", 5)]


def _record_hotfix(state: dict, state_file: Path, run: Run, live: list[str]) -> None:
    """One entry per repo: the last hotfix run, and the head already run of every hotfix branch still there."""
    entry = state.setdefault(run.repo.name, {}).get(HOTFIX) or {}
    refs = {r: c for r, c in (entry.get("refs") or {}).items() if r in live}
    refs[run.ref] = run.sha
    state[run.repo.name][HOTFIX] = {"sha": run.sha, "run": run.id, "result": run.result, "at": now().isoformat(),
                                    "ref": run.ref, "refs": refs}
    _write(state_file, state)


def poll(s: Settings) -> int:
    with single_instance(s) as ok:
        if not ok:
            log("another pipeline run is in progress; skipping this poll")
            return 0
        cleanup_label(f"gmshield-ci.instance={s.instance}")   # leftovers of this installation's crashed runs
        stages.prune_secret_folders(s)        # and the secrets folders of production containers no longer there
        state_file = s.state_dir / "state.json"
        state = _read(state_file, {})
        try:
            for repo in s.repos:
                try:
                    mirror = gitops.sync_mirror(repo, s.mirrors)
                except gitops.GitError as e:
                    log(f"{repo.name}: cannot sync mirror: {e}")
                    continue
                seen = ((state.get(repo.name) or {}).get(HOTFIX) or {}).get("refs") or {}
                for ref, sha in hotfix_refs(s, mirror, seen):      # first: a hotfix does not wait for develop
                    log(f"{repo.name}/{ref}: hotfix {sha[:8]}")
                    run = execute_run(s, repo, HOTFIX, sha, mirror, "full", ref=ref)
                    _record_hotfix(state, state_file, run, gitops.branches(mirror, s.hotfix_prefix))
                for branch in s.branches:
                    sha = gitops.head(mirror, branch)
                    last = state.get(repo.name, {}).get(branch, {}).get("sha")
                    if not sha or sha == last:
                        continue
                    log(f"{repo.name}/{branch}: {last[:8] if last else 'new'} -> {sha[:8]}")
                    run = process(s, repo, branch, mirror, last, sha)
                    _record(state, state_file, run)
            housekeeping.maybe_run(s)         # daily in the quiet window, or when the disk runs low; never raises
        finally:
            sonar.Session.close()             # stop SonarQube if this poll started it
        return 0


def _record(state: dict, state_file: Path, run: Run) -> None:
    state.setdefault(run.repo.name, {})[run.branch] = {"sha": run.sha, "run": run.id, "result": run.result,
                                                       "at": now().isoformat()}
    _write(state_file, state)


def find_repo(s: Settings, name: str) -> Repo | None:
    """Accepts GMshield-backend, gmshield-backend or just backend."""
    n = name.lower()
    return next((r for r in s.repos if r.name.lower() in (n, f"gmshield-{n}")), None)


def manual_run(s: Settings, repo_name: str, branch: str, sha: str | None = None) -> int:
    """Re-run a branch by hand, e.g. after reviewing SonarQube hotspots."""
    repo = find_repo(s, repo_name)
    if not repo:
        log(f"unknown repo {repo_name}; known: {', '.join(r.name for r in s.repos)}")
        return 2
    with single_instance(s) as ok:
        if not ok:
            log("another pipeline run is in progress; try again in a few minutes")
            return 1
        try:
            mirror = gitops.sync_mirror(repo, s.mirrors)
            head = gitops.head(mirror, branch)
            target = sha or head
            if not target:
                log(f"{repo.name} has no branch {branch}")
                return 2
            state_file = s.state_dir / "state.json"
            if s.hotfix_prefix and branch.startswith(s.hotfix_prefix):
                run = execute_run(s, repo, HOTFIX, target, mirror, "full", ref=branch)
                if target == head:
                    _record_hotfix(_read(state_file, {}), state_file, run, gitops.branches(mirror, s.hotfix_prefix))
                return 0 if run.result == "passed" else 1
            run = execute_run(s, repo, branch, target, mirror, "full")
            if target == head:                # the re-run result becomes the branch's current result
                _record(_read(state_file, {}), state_file, run)
            return 0 if run.result == "passed" else 1
        finally:
            sonar.Session.close()


def _release_to_redeploy(name: str) -> tuple[str, str]:
    """(the commit of the release to create again, or "" with the reason for the refusal). The container is
    looked for under the name the repository gives by default (config.default_service): a contract that sets
    another [service].name cannot be read before the commit is known, and the commit is on the container.

    A container left aside as <name>-previous by an interrupted deploy or redeploy is the last good one (the
    deploy stage's rule), so its release is the one to create again, unless a current container of another
    release stands beside it: which of those two stands is for a run of main to decide."""
    prev = name + stages.PREVIOUS_SUFFIX
    current, kept = inspect(name, SHA_LABEL) or "", inspect(prev, SHA_LABEL) or ""
    if _exists(prev):
        if not _SHA.fullmatch(kept):
            return "", f"{prev} exists and was not created by this pipeline."
        if _exists(name) and current != kept:
            return "", (f"{name} and {prev} are of different releases: a release was interrupted. Run main first "
                        f"(python3 -m gmshield_ci run {name.removeprefix('gmshield-')} main).")
        log(f"{prev} is there: a deploy or a redeploy was interrupted. Going on from it (release {kept[:8]}).")
        return kept, ""
    if not _SHA.fullmatch(current):
        return "", (f"there is no production container {name} released by this pipeline, so there is nothing to "
                    f"redeploy. (The name comes from the repository's; a contract with another [service].name "
                    f"is not supported by redeploy.)")
    return current, ""


def redeploy(s: Settings, repo_name: str) -> int:
    """Create an app's production container again from the image it runs, so that it reads its env file and its
    certificates as they are now (security report F5: a container keeps the settings it was created with). The
    commit is the running container's, not the head of main: same image, same contract, same release."""
    repo = find_repo(s, repo_name)
    if not repo:
        log(f"unknown repo {repo_name}; known: {', '.join(r.name for r in s.repos)}")
        return 2
    with single_instance(s) as ok:
        if not ok:
            log("another pipeline run is in progress; try again in a few minutes. Nothing changed.")
            return 1
        name = f"gmshield-{default_service(repo.name)}"
        sha, refusal = _release_to_redeploy(name)
        if not sha:
            log(f"refused: {refusal} Nothing changed.")
            return 1
        # The mirror already holds the commit the container was built from; GitHub is asked only if it does not.
        mirror = s.mirrors / f"{repo.name}.git"
        if not gitops.has_commit(mirror, sha):
            try:
                mirror = gitops.sync_mirror(repo, s.mirrors)
            except gitops.GitError as e:
                log(f"refused: cannot sync the mirror of {repo.name}: {e}. Nothing changed.")
                return 1
            if not gitops.has_commit(mirror, sha):
                log(f"refused: commit {sha[:8]} of {name} is not in {repo.name}. Nothing changed.")
                return 1
        run = execute_run(s, repo, "main", sha, mirror, REDEPLOY)
        for note in run.notes:
            log(note)
        log(f"recorded in {run.dir} (summary.md) and in {run.dir.parent / 'history.jsonl'}, mode {REDEPLOY}")
        return 0 if run.result == "passed" else 1
