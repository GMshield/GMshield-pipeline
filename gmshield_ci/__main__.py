"""gmshield-ci command line (run on roberto-server, in ~/gmshield-ci/runner).

  python3 -m gmshield_ci poll                    # what the systemd timer runs every minute
  python3 -m gmshield_ci run backend develop     # re-run a branch by hand (e.g. after a hotspot review)
  python3 -m gmshield_ci redeploy backend        # the production container again, same image, env file as it is now
  python3 -m gmshield_ci status                  # last result per repo and branch
  python3 -m gmshield_ci dashboard [--once]      # live status screen (runs on tty1, see deploy/)
  python3 -m gmshield_ci selftest                # is the server ready?
  python3 -m gmshield_ci clean [--dry-run]       # housekeeping now: old Docker images, build cache, old runs
  python3 -m gmshield_ci sonar-setup             # one-time SonarQube setup (idempotent)
  python3 -m gmshield_ci sonar-delete KEY        # remove a SonarQube project (tests)
  python3 -m gmshield_ci sm2 [--skip-burst]      # SM-2: the SRD question set against production (Story 2.9)
  python3 -m gmshield_ci e2e                     # the end-to-end test of the latest develop images (Story 2.9)
  python3 -m gmshield_ci leak                    # the SM-1 two-campaign leak test of the latest develop images (3.13)
  python3 -m gmshield_ci sm1 [--keep]            # SM-1 with the real model against production (Story 3.13, part B)
  python3 -m gmshield_ci sample-library --file F # set the sample library up with the SRD 5.2.1 PDF (Story 10.4)
  python3 -m gmshield_ci backup                  # the nightly backup, local and off-site (Story 10.6 part B)
  python3 -m gmshield_ci restore-test            # the newest backup restored into a throwaway and checked (10.6 B)
  python3 -m gmshield_ci backup-password begin   # a new backup password: a key in every repository, then backup.env
  python3 -m gmshield_ci backup-password finish  # once the new password is stored: the old keys removed (F5 part B)
  python3 -m gmshield_ci monitor [--dry-run]     # the checks and alerts of roberto-server, once (Story 10.7)
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

from . import (__version__, backups, dashboard, e2e, github, housekeeping, leak, monitor, pipeline, sample_library, sm1,
               sm2, sonar)
from .config import load_settings
from .dockerops import capture


def selftest() -> int:
    s = load_settings()
    checks = []
    rc, out = capture(["docker", "version", "--format", "{{.Server.Version}}"])
    checks.append(("docker daemon", rc == 0, out))
    rc, out = capture(["docker", "buildx", "version"])
    checks.append(("docker buildx", rc == 0, out.split("\n")[0]))
    for name, ref in s.images.items():
        rc, _ = capture(["docker", "image", "inspect", ref])
        checks.append((f"image {name}", rc == 0, ref.split("@")[0]))
    try:
        with urllib.request.urlopen(f"http://{s.registry}/v2/", timeout=5) as r:
            checks.append(("registry", r.status == 200, s.registry))
    except Exception as e:
        checks.append(("registry", False, f"{s.registry}: {e}"))
    rc, _ = capture(["docker", "network", "inspect", s.prod_network])
    checks.append(("prod network", rc == 0, s.prod_network))
    rc, out = capture(["systemctl", "show", s.ci_slice, "-p", "MemoryMax", "--value"])
    checks.append(("ci slice", rc == 0 and out not in ("", "infinity"), f"{s.ci_slice} MemoryMax={out}"))
    checks.append(("sonarqube stack", (sonar.SONAR_DIR / "compose.yaml").is_file(), str(sonar.SONAR_DIR)))
    checks.append(("sonarqube token", bool(sonar._creds().get("SONAR_TOKEN")), str(sonar.CREDS)))
    has_tok = github._token() is not None
    checks.append(("github token", has_tok, str(github.TOKEN_FILE) if has_tok else "missing: no statuses/releases"))
    width = max(len(c[0]) for c in checks)
    for name, ok, info in checks:
        print(f"{'OK  ' if ok else 'FAIL'} {name:<{width}}  {info}")
    return 0 if all(ok for _, ok, _ in checks) else 1


def status() -> int:
    s = load_settings()
    state = json.loads((s.state_dir / "state.json").read_text()) if (s.state_dir / "state.json").exists() else {}
    for repo in s.repos:
        for branch in s.branches:
            st = state.get(repo.name, {}).get(branch)
            print(f"{repo.name:<20} {branch:<8} " + (f"{st['result'].upper():<8} {st['sha'][:8]} {st['run']}"
                                                     if st else "not run yet"))
        hf = state.get(repo.name, {}).get("hotfix")
        if hf:
            print(f"{repo.name:<20} {'hotfix':<8} {hf['result'].upper():<8} {hf['sha'][:8]} {hf['run']} ({hf.get('ref')})")
    return 0


def sonar_setup() -> int:
    try:
        for line in sonar.setup(load_settings().gates):
            print(f"OK  {line}")
        return 0
    except sonar.SonarError as e:
        print(f"FAIL {e}")
        return 1
    finally:
        sonar.Session.close()


def sonar_delete(key: str) -> int:
    try:
        code = sonar.delete_project(key)
        print(f"delete {key}: HTTP {code}")
        return 0 if code in (200, 204, 404) else 1
    finally:
        sonar.Session.close()


def clean(dry_run: bool) -> int:
    s = load_settings()
    if dry_run:                                   # read-only: no lock needed
        r = housekeeping.run(s, "manual", dry_run=True)
    else:
        with pipeline.single_instance(s) as ok:
            if not ok:
                print("a pipeline run is in progress; try again when it ends")
                return 1
            r = housekeeping.run(s, "manual")
    print(json.dumps(r, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gmshield-ci", description=f"GMshield CI/CD {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("poll")
    r = sub.add_parser("run")
    r.add_argument("repo", help="GMshield-backend or just backend")
    r.add_argument("branch", choices=["develop", "main"])
    r.add_argument("--sha")
    rd = sub.add_parser("redeploy", help="create an app's production container again from the image it runs, with "
                                         "its env file and certificates as they are now; no build, no release")
    rd.add_argument("repo", help="GMshield-backend or just backend")
    sub.add_parser("status")
    db = sub.add_parser("dashboard")
    db.add_argument("--once", action="store_true", help="print one frame and exit")
    db.add_argument("--interval", type=float, default=5.0, help="seconds between redraws")
    sub.add_parser("selftest")
    sub.add_parser("sonar-setup")
    c = sub.add_parser("clean", help="housekeeping now (see gmshield_ci/housekeeping.py)")
    c.add_argument("--dry-run", action="store_true", help="only list what would be removed")
    d = sub.add_parser("sonar-delete")
    d.add_argument("key")
    q = sub.add_parser("sm2", help="SM-2: ask the SRD question set through the backend (see gmshield_ci/sm2.py)")
    q.add_argument("--session-file", type=Path, default=Path.home() / ".config" / "gmshield" / "sm2-session",
                   help="the session token (mode 600); rewritten after each renewal")
    q.add_argument("--backend-container", default="gmshield-backend",
                   help="the backend container (gm27-backend for a temporary develop stack)")
    q.add_argument("--network", default="gmshield-app", help="the network the backend is reached on (gm27-app)")
    q.add_argument("--questions", type=Path, default=sm2.QUESTIONS, help="the question set")
    q.add_argument("--skip-burst", action="store_true",
                   help="no ingestion burst (a dry run: the burst gate is then not met)")
    sub.add_parser("e2e", help="the end-to-end test with the fake model, latest develop images (gmshield_ci/e2e.py)")
    sub.add_parser("leak", help="the SM-1 leak test with the fake model, latest develop images (gmshield_ci/leak.py)")
    m = sub.add_parser("sm1", help="SM-1 with the real model: the leak test through the backend (gmshield_ci/sm1.py)")
    m.add_argument("--session-file", type=Path, default=Path.home() / ".config" / "gmshield" / "sm1-session",
                   help="the session token (mode 600); rewritten after each renewal")
    m.add_argument("--backend-container", default="gmshield-backend",
                   help="the backend container (gm27-backend for a temporary develop stack)")
    m.add_argument("--network", default="gmshield-app", help="the network the backend is reached on (gm27-app)")
    m.add_argument("--keep", action="store_true",
                   help="keep the run's two systems for diagnosis (the summary says what was kept)")
    lib = sub.add_parser("sample-library",
                         help="set the sample library up with the SRD 5.2.1 PDF (see gmshield_ci/sample_library.py)")
    lib.add_argument("--file", type=Path, required=True, help="the SRD 5.2.1 PDF, downloaded beforehand")
    lib.add_argument("--session-file", type=Path, default=Path.home() / ".config" / "gmshield" / "admin-session",
                     help="an administrator's session token (mode 600); rewritten after its renewal")
    lib.add_argument("--backend-container", default="gmshield-backend",
                     help="the backend container (gm27-backend for a temporary develop stack)")
    lib.add_argument("--network", default="gmshield-app", help="the network the backend is reached on (gm27-app)")
    sub.add_parser("backup", help="the backup: database, files and manifest, then the off-site copy "
                                  "(gmshield_ci/backups.py)")
    sub.add_parser("restore-test", help="the newest backup restored into a throwaway and checked by the backend "
                                        "(gmshield_ci/backups.py)")
    bp = sub.add_parser("backup-password", help="replace the backup password in two steps (gmshield_ci/backups.py)")
    bp.add_argument("step", choices=["begin", "finish"],
                    help="begin: a key for a new password in every repository, then backup.env; finish: once the new "
                         "password is stored, the old keys removed")
    mon = sub.add_parser("monitor", help="the checks of roberto-server and their alerts, once (gmshield_ci/monitor.py)")
    mon.add_argument("--once", action="store_true", help="one run, then exit (the default; what the timer runs)")
    mon.add_argument("--dry-run", action="store_true", help="the checks only: one line per check, no mail, no state")
    a = p.parse_args(argv)
    if a.cmd == "poll":
        return pipeline.poll(load_settings())
    if a.cmd == "run":
        return pipeline.manual_run(load_settings(), a.repo, a.branch, a.sha)
    if a.cmd == "redeploy":
        return pipeline.redeploy(load_settings(), a.repo)
    if a.cmd == "status":
        return status()
    if a.cmd == "dashboard":
        return dashboard.run(load_settings(), once=a.once, interval=max(1.0, a.interval))
    if a.cmd == "sonar-setup":
        return sonar_setup()
    if a.cmd == "clean":
        return clean(a.dry_run)
    if a.cmd == "sonar-delete":
        return sonar_delete(a.key)
    if a.cmd == "e2e":
        return e2e.standalone(load_settings())
    if a.cmd == "leak":
        return leak.standalone(load_settings())
    if a.cmd == "sm1":
        return sm1.run(a.session_file, settings=load_settings(), backend_container=a.backend_container,
                       network=a.network, keep=a.keep)
    if a.cmd == "sm2":
        return sm2.run(a.session_file, backend_container=a.backend_container, network=a.network,
                       questions_file=a.questions, skip_burst=a.skip_burst)
    if a.cmd == "backup":
        return backups.backup(backups.Context(load_settings()))
    if a.cmd == "restore-test":
        return backups.restore_test(backups.Context(load_settings()))
    if a.cmd == "backup-password":
        ctx = backups.Context(load_settings())
        return backups.password_begin(ctx) if a.step == "begin" else backups.password_finish(ctx)
    if a.cmd == "monitor":
        return monitor.run(monitor.Context(load_settings(), dry_run=a.dry_run))
    if a.cmd == "sample-library":
        return sample_library.run(a.file, a.session_file, backend_container=a.backend_container, network=a.network)
    return selftest()


if __name__ == "__main__":
    sys.exit(main())
