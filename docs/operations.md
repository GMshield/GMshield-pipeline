# Operations and troubleshooting

The everyday commands on roberto-server, where a run's results are and how to read them, the dashboard on the server's screen, what housekeeping removes, and an index of what to do when something fails.

## Everyday commands

On roberto-server, in `~/gmshield-ci/runner`. From the workstation, reach the server with
`ssh -o ClearAllForwardings=yes roberto-server '<command>'`.

| Task | Command |
|---|---|
| Status of every repo and branch | `python3 -m gmshield_ci status` |
| Dashboard, one frame | `python3 -m gmshield_ci dashboard --once` |
| Is the server ready? | `python3 -m gmshield_ci selftest` |
| Re-run a branch by hand | `python3 -m gmshield_ci run backend develop` |
| Create an app's container again: same image, its env file as it is now ([Redeploy](deployment.md#redeploy)) | `python3 -m gmshield_ci redeploy backend` |
| Replace a credential ([Replacing secrets](secrets.md#replacing-secrets)) | `bash deploy/data-credentials.sh rotate <name>` |
| Apply `gates.toml` changes to SonarQube | `python3 -m gmshield_ci sonar-setup` |
| Follow the poller | `journalctl -u gmshield-ci -f` |
| Pause / resume CI | `touch ~/gmshield-ci/PAUSED` / `rm ~/gmshield-ci/PAUSED` |
| What housekeeping would remove now | `python3 -m gmshield_ci clean --dry-run` |
| Run housekeeping now (waits for no run in progress) | `python3 -m gmshield_ci clean` |
| Past housekeeping runs | `cat ~/gmshield-ci/state/housekeeping.jsonl` |
| SM-2: sourced answers on the SRD ([product-tests.md](product-tests.md#sm-2-sourced-answers-on-the-srd)) | `python3 -m gmshield_ci sm2 --session-file ~/.config/gmshield/sm2-session` |
| End-to-end test of the latest develop images ([product-tests.md](product-tests.md#end-to-end-test)) | `python3 -m gmshield_ci e2e` |
| SM-1 leak test of the latest develop images ([product-tests.md](product-tests.md#sm-1-leak-test)) | `python3 -m gmshield_ci leak` |
| SM-1 with the real model, against production ([product-tests.md](product-tests.md#sm-1-with-the-real-model)) | `python3 -m gmshield_ci sm1 --session-file ~/.config/gmshield/sm1-session` |
| Set the sample library up with the SRD ([product-tests.md](product-tests.md#the-sample-library)) | `python3 -m gmshield_ci sample-library --file ~/SRD_CC_v5.2.1.pdf` |
| Back up now ([backups.md](backups.md)) | `sudo systemctl start --no-block gmshield-backup` (backup, then restore test) |
| Past backups and restore tests | `tail ~/gmshield-ci/state/backups/history.jsonl` |
| Follow tonight's backup | `journalctl -u gmshield-backup -f` |
| Run every monitor check now, no mail ([monitoring.md](monitoring.md)) | `python3 -m gmshield_ci monitor --dry-run` |
| Past monitor runs and alerts | `tail ~/gmshield-ci/state/monitor/history.jsonl` or `journalctl -u gmshield-monitor` |

## Artifacts and results

Every run writes to `~/gmshield-ci/artifacts/<repo>/<branch>/<run-id>/` on roberto-server:
`summary.md`, `summary.json`, `pipeline.log`, and each tool's report (Gitleaks JSON, Semgrep
JSON + SARIF, SonarQube JSON, Trivy JSON, CycloneDX SBOMs for source and image, ZAP
HTML/JSON/Markdown/XML, build and test logs). `artifacts/README.md` indexes all runs;
`releases/<tag>/` records each production release.

Results stay on roberto-server; nothing is copied to the workstation. Read them over SSH
(`ssh -o ClearAllForwardings=yes roberto-server '<command>'`, from `~/gmshield-ci/artifacts`):

| Command | Shows |
|---|---|
| `cat README.md` | the latest result of every repo and branch, and the 40 most recent runs |
| `cat GMshield-backend/develop/latest/summary.md` | the most recent run of one repo and branch, test by test |
| `ls GMshield-backend/develop` | every run of one repo and branch (folder `<YYYYMMDD-HHMMSS>-<sha>`, UTC) |
| `scp -r roberto-server:gmshield-ci/artifacts/GMshield-backend/develop/latest/dast .` | one report folder, when it is needed locally |

`CI-CD-RESULTS.md` in the workspace documentation (outside this repository) lists the command for every test on both branches.

## Dashboard on the server's screen

roberto-server's own screen (tty1) shows a live, read-only status page split into a `develop` section
and a `main` section (side by side on a wide screen, stacked otherwise). Each lists every repo's latest
full run (PASSED, FAILED or BLOCKED) with one column per pipeline stage (`ok`, `FAIL`, `skip`, or `·`
when the stage never ran), then what blocked it with the gate's reason, the run in progress with its
last log line, and the branch's most recent runs; the `main` section also shows the newest release. It redraws every 5 seconds from
`state/` and `artifacts/` only: it never takes the poll lock, calls GitHub or writes anything.
Detailed reports are in each run's folder under `~/gmshield-ci/artifacts/`.

- Install once: `sudo bash deploy/install-dashboard.sh` (service `gmshield-dashboard`; the login
  prompt moves to tty2, Ctrl+Alt+F2). Times are shown in `America/Sao_Paulo`; set `DASH_TZ` to change.
- Remove: `sudo bash deploy/install-dashboard.sh --remove`.
- Same view over SSH: `python3 -m gmshield_ci dashboard --once`.

## Housekeeping (disk space)

Docker data, the run folders and the stack's data share the 150 GB encrypted volume, so the poller
keeps Docker and old results from filling it (`gmshield_ci/housekeeping.py`, settings in
`tools.toml` `[housekeeping]`). It runs at the end of a poll, while that poll still holds the lock, so
it never overlaps or slows a pipeline run: once a day between 03:00 and 06:00 America/Sao_Paulo, once
after every server start (10 minutes after boot, so the stack is up first), and at the next idle
poll (at most hourly) when the volume has less than 15% free.

| What | Removed | Always kept |
|---|---|---|
| Build cache | everything above 40 GB, least recently used first | the layers recent builds use, so builds stay fast |
| `localhost:5000/gmshield-<service>:<sha>` | older tags | `:prod`, images any container uses (also `-previous`, for rollback), the newest 3 |
| `gmshield-ci/<service>:<sha>` | beyond the newest 3; all of them after 30 days with no new image | the newest 3 of an active service |
| Other Docker images | unused and created more than 90 days ago, plus dangling ones | pinned images (`tools.toml` `[images]`, `infra/` and `sonarqube/` compose files), images any container uses |
| Run folders | older than 30 days | the newest 20 per repo and branch, `latest`, the run in `state/state.json`, runs a release links to, `history.jsonl` |

The local mirrors in `~/gmshield-ci/mirrors/` are force-synced on every poll, so their `develop`
and `main` always equal GitHub's. Only `develop`, `main` and `hotfix/*` branches
([hotfix.md](hotfix.md)) are ever built; pull requests and forks are not, so no outside code runs on
the server.

## When something fails

| Situation | Where the procedure is |
|---|---|
| A run is FAILED or BLOCKED | `summary.md` of the run ([Artifacts and results](#artifacts-and-results)); the gates are in [stages-and-gates.md](stages-and-gates.md#quality-gates) |
| SonarQube blocks on a security hotspot | Review it, then re-run the branch: [stages-and-gates.md](stages-and-gates.md#sonarqube-and-the-human-decision) |
| A deploy rolled back, or says `ROLLBACK FAILED` | [deployment.md](deployment.md#deploy-and-rollback) |
| A redeploy was interrupted, or answers "try again" | [deployment.md](deployment.md#redeploy); pause CI first ([secrets.md](secrets.md#replacing-secrets)) |
| A secret leaked or must be replaced | [secrets.md](secrets.md#replacing-secrets), "What leaked, what to rotate" |
| A rotation, `stack.sh up` or redeploy stopped half-way | [secrets.md](secrets.md#replacing-secrets), "When a step fails or stops" |
| A certificate is about to expire, or the authority's key is lost | [certificates.md](certificates.md) |
| The encrypted volume did not open at boot (Docker stays down) | [encrypted-volume.md](encrypted-volume.md#status-and-recovery) |
| SSH does not open after a hardening step | [server-hardening.md](server-hardening.md) ("No lockout", "If the second session does not open") |
| The backend is unhealthy after `stack.sh up` | [data-stack.md](data-stack.md#restarting-the-apps-after-up) |
| A backup or restore-test alert | The code's meaning: [backups.md](backups.md#cases-and-codes) |
| A monitor mail | The check and its part: [monitoring.md](monitoring.md#the-checks) |
| The end-to-end stage says "no develop image of <repo>" | Run that repo's develop pipeline: [product-tests.md](product-tests.md#end-to-end-test) |
| The runner did not update itself after a merge to `main` | `self-update.log` of the run: [installation.md](installation.md#the-pipelines-own-tests) |
| The disk fills | [Housekeeping](#housekeeping-disk-space); `python3 -m gmshield_ci clean --dry-run` |
