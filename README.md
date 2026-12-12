# GMshield-pipeline

The CI/CD system of GMshield, an assistant for tabletop RPG game masters. It checks every push to the
GMshield repositories, decides whether the code may be released, and deploys it.

It is self-hosted: everything runs on **roberto-server**, one home laptop that is also the production
machine. A systemd timer starts the Python package `gmshield_ci` once a minute; it polls the `develop`
and `main` branches of every GMshield repository, runs the checks in Docker containers, enforces the
quality gates, reports the verdict to GitHub and deploys to production on the same machine. So the
scanners, the staging copies and the reports stay on hardware the project owns, and no outside code
runs there: only `develop`, `main` and `hotfix/*` branches of the GMshield repositories are ever
built, never a pull request or a fork.

GitHub Actions runs one thing only: a quick secret scan (Gitleaks) of each pull request into `develop`,
so that GitHub has a fast check to require before a merge.

This repository also holds what the server needs besides the pipeline: the data stack and its networks
(`infra/`), the scripts that set up and harden the server (`deploy/`), the nightly backups and the
monitor.

## How a change reaches production

```
pull request ─────► quick secret scan on GitHub Actions, then merge into develop

push to develop ──► unit tests · secret scan · SAST · dependencies, SBOM and IaC
                    ► SonarQube (its quality gate, with every hotspot reviewed by a person)
                    ► container image (build, SBOM, vulnerability scan)
                    ► integration tests
                    ► DAST, active, against a throwaway copy of the app
                    ► NFR-1: nothing readable at rest
                    ► end-to-end test and SM-1 leak test (the three apps together, fake model)
                    ► quality gate ── pass ──► the code may be promoted
                                               GitHub status gmshield-ci/develop = success

push to main ─────► only by pull request from develop, which GitHub allows once develop is green
                    ► promotion check (this exact code passed develop, or the run is BLOCKED)
                    ► image rebuilt and scanned again, then published to the local registry
                    ► deploy, health-checked (unhealthy: the previous container comes back)
                    ► DAST, passive, of production and of the public address (over the gate: rollback)
                    ► release (release notes, :prod tag, GitHub release)
```

- A stage that does not apply is skipped: a repository without a `Dockerfile` runs the source checks
  only, and one without an `[nfr1]` table skips NFR-1.
- Earlier commits of a push with several commits each get a light run (secrets, SAST, dependencies).
- For this repository, "deploy" means the runner updates itself, after the new code's unit tests pass.
- An urgent fix can skip `develop`: a `hotfix/*` branch cut from `main` gets the source checks only
  (unit tests, secrets, SAST, dependencies), and its pass allows the pull request into `main`.
- After each release the pipeline opens the pull request that brings `main` back into `develop`.

Each stage in detail: [docs/stages-and-gates.md](docs/stages-and-gates.md). The deploy and its rollback:
[docs/deployment.md](docs/deployment.md). The hotfix path and the sync: [docs/hotfix.md](docs/hotfix.md).

## Quality gates

The thresholds are in [`gates.toml`](gates.toml). A commit that misses one cannot be promoted to `main`.

| Gate | A commit passes when |
|---|---|
| Unit tests | no test of the `test` stage fails |
| Secrets (Gitleaks) | no leaked credential |
| SAST (Semgrep) | no high-severity finding, at most 25 medium |
| SonarQube | its "GMshield" gate is OK on new code: ratings A, at most 3% duplication, every security hotspot reviewed by a person |
| Dependencies and image (Trivy) | no critical or high vulnerability that has a fix |
| IaC (Trivy) | no critical or high Dockerfile misconfiguration |
| DAST on develop (ZAP, active) | no high alert, at most 5 medium |
| NFR-1 | a known text stored through the app is found in no database dump, Redis snapshot, volume or log |
| End-to-end and SM-1 leak test | every step and every check passes (no threshold) |
| DAST on main (ZAP, passive) | no high alert, at most 10 medium, in production and at the public address; otherwise the release is rolled back |

Two rules hold for every gate:

- **Fail closed.** A scanner that crashes or times out blocks the commit.
- **Gates are not loosened for one finding.** A reviewed false positive is suppressed in the application
  repository (`.gitleaksignore`, `nosemgrep`, `.trivyignore`, `.gmshield/zap-ignore.txt`, or "Safe" in
  SonarQube).

## Tools

| Purpose | Tool |
|---|---|
| Secret scan | Gitleaks |
| Static analysis | Semgrep (`p/default`, `p/owasp-top-ten`, `p/cwe-top-25`) and SonarQube Community Build |
| Dependencies, SBOM (CycloneDX), Dockerfile and image scan | Trivy |
| Dynamic scan | OWASP ZAP |
| Browser for the end-to-end test | Playwright |
| Backups | restic |

Every tool runs from a container image pinned by version and digest in [`tools.toml`](tools.toml), which
also holds the time limits and the housekeeping settings.

## What an application repository provides

Each application repository describes itself to the pipeline in two files:

- A multi-stage `Dockerfile`: a `test` stage that runs the unit tests, optional stages for test reports
  and integration tests, and the production image as the last stage.
- `.gmshield/pipeline.toml`, the contract: the port and health path, memory and CPU limits, networks,
  hardening (read-only root, user, dropped capabilities), named volumes, certificates, how ZAP scans the
  app and signs in, the throwaway services its staging copy needs, and the NFR-1 routes. Every option
  is optional. Start from [`templates/pipeline.toml`](templates/pipeline.toml).

Secrets never go in git. They live on the server in `~/gmshield-ci/secrets/<service>.env` and reach a
container when it is deployed. The repositories the pipeline watches are listed in [`repos.toml`](repos.toml).

Reference: [docs/pipeline-contract.md](docs/pipeline-contract.md).

## Repository layout

| Path | Holds |
|---|---|
| `gmshield_ci/` | The pipeline: poller, stages, gates, reports, deploy, dashboard, housekeeping, backups, monitor |
| `gates.toml` | The quality gates' thresholds |
| `tools.toml` | Pinned tool images, time limits, housekeeping settings |
| `repos.toml` | The watched repositories and branches |
| `templates/` | The contract template for an application repository |
| `infra/` | The data stack (Postgres, Redis, Qdrant, registry, `cloudflared`) and its networks, as a Compose file |
| `deploy/` | Server scripts: installation, data stack, credentials, certificates, encrypted volume, hardening, backups, monitor |
| `quality/` | The product tests' material: end-to-end driver, SM-1 library and questions, SM-2 questions |
| `sonarqube/` | The Compose file of the SonarQube server |
| `tests/` | The pipeline's own tests, and the checks of the live stack |
| `docs/` | The detailed documentation (table below) |
| `.github/workflows/` | The pull-request secret scan |
| `.gmshield/` | This repository's own contract |

## Everyday commands

On roberto-server, in `~/gmshield-ci/runner` (from the workstation:
`ssh -o ClearAllForwardings=yes roberto-server '<command>'`):

| Task | Command |
|---|---|
| Status of every repository and branch | `python3 -m gmshield_ci status` |
| The dashboard, one frame | `python3 -m gmshield_ci dashboard --once` |
| Is the server ready? | `python3 -m gmshield_ci selftest` |
| Run a branch again | `python3 -m gmshield_ci run backend develop` |
| Follow the poller | `journalctl -u gmshield-ci -f` |
| Pause, resume | `touch ~/gmshield-ci/PAUSED`, `rm ~/gmshield-ci/PAUSED` |
| Create an app's container again, same image | `python3 -m gmshield_ci redeploy backend` |
| Check the live stack | `bash tests/stack_check.sh` |

Results stay on the server, in `~/gmshield-ci/artifacts/<repo>/<branch>/<run>/` (`latest` is the newest
run):

| To read | Command, from `~/gmshield-ci/artifacts` |
|---|---|
| The latest result of every repository and branch | `cat README.md` |
| One run, test by test | `cat GMshield-backend/develop/latest/summary.md` |
| Every run of a branch | `ls GMshield-backend/develop` |

The full list of commands, the reports of each tool, the dashboard and housekeeping:
[docs/operations.md](docs/operations.md).

## Tests of the pipeline itself

```bash
python3 -m unittest -v     # the unit suite: gates, parsers and the server scripts against stubs
bash tests/e2e.sh          # on roberto-server: the full pipeline on a throwaway repository, about 30 minutes
```

The runner runs the unit suite of a new `main` before it updates itself, within a time limit; when the
suite fails or takes too long, the runner keeps its old version. More in
[docs/installation.md](docs/installation.md#the-pipelines-own-tests).

## Documentation

| File | Holds |
|---|---|
| [docs/stages-and-gates.md](docs/stages-and-gates.md) | The flow of a `develop` and a `main` run stage by stage, the gates, SonarQube and its human review, what GitHub is told |
| [docs/pipeline-contract.md](docs/pipeline-contract.md) | The `Dockerfile` stages and every option of `.gmshield/pipeline.toml`; signed-in scans, the log allowance, test mode |
| [docs/deployment.md](docs/deployment.md) | Deploy and rollback on `main`; `redeploy`, which creates a container again without a release |
| [docs/hotfix.md](docs/hotfix.md) | The hotfix path (a `hotfix/*` branch, fewer checks, straight into `main`) and the sync pull request the pipeline opens into `develop` after each release |
| [docs/product-tests.md](docs/product-tests.md) | The end-to-end test, the SM-1 leak test, SM-1 and SM-2 with the real model, the sample library, NFR-1 |
| [docs/operations.md](docs/operations.md) | Every command, artifacts and results, the dashboard, housekeeping, and where to look when something fails |
| [docs/installation.md](docs/installation.md) | Setting up the runner, the first deploy of the data stack in order, the live-stack check, the pipeline's own tests |
| [docs/data-stack.md](docs/data-stack.md) | Postgres, Redis, Qdrant and the registry; the networks; the stack's secret files; capabilities and limits |
| [docs/secrets.md](docs/secrets.md) | Where secrets live, how they reach containers, and how to replace each one: credentials, a provider's secret, the backup password, the vault's keys, the tunnel token |
| [docs/certificates.md](docs/certificates.md) | The private authority and its leaves: issuing, renewing, the backend's HTTPS, the key kept off the server, a new authority |
| [docs/encrypted-volume.md](docs/encrypted-volume.md) | The encrypted volume: what is on it, its setup, the recovery key, growing it |
| [docs/server-hardening.md](docs/server-hardening.md) | The outbound filter, SSH from the LAN with the key only, no crash dumps, Ollama's address |
| [docs/backups.md](docs/backups.md) | The nightly backup and restore test: steps, exit statuses, codes, alerts, installation, the off-site copy |
| [docs/monitoring.md](docs/monitoring.md) | The monitor's checks, security events, the weekly image rescan, mails and reminders, installation |
| [docs/public-address.md](docs/public-address.md) | The Cloudflare Tunnel service and the scan of the public address |

Some procedures name `INFRASTRUCTURE.md`, `LAUNCH-READINESS.md` and `CI-CD-RESULTS.md`. Those belong to
the GMshield workspace documentation, which is kept outside this repository.

## License

The code is under the MIT License: see [LICENSE](LICENSE). The SRD 5.2.1 excerpts in `quality/sm1/` and
`quality/sm2/` stay under CC-BY-4.0: see each folder's `ATTRIBUTION.txt`.
