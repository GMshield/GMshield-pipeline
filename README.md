# GMshield-pipeline

The CI/CD system for GMshield. It runs entirely on **roberto-server** (a home laptop); GitHub
Actions is not used. A systemd timer polls the `develop` and `main` branches of every GMshield
repository once a minute, runs the checks in Docker containers, enforces quality gates, reports
the verdict to GitHub, and deploys to production on the same machine.

## Flow

```
push to develop ──► Resolve flow
                    ├─ Unit tests            (Dockerfile stage "test")
                    ├─ Secret scan           (Gitleaks, pushed commits; full history on first run)
                    ├─ SAST                  (Semgrep: p/default, p/owasp-top-ten, p/cwe-top-25)
                    └─ SCA, SBOM & IaC       (Trivy: dependencies, CycloneDX SBOM, Dockerfile misconfig)
                    ► SAST & quality         (SonarQube: its "GMshield" quality gate must be OK)
                    ► Container image        (build, SBOM, Trivy image scan)
                    ► Integration tests      (optional [test].target stage beside throwaway services)
                    ► DAST, active           (OWASP ZAP against a throwaway copy in an isolated network,
                                              GMSHIELD_MODE=test, beside its throwaway services)
                    ► NFR-1 at rest          (same session, before teardown: a random known text stored
                                              through [nfr1], read back, then searched for in pg_dump,
                                              a Redis RDB, each mounted volume and every log)
                    ► End-to-end             (backend, frontend and worker develop runs only: the three
                                              apps together in test mode with the fake model, driven by
                                              a real browser; see "End-to-end test" below)
                    ► Leak test SM-1         (same runs, on its own stack: two campaigns of one system,
                                              40 questions each, no passage outside a campaign's scope
                                              found, fetched or cited; see "SM-1 leak test" below)
                    ► Quality gate ──pass──► code is promotable (recorded by its git tree)
                                             + GitHub status gmshield-ci/develop = success

push to main ────► Resolve flow              (only via pull request from develop; GitHub requires
                                              gmshield-ci/develop = success before it allows the merge)
                    ► Promotion check        (this exact tree must have passed develop, else BLOCKED)
                    ► Container image        (rebuild + image gate, catches CVEs published since)
                    ► Publish image          (localhost:5000/gmshield-<service>:<sha>)
                    ► Deploy (prd)           (health-checked; unhealthy -> the previous container,
                                              kept stopped as gmshield-<service>-previous, is restored)
                    ► DAST post-deploy       (ZAP passive baseline; gate fail -> rollback)
                    ► DAST public address    ([dast].public_url through the internet and Cloudflare;
                                              gate fail -> rollback; could not run -> run failed, kept)
                    ► Release                (artifacts/<repo>/releases/<tag>, :prod tag, GitHub release)
```

Earlier commits of a multi-commit push to `develop` each get a light run (secrets, SAST, SCA/IaC),
so every commit has reports. Repositories without a Dockerfile run the source checks only. For this
repository, "deploy" on `main` means the runner updates itself (after the new code's tests pass).

## Quality gates

Defined in [`gates.toml`](gates.toml). Defaults: no leaked secrets; no high-severity Semgrep findings
(medium <= 25); SonarQube quality gate OK; no fixable critical or high CVEs in dependencies or the
image; no critical or high Dockerfile misconfigurations; DAST high = 0 (medium <= 5 on develop,
<= 10 in production); NFR-1: the run's known text is seeded, read back, its data is present in the
searched stores, and the text is found in no store or log (repositories without `[nfr1]` skip it); failing unit tests always block. A scanner that crashes or times out blocks
the commit (fail closed). Reviewed false positives are suppressed in the app repo
(`.gitleaksignore`, `nosemgrep`, `.trivyignore`, `.gmshield/zap-ignore.txt`, or "Safe" in SonarQube),
never by loosening the gates.

**Warnings.** Semgrep exits successfully when it cannot fully scan a file, for example when the code
uses syntax newer than its parser (in Java 25: `import module` and statements before `super()`).
Findings in that code may be missing, so the run reports a warning for each such file, with the lines
when Semgrep gives them. A warning never changes the result: it appears in the SAST result,
`summary.md`, the artifacts index, `RELEASE.md` and the GitHub status.

### SonarQube and the human decision

The SonarQube gate **GMshield** (defined in `gates.toml`, applied by `sonar-setup`) requires, on new
code: security, reliability and maintainability ratings of A, at most 3% duplication, and **every
security hotspot reviewed by a person**. A hotspot is code that is only a risk in some contexts, so
the pipeline cannot decide alone: it blocks until you mark each one Safe, Fixed or Acknowledged in
SonarQube, then re-run the branch. Coverage (>= 80%) is listed but disabled until the apps have tests.

```
ssh -N -o ExitOnForwardFailure=no -L 9000:127.0.0.1:9000 roberto-server   # then http://localhost:9000
# start it if the pipeline is not running it: cd ~/gmshield-ci/sonarqube && docker compose up -d
# admin password: ~/gmshield-ci/sonarqube/credentials.env on roberto-server
ssh -o ClearAllForwardings=yes roberto-server 'cd ~/gmshield-ci/runner && python3 -m gmshield_ci run backend develop'   # after the review
```

SonarQube (26.10 Community Build + PostgreSQL 17, [`sonarqube/compose.yaml`](sonarqube/compose.yaml))
starts on demand for the analysis and stops when the poll ends, unless someone had it open already.
Java projects must export compiled classes to `classes/` in their `test-reports` stage, and should
export their dependency jars (the test runtime classpath) to `libraries/`: the pipeline then passes
`sonar.java.binaries`, `sonar.java.libraries` and `sonar.java.test.libraries` (the jars plus the compiled main classes). For Java projects the
scanner also gets `sonar.java.jdkHome`: the JDK of the pinned `jdk27` image in `tools.toml` (the
backend's own build image), extracted once into `~/gmshield-ci/cache/jdk/<digest>` and mounted
read-only, so Java 27 types resolve although the scanner runs on an older Java. If the scanner log
still says "Unresolved imports/types", the stage carries a warning (the gate is unchanged). Any
`sonar-project.properties` in a repo (for example coverage report paths under `.gmshield-reports/`)
is honoured.

## GitHub integration

With the token in `~/.config/gmshield/github_token` (fine-grained, GMshield repositories, Commit
statuses and Contents read/write), every full run posts a commit status (`gmshield-ci/develop` or
`gmshield-ci/main`), and every passed `main` run creates a GitHub release. The `main via pull
request` ruleset requires `gmshield-ci/develop` to be green, so GitHub itself refuses to merge code
the pipeline rejected. Without the token everything else still works.

## Repository contract

Each app repository describes itself in `.gmshield/pipeline.toml` (template:
[`templates/pipeline.toml`](templates/pipeline.toml)) and builds with a multi-stage `Dockerfile`:

| Stage | Purpose |
|---|---|
| `test` | Runs the unit tests; a failing test fails the build |
| `test-reports` (optional) | `FROM scratch` stage whose files are exported to the artifacts and to SonarQube (`.gmshield-reports/`) |
| `[test].target` (optional) | Integration tests, run as a container beside throwaway services |
| `[[staging.companions]]` targets (optional) | Run beside the app in staging, e.g. a stand-in backend |
| last stage | The production image |

Runtime secrets live only on the server, in `~/gmshield-ci/secrets/<service>.env` (mode 600),
and are injected at deploy time. Nothing secret goes in git. For the backend, the worker and the frontend, the
secrets of the app's list reach the production container as files, the rest of the file as variables ("Secrets
as files", below).

**Secrets as files (security report F17 part B).** An environment variable shows in `docker inspect`, sits in
`/proc/1/environ` and is inherited by every child process. So when the pipeline creates a production container
(deploy, `redeploy`, and the container a rollback brings back was created the same way), it splits
`~/gmshield-ci/secrets/<service>.env`, reading it as `docker --env-file` does:

- each name on the service's secret list (`SECRET_FILES` in `gmshield_ci/config.py`, equal to the app's own:
  the backend's `StartupSettings.SECRETS`, the worker's `FILE_SECRETS`, the frontend's
  `GMSHIELD_FRONTEND_CREDENTIAL`) becomes a file of that name holding the value and one line feed, in a new
  folder for that container, `~/gmshield-ci/run-secrets/<service>-<run>-<random>/`, mounted read-only at
  `/run/gmshield/secrets` (the apps read it since the 2026-12-07 release, part A). An empty value writes no file,
  which the app reads as unset. The folder is 755 and its files 644, so the app's user 10001 reads them;
  `run-secrets` itself is 700, so nobody else on the server does;
- every other line goes in as a variable, through a filtered copy of the file (no listed name in it) that is
  deleted as soon as the container is created.

The env files stay the one place where secrets are kept and changed: `deploy/data-credentials.sh` (plain,
`rotate`, `set`, `finish`), the restore test and the alerts work as before, and a changed value still reaches an
app at its next deploy or `redeploy`. A folder is never reused or renamed: the container kept aside as
`gmshield-<service>-previous` keeps its own, so a rollback restarts it with the secrets it had. That folder keeps
the old values on disk until the previous container is discarded (once the new one is healthy, or at the next
deploy if it could not be removed): after a rotation the replaced value stays in it meanwhile. A folder is
deleted when no container, running or stopped, mounts it any more: when the previous container is discarded,
after a rollback, at the end of every run and at the start of every poll (crash leftovers); when Docker cannot
say which folders are mounted, nothing is deleted. Staging, the end-to-end and leak tests and the restore test
run in test mode, which refuses secret files: they keep passing variables. A service off the lists (none today)
keeps its whole env file as variables. The checks that read a secret a container holds
(`tests/stack_check.sh`, `data-credentials.sh rotate|finish vault-master-key`, `sm2` and the sample library) read
it from the container's mounted file, and from its environment for a name not on the list or a container created
before.

*Once, after the merge that brings it:* each app takes it at its next deploy or redeploy. That first deploy or
redeploy keeps aside a container created with variables: if it rolls back, the container that comes back holds
its secrets in its environment again, and the "Secrets as files" rows of `stack_check.sh` fail until another
redeploy passes. Pause CI and create the three again, the backend first, then check (all as roberto on
roberto-server). Stop at a redeploy that fails or rolls back: leave CI paused, read the `deploy.log` (and
`deploy-app.log`) of the run it names before going on with the next app.

```bash
touch ~/gmshield-ci/PAUSED      # then wait until `systemctl is-active gmshield-ci` answers inactive
cd ~/gmshield-ci/runner && git log -1 --oneline   # the runner has updated itself to the merge
python3 -m gmshield_ci redeploy backend       # exit 1 (failed or rolled back): stop here, CI stays paused
python3 -m gmshield_ci redeploy worker        # the same after each
python3 -m gmshield_ci redeploy frontend
bash ~/gmshield-ci/runner/tests/stack_check.sh    # every row passes, the "Secrets as files" ones included
rm ~/gmshield-ci/PAUSED
```

The site is down while the backend is created again (about a minute), as at any redeploy of it.

Every option is optional, and with every default the containers start exactly as they did before
these options existed. The template documents each option and its default; in short:

| Table | Options | What they do |
|---|---|---|
| `[service]` | `port`, `health_path` | Integer 0-65535; a URL path of letters, digits and `._~%:@+,;=/-` (an optional `?query` may add `&`). `[dast].path` follows the same rule. |
| | `health_scheme` | `"https"`: probes verify the app with `curl --cacert /certs/ca.crt` (only the CA certificate is mounted into the probe). Needs `certs = true`. |
| `[deploy]` | `memory`, `cpus` | Limits, in production and staging alike. `memory` such as `"512m"`, at least `6m`; `cpus` from 0.01 to 64 (normalised, e.g. `"1.50"` -> `1.5`). |
| | `pids_limit` | The processes and threads the container may hold (`docker --pids-limit`), a whole number from 16 to 32768, in production and staging alike. Every container has one: without the key it is 1024 (security report F7). |
| | `slice` | Production cgroup slice: `containers.slice` or `ai.slice`. Staging always runs in `ci.slice`. |
| | `networks` | Production networks: created on the first, `docker network connect` to the rest, then started. Probes and ZAP join the first only. Every network is checked first; a missing one fails the deploy and production is not touched. |
| | `read_only`, `user`, `cap_drop`, `tmpfs` | Hardening, in production and staging alike; any of the first three adds `--security-opt no-new-privileges` |
| | `mounts` | `{ name, target, read_only }`: the source is a name, never a host path. Production: the Docker named volume `gmshield-<service>-<name>`; staging: a throwaway volume of the run (`gmshield-ci-<run>-<service>-<name>`, carrying the run's label, removed afterwards and by crash cleanup). Docker fills a new volume from the image's folder at `target`, owner included, so the image should create that folder owned by its user. Two mounts, tmpfs entries or the certificates may not share a target, and no target may be `/`. |
| | `certs` | Production: the service's own folder `~/gmshield-ci/certs/<service>/` (`tls.crt`, `tls.key`, `ca.crt`; never another service's key or the CA key) read-only at `/run/gmshield/certs` (beside it, for a service on the secret lists, its container's own secrets folder at `/run/gmshield/secrets`: "Secrets as files"; the env file's other lines are variables); a missing folder (or, with `"https"`, a missing `ca.crt` in it) fails the deploy before production is touched. Staging: a throwaway CA and leaf (`ca.crt`, `tls.crt`, `tls.key`, for `app` and `<service>`) made with `openssl` for that run; the private authority never enters `ci.slice`. |
| `[dast]` | `path`, `openapi` | Where ZAP starts crawling; or, with `openapi` (e.g. `/v3/api-docs`), an API scan of that description on develop. |
| | `auth_header` | One header line `"Name: value"` (an HTTP token as the name, printable ASCII as the value, no line break) that ZAP adds to every scan request, passed to the ZAP container as `ZAP_AUTH_HEADER=<name>` and `ZAP_AUTH_HEADER_VALUE=<value>`. The value goes through the docker CLI's environment and is never printed (not in errors, command lines or the stage summary). Only a public test-mode value belongs here, e.g. the backend's test-mode frontend credential, so that the API scan reaches the controllers instead of meeting 401s. `""` or absent: no header. |
| | `public_url` | The app's public address, `"https://<host>"` (a lower-case dotted host name, no port, path or query; a trailing `/` is dropped), for the main run's scan of it (launch step D8, "The public address" below). Absent: no such scan. |
| `[dast.sign_in]` | `kind`, `header`, `check_path`, `keep_out` | Develop's active staging scan signs in (see "Authenticated scans" below); never production. `kind`: `"google-stand-in"` (a new account through the backend's test-mode Google stand-in; its session goes as `X-Session-Token`) or `"header"` (the fixed line `header`, `"Name: value"` as `auth_header`, e.g. a stand-in's session cookie; required with `"header"`, refused with `"google-stand-in"`, never printed). `check_path` (required): a URL path that answers 200 only when signed in. `keep_out`: URL paths without a query that ZAP requests without the session (sign-out, renewal, account deletion); default `[]`. A `Cookie` header replaces the whole Cookie header, so the app's other cookies are not sent. `keep_out` ignores the HTTP method (a kept-out path is left out for GET as for DELETE), and the kept-out paths are scanned signed out. An unknown key or a wrong value is refused, naming the key, never the value. Absent: the scan runs signed out. |
| `[staging]` | `env` | Added over `[deploy].env` in staging only |
| | `services` | `postgres` and/or `redis`, started on the run's internal network under those names and ready (`pg_isready`, `redis-cli ping`) before the app starts |
| | `companions` | `[[staging.companions]] target, alias`: that Dockerfile stage (it must exist) is built and run beside the app as a stand-in, with `GMSHIELD_MODE=test` but without the contract's limits and hardening |
| `[nfr1]` | `seed_path`, `readback_path` | NFR-1 gate (Story 1.7), develop, inside the staging session after ZAP and before teardown. The pipeline makes a random ASCII text, `POST`s `{"text": ...}` to `seed_path` (answer: `{"id": ...}`), `GET`s `readback_path` with `{id}` replaced (answer: a JSON object whose every value is the text), then copies the stores (`pg_dump`, `redis-cli --rdb` with RDB compression off, `docker cp` of each `[deploy].mounts` target) and the logs (app, services, companions) into the run's work folder and searches them for the text (ASCII letters, digits and hyphens) in plain UTF-8; Base64 and Base64url at every alignment, Base64 also with `/` escaped as `\/`; and hex in lower and upper case. Found anywhere, not seeded or not read back, or a store with no trace of the seeded data (the seeded id not in the database dump, a mounted volume with no file, so that "not found" there would prove nothing): the gate fails and names the store. A store that cannot be copied is an error, which still names the stores the text was already found in. `nfr1/nfr1.json` lists every store searched with its size (never the text). Needs `[service].port`. Without the table: skipped. |
| `[test]` | `target`, `services` | Integration tests on develop (full run, after the image): the stage (it must exist) runs on an internal network beside its services, exit 0 passes, limit `limits.integration_tests` (1800 s). No target: skipped. |

Env keys (`[deploy].env`, `[staging].env`) must be variable names (`[A-Za-z_][A-Za-z0-9_]*`).

**Log allowance.** The production container of each of the three apps (the containers built from a contract) is
created with `--log-driver json-file --log-opt max-size=50m --log-opt max-file=5` (`PROD_LOG_DRIVER` and
`PROD_LOG_OPTS` in [`gmshield_ci/config.py`](gmshield_ci/config.py); security report F12): Docker keeps its last
5 log files of 50 MB each, 250 MB a container, where the server's default is 3 files of 10 MB. The driver is set
for the container, so the two options hold whatever the daemon's default driver is; the daemon's settings are
untouched. There is no contract key for it. The data services, the CI services and staging containers keep the
daemon's default. A container keeps the allowance it was created with, so each app gets it at its next release:
`docker inspect --format '{{.HostConfig.LogConfig}}' gmshield-backend` then shows
`{json-file map[max-file:5 max-size:50m]}`. The logs stay on the server only.

**Authenticated scans.** With `[dast.sign_in]`, develop's DAST stage signs the staging copy in after its
health probe. `"google-stand-in"`: from inside the run's network, with the ZAP image's curl and the
`[dast].auth_header`, `POST /api/v1/sign-in/google`, then `POST /api/v1/sign-in/google/callback` with the
state of its `authorizationUrl` and the code `stand-in.dast.dast-scan@example.test`, then, unless the callback
already answered `signed_in` with its session, `POST /api/v1/sign-in/complete` (terms accepted, username
`dast_scan`, `pt-BR`). Every call must answer 200 and the last must hold a session token. `"header"`: the
contract's line is the session. Then `GET check_path` with the session must answer 200 (redirects are not
followed): otherwise the stage is an error ("could not sign in") and ZAP does not run. ZAP loads
`gmshield_ci/zap_hooks/sign_in.py` (mounted read-only, `--hook`), which adds one replacer rule: the session
header on every URL except the `keep_out` paths (with or without a query, any host and scheme, and in the spellings
the backend normalises: each character also `%XX`-encoded, repeated slashes, `;...` parameters, a trailing slash);
the stage is an error when the hook's line is missing from `zap.log`. Before the scan, `GET check_path` with only
the `[dast].auth_header` must not answer 200 ("check_path answers 200 without the session"). Before ZAP shuts down,
the hook counts the messages in ZAP's history that carried the session and were answered other than 401 or 403, and
prints `GMshield sign-in hook: N signed-in answers`: a missing line or 0 is an error ("the scan sent no signed-in
request that was answered"). After the scan the check runs again: a failure is an
error ("the scan lost its session"), with the ZAP reports kept. Passed, the summary says "signed in" and the
metrics `signed_in: true`. The session (token or header value) reaches the curl calls through a header file and
ZAP through the docker CLI's environment (`GMSHIELD_SIGN_IN_VALUE`); its files stay in the run's owner-only work
folder `dast-sign-in/`, removed when the stage ends: never a command line, a log, an artifact or the summary. The post-deploy passive scan never signs in.

**Deploy and rollback.** Before production is touched, the pipeline checks every network and the
certificates folder, and runs `deploy/certs.sh check`: a certificate of the private authority that
expires within 30 days becomes a warning of the deploy stage (in every report and on the dashboard);
it never blocks the deploy. It then stops the current container and renames it, unchanged,
`gmshield-<service>-previous`, and creates the new one. If the new container cannot be created,
connected or started, is unhealthy, or fails the post-deploy DAST gate, it is removed and the previous
container is renamed back and started exactly as it was (its own image, networks, mounts and
settings, not rebuilt from the new contract). The previous container is removed once the
post-deploy DAST passes (or fails while `rollback_on_fail` is off). Named volumes are never removed by a deploy.

**The public address (launch step D8).** With `[dast].public_url` in the contract (the frontend's
`https://gmshield.app`), a main run whose post-deploy scan passed scans that address too: the same passive
baseline, as a visitor meets it, through the internet, Cloudflare and the tunnel. ZAP runs on
`gmshield-outbound`, the one network whose egress rules let public addresses on 443 out, signed out and without
`[dast].auth_header` (a credential of the server's never leaves it). Its gate is `[dast_public]` in `gates.toml`
(high 0, medium 10). Over the gate, the new version is rolled back like after `[dast_main]`; a scan that could not
run (no internet, Cloudflare down, the server's address refused) fails the run but keeps the new version, since
it says nothing about the version: the run is then not a release, and a rerun of main or the next merge scans
again. Reports are in the run's `dast-public/`.

**Redeploy (security report F5).** A container keeps the settings it was created with, so a changed
`~/gmshield-ci/secrets/<service>.env` or certificates folder reaches an app only when its container is
created again. `python3 -m gmshield_ci redeploy <repo>` does that without a release: it reads the commit
from the running container's `gmshield.sha` label (not the head of `main`), takes that commit's contract
from the mirror (GitHub is asked only if the mirror lacks the commit), and runs the deploy stage alone with
the image the container already runs. Nothing is built, scanned, pushed or tagged, and no release is made;
the checks before anything changes, the previous container kept aside, the health check and the rollback are
the ones above, and the previous container is removed once the new one is healthy. The container gets its
whole env file as it is now and the options the pipeline gives a container today (the process limit and the
log allowance, for one deployed before those). It runs under the pipeline's lock: during a run it says "try
again" and exits 1 (the lock does not wait, and the poller takes it every minute: pause CI first, as
"Replacing secrets" does). It refuses, changing nothing, when the app has no production container released by
the pipeline or when its image is no longer on the server. The container is looked for as
`gmshield-<repository name without its prefix>`, the name a contract gives unless it sets `[service].name`:
the contract cannot be read before the commit is known, and the commit is on the container, so an app whose
contract sets another name is refused (none does).

A redeploy that was interrupted after it set the container aside (a dropped SSH session is enough) leaves
`gmshield-<service>-previous`, stopped, and no `gmshield-<service>` or one that never passed its health check:
the app is down. Run the same redeploy again. It takes the release from the label of the container left aside,
which stays the version to return to (the deploy stage's rule), removes a current container of the same release
as never verified, and goes on. It refuses only when the two containers are of different releases, which is a
release that was interrupted: run `main` first (`python3 -m gmshield_ci run <repo> main`).

Every run ends with one line on production. Healthy: the container was created again; if
`gmshield-<service>-previous` could not be removed, a line says to remove it by hand, because the next deploy
would take it, with its old settings, for the last good version. Unhealthy: the new container is removed and the
previous one comes back as it was, with the env file it was created with, and the command exits 1. A rollback
that fails says `ROLLBACK FAILED` and prints the command that fits what Docker still has (the rename and the
start, or the start alone). A run that stops before the deploy stage (the release's files or contract could not
be read) says that production is unchanged, and one that crashes says to look at `docker ps -a`. The outcome is
recorded with the runs of `main`, in `artifacts/<repo>/main/<run-id>/` (`summary.md` headed `REDEPLOY`,
`deploy.log`) and as a line of `history.jsonl` with `"mode": "redeploy"`; `latest`, `state.json`, the
dashboard's result of the branch and the GitHub status stay those of the last run of the code.

**Test mode.** The pipeline alone sets `GMSHIELD_MODE=test`, in the staging copy, its companions and
the integration tests; a contract that names `GMSHIELD_MODE` in any env table is refused. The
throwaway services use fixed credentials that match GMshield-backend's `application-test-mode.yaml`:
Postgres at `postgres:5432` with database and user `gmshield` and password `gmshield-test-mode`; Redis
at `redis:6379` without a password. Their images are pinned in `tools.toml`; they join only the run's
internal network, carry the run's label, keep their data in memory, and are removed when the stage
ends (and by the crash cleanup, which also removes the run's labelled volumes and companion and
integration-test images). Never asked for: host paths, `--privileged`, `--cap-add`, host
networking.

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

`docs/CI-CD-RESULTS.md` in the workspace lists the command for every test on both branches.

### Dashboard on the server's screen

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

## Operations (on roberto-server, in `~/gmshield-ci/runner`)

| Task | Command |
|---|---|
| Status of every repo and branch | `python3 -m gmshield_ci status` |
| Dashboard, one frame | `python3 -m gmshield_ci dashboard --once` |
| Is the server ready? | `python3 -m gmshield_ci selftest` |
| Re-run a branch by hand | `python3 -m gmshield_ci run backend develop` |
| Create an app's container again: same image, its env file as it is now ("Replacing secrets") | `python3 -m gmshield_ci redeploy backend` |
| Replace a credential ("Replacing secrets") | `bash deploy/data-credentials.sh rotate <name>` |
| Apply `gates.toml` changes to SonarQube | `python3 -m gmshield_ci sonar-setup` |
| Follow the poller | `journalctl -u gmshield-ci -f` |
| Pause / resume CI | `touch ~/gmshield-ci/PAUSED` / `rm ~/gmshield-ci/PAUSED` |
| What housekeeping would remove now | `python3 -m gmshield_ci clean --dry-run` |
| Run housekeeping now (waits for no run in progress) | `python3 -m gmshield_ci clean` |
| Past housekeeping runs | `cat ~/gmshield-ci/state/housekeeping.jsonl` |
| SM-2: sourced answers on the SRD (below) | `python3 -m gmshield_ci sm2 --session-file ~/.config/gmshield/sm2-session` |
| End-to-end test of the latest develop images (below) | `python3 -m gmshield_ci e2e` |
| SM-1 leak test of the latest develop images (below) | `python3 -m gmshield_ci leak` |
| SM-1 with the real model, against production (below) | `python3 -m gmshield_ci sm1 --session-file ~/.config/gmshield/sm1-session` |
| Set the sample library up with the SRD (below) | `python3 -m gmshield_ci sample-library --file ~/SRD_CC_v5.2.1.pdf` |
| Back up now (below) | `sudo systemctl start --no-block gmshield-backup` (backup, then restore test) |
| Past backups and restore tests | `tail ~/gmshield-ci/state/backups/history.jsonl` |
| Follow tonight's backup | `journalctl -u gmshield-backup -f` |
| Run every monitor check now, no mail (below) | `python3 -m gmshield_ci monitor --dry-run` |
| Past monitor runs and alerts | `tail ~/gmshield-ci/state/monitor/history.jsonl` or `journalctl -u gmshield-monitor` |

### SM-2: sourced answers on the SRD (Story 2.9)

`python3 -m gmshield_ci sm2` asks the fixed SRD 5.2.1 question set (`quality/sm2/questions.json`: 50
questions, 25 in Portuguese and 25 in English, each with short answer phrases and their pages) through
the backend's public API, as the signed-in GM, and records four gates:

| Gate | Passes when |
|---|---|
| Sourced answers (SM-2) | at least 45 of 50 answers cite a passage that holds one of the question's phrases |
| First words (NFR-14) | at least 45 of 50 answers send their first words within 5 s of the turn's creation |
| References open | every reference of every answer opens: its page view, and its picture when the page has one |
| Burst during ingestion (NFR-17) | 5 questions asked at once while a generated 60-page PDF is `processing` all end in `done` |

Exit status: 0 when all four pass, 1 when one fails, 2 when the run cannot start or must stop. A
refused start (no session, no accepted source, indexing still running; exit 2 before any question)
writes nothing; a stop mid-run (a refused renewal, the session ended, Ctrl-C) writes a partial result.

A cited passage is rebuilt from the reference's page view (the lines its boxes overlap, or its range of
a text page's text, plus its part on the next page) and normalised (NFKC, casefold, whitespace
collapsed, a hyphen at a line end joined) before the phrases are looked for: passage ids change at
every ingestion, so the set never names them. Each question is given 300 s, then its turn is stopped
(`timeout`). The burst material is uploaded into the current campaign, never accepted, and discarded
once it needs review (or failed); if it is still processing after an hour, the run says so and it is
discarded by hand in the library.

Before a run:

1. The SRD is accepted in the current campaign's scope and `GET /api/v1/conversations/current` shows
   `indexing: null` (the runner refuses to start otherwise).
2. Dalton signs in with Google in the browser and saves the session cookie's token, the part before
   the last `.`, on the server: `install -D -m 600 /dev/null ~/.config/gmshield/sm2-session`, then paste
   it into that file. The runner renews the session at the start and before it is due, and writes each
   new token back to the file (mode 600).
3. Close the GMshield browser tab without signing out, and do not use the app during the run: after the
   runner renews, a browser call with the old token ends the session the two share.
4. Start it detached, as `docs/CI-CD-RESULTS.md` shows (`setsid nohup python3 -m gmshield_ci sm2 ... >
   ~/sm2-run.log 2>&1 &`). It takes about 50 questions times the answer time (each up to 300 s), plus
   the burst, plus up to an hour waiting for the burst material to need review before it is discarded.

After the run, delete the session file (`rm ~/.config/gmshield/sm2-session`) or sign out in the
browser: the token stays valid until its idle timeout.

Options: `--backend-container` and `--network` (defaults `gmshield-backend`, `gmshield-app`;
`gm27-backend` and `gm27-app` for a temporary develop stack), `--questions` (another set, for a
trial), `--skip-burst` (no burst; the burst gate is then not met). The backend's address and the
frontend's service credential are read from the container (`docker inspect`) at run time; the
credential is never printed or written. The backend is called over HTTPS only (L9 part B):
`https://<backend container>:8443` sent to the container's address on the network, the leaf verified (chain and
the container's name, TLS 1.3) against `~/gmshield-ci/certs/backend/ca.crt`; without that file the run does not
start. SM-1 and the sample library call it the same way.

The result goes to `~/gmshield-ci/artifacts/quality/sm2/<UTC yyyy-mm-dd-HHMMSS>-<backend release>/`:
`result.json` (per question: turn id, verdict and reason, timings, cited references with their pages,
section paths and HTTP statuses; the gates; the release tags of the backend, frontend and worker) and
`summary.md`. It holds no answer text and no passage text. Housekeeping never removes these folders.

### The sample library (Story 10.4)

`python3 -m gmshield_ci sample-library --file <SRD.pdf>` sets the sample library up: it hands the D&D
SRD 5.2.1 PDF to the backend's administrator route (`POST /api/v1/administration/sample-library`), which
creates the reserved account and its system when missing, takes the file in as that account's upload, and
accepts it and approves its proposals once it reaches review. Any signed-in user then opens the library
from the campaigns page ("Abrir a biblioteca de exemplo"). The same file again stores nothing new: the
command answers "already set up" with the material's state, so running it again is how to follow the
ingestion. Each run is audited by the backend as `sample_library.set_up` (ids and counts only).

The file is not downloaded by code: download the SRD 5.2.1 PDF from its official page,
<https://www.dndbeyond.com/srd> (Wizards of the Coast LLC, CC-BY-4.0; the attribution the app shows is
the one in `quality/sm2/ATTRIBUTION.txt`), and copy it to the server. The backend takes 1 byte to 90 MiB.

Before a run, an administrator signs in in the browser and saves the session cookie's token, the part
before the last `.`, on the server: `install -D -m 600 /dev/null ~/.config/gmshield/admin-session`, then
paste it into that file. The command renews the session first and writes the new token back (mode 600);
delete the file afterwards. Options: `--session-file`, `--backend-container` and `--network` (as `sm2`;
`gm27-backend` and `gm27-app` for a temporary develop stack). Exit status: 0 when the file was taken in or
was set up already, 1 when the backend refused it (not an administrator's session: `request.not_found`;
not a PDF or too big: `request.invalid`), 2 when the run cannot start. Standard output carries ids, the
state and the size only; never the credential, the token or the file's content.

### Backups and the restore test (Story 10.6 part B)

Every night (03:30 America/Sao_Paulo, `gmshield-backup.timer`; a missed night runs at the next boot) the
service `gmshield-backup` runs two commands, each holding `state/backup.lock`:

1. `python3 -m gmshield_ci backup` ([`gmshield_ci/backups.py`](gmshield_ci/backups.py)) writes one run,
   tagged `run-<UTC time>`, into the restic repository (Docker volume `gmshield-backup-repo` on the
   encrypted volume, AES-256 under `GMSHIELD_BACKUP_PASSWORD`): a `pg_dump` of the database `gmshield`
   (run in the `postgres` container as the superuser `rpg` over the socket, streamed into
   `restic backup --stdin` and never written to disk; a dump that fails or ends without PostgreSQL's
   closing line kills restic before the end, so no snapshot is made), then the `gmshield-backend-files`
   volume with a manifest (backup time, the backend's image, the sample library's owner, passage and
   file-piece counts), both mounted read-only. Redis, Qdrant, the worker's scratch volume and
   `gmshield-backend-ledger` are never backed up. 30 days are kept (`forget --keep-within 30d --prune`).
   When the off-site values are set, the run is then copied to Cloudflare R2 (`restic copy`; the off-site
   repository is created once with `init --from-repo --copy-chunker-params`) and pruned there the same way.
   They are optional (2026-12-04: no bucket yet): without them the run ends with the line
   `backup.offsite_skipped`, no alert and exit 0, and the backups stay on this server only. restic is 0.20.0
   from its official image, pinned in [`tools.toml`](tools.toml); only the off-site steps have a network.
2. `python3 -m gmshield_ci restore-test` restores the newest complete run into a throwaway: an internal
   Docker network (no outbound, no production network), a new Postgres and Redis, the database through
   `psql -v ON_ERROR_STOP=1`, the files into a new volume, and a copy of the current ledger. It then starts
   the backend from the backup's image (its id from the manifest; the tag only when that id is gone) with
   production's vault keys (`GMSHIELD_VAULT_PREVIOUS_MASTER_KEY` too while `backend.env` holds one: "The vault's
   master key" under "Replacing secrets"), dummy Google and mail settings, no
   worker and no Qdrant, in its restore-check mode (`GMSHIELD_RESTORE_CHECK`, see the backend's README):
   Flyway and the ledger's replay run as at any start, then every passage and file piece of the sample
   library is decrypted as its reserved owner, the counts compared with the manifest, and every account
   the ledger confirms must be `deleting` or gone. Everything it creates carries `gmshield.scratch=1` and
   `gmshield.restore-test=<id>` and is removed at the end, passed or failed. It waits up to an hour for a
   pipeline run to end (the poll lock), so it never competes with CI for the 4 CPUs.

Exit status: 0 done; 1 failed (alerted); 2 busy, either command, when another backup or restore test
holds `state/backup.lock` (the line `backup.busy` or `restore_test.busy`, no alert); 3 (`backup` only) the
local backup was made but the off-site copy or a prune failed (alerted; the next run copies again). A
restore test that waits an hour for a pipeline run in vain exits 1 with the code `busy` and an alert.
Each step writes one JSON line to standard output (the journal) and to `state/backups/history.jsonl`
with ids, sizes, counts and codes only: `backup.done`, `backup.failed`, `backup.prune_failed`,
`backup.offsite_done`, `backup.offsite_failed`, `backup.offsite_skipped`, `backup.busy`, `restore_test.passed`,
`restore_test.failed`, `restore_test.busy`, and `alert.not_sent`. A failed restore test keeps the backend's
last 300 log lines in `artifacts/backups/restore-tests/<id>/backend.log` (after a timeout, read from the
container before it is killed).

Time limits: every step has its own (`gmshield_ci/backups.py`: the dump 1 h, bounded inside the `postgres`
container too, the files 1 h, the copy to R2 2 h, each prune 30 min, the restore test's database and files
1 h each, the restore check 15 min); at worst they add up to about 5.7 h for `backup` and 4.6 h for
`restore-test` (one hour of it waiting for a pipeline run). The service's `TimeoutStartSec` is 11 h. A
night missed while the server was off runs at boot: the backup waits up to 5 minutes for `postgres` and
`gmshield-backend` before it fails `postgres_unavailable`.

| Case | What happens |
|---|---|
| Dump fails (`dump_failed`, `postgres_unavailable`) | No snapshot, nothing pruned, alert `backup.failed` |
| Files snapshot fails (`files_failed`) | The run's database snapshot is forgotten, alert `backup.failed` |
| R2 unreachable | The local backup stays, alert `backup.offsite_failed`; the next run copies every missing snapshot |
| No off-site values | The local backup stays, line `backup.offsite_skipped`, no alert, exit 0 |
| Only some off-site values | Nothing is backed up, alert `backup.failed` (`secrets_missing` names the absent ones) |
| Restore test fails | Throwaway removed, alert `restore_test.failed` with the check's code |
| No sample library | The backup is kept; the restore test fails `sample_missing` |
| Older than 30 days | Pruned locally (and off-site when set) |

Backup codes: `secrets_missing`, `repository_unreadable`, `init_failed`, `snapshots_unreadable`,
`postgres_unavailable`, `manifest_unreadable`, `dump_failed`, `files_failed`, `copy_failed`,
`prune_failed`, `unexpected` (any other error: its class name in `errorType`). Restore-test codes: the
backend's `start_failed`, `manifest_invalid`, `sample_missing`, `decrypt_failed`, `count_mismatch`,
`replay_missing`, `settings_refused` (exit 78), `timed_out` (no verdict within 15 minutes) and
`backend_exit_<n>` (any other exit status), and before it `no_backup`, `manifest_unreadable`,
`image_missing`, `ledger_missing`, `secrets_missing`, `network_failed`, `volume_failed`,
`postgres_failed`, `redis_failed`, `postgres_not_ready`, `redis_not_ready`, `database_restore_failed`,
`files_restore_failed`, `ledger_copy_failed`, then `no_verdict`, `cleanup_failed`, `busy` and
`unexpected`.

**Alerts** go by mail from the Resenha Gmail sender (`resenhasecretarpg@gmail.com`, the app password
`GMSHIELD_MAIL_APP_PASSWORD` of `backend.env`) to `GMSHIELD_BACKUP_ALERT_TO`: the event, the code and the
ids and counts of its line, never a key, a password, a username, an email address or library content. A
mail that cannot be sent is the line `alert.not_sent`.

**Install** (once, after this repo is on the server): `bash deploy/backup-secrets.sh` (as roberto, no
sudo) writes `~/gmshield-ci/secrets/backup.env` (mode 600: a generated `GMSHIELD_BACKUP_PASSWORD`, which
this script never replaces: `backup-password begin` and `finish` do, "The backup password" under "Replacing
secrets"; and the alert address); then `sudo bash deploy/install-backups.sh` (the service, the timer, the
pinned restic image; `--remove` takes the units away and keeps the repository). Copy the vault keys and
`GMSHIELD_BACKUP_PASSWORD` off the server as `INFRASTRUCTURE.md` ("Key copy") says: without them no backup
can be read. How to restore: `INFRASTRUCTURE.md`, "Restore from a backup".

**Off-site, later**: create an R2 bucket and an API token with Object Read & Write on that bucket only, then
`bash deploy/backup-secrets.sh --offsite` (it asks the endpoint, the bucket, the key id and the secret; run it
again for a new token or bucket). The next backup creates the off-site repository and copies every local
snapshot into it. Copy the R2 token off the server too.

### Monitoring and alerts (Story 10.7)

Every 5 minutes, and 2 minutes after each boot (`gmshield-monitor.timer`), the service `gmshield-monitor` runs
`python3 -m gmshield_ci monitor --once` ([`gmshield_ci/monitor.py`](gmshield_ci/monitor.py)) as roberto in
`ci.slice`, also while CI is `PAUSED`. It only reads: restarts stay with `ai-healthcheck` and Docker's restart
policies. No new container runs for it but one short probe per app, and during a weekly rescan one Trivy container
per run. The seventh check, `security.events`, is security report F12's (below the table); the last two,
`reboot.required` and `images.vulnerable`, are security report F11's (below it).

| Code | Fails when | Part |
|---|---|---|
| `app.down` | `postgres`, `redis`, `qdrant`, `registry`, `gmshield-backend`, `gmshield-frontend` or `gmshield-worker` is missing, stopped, restarting or Docker-unhealthy; or the health URL of the backend (`https://gmshield-backend:8443/actuator/health` on `gmshield-app`, verified against `~/gmshield-ci/certs/backend/ca.crt`, L9 part B; `reason: ca_missing` without that file) or the frontend (`/api/health` on `gmshield-edge`) fails, probed once with `curl -m 10` from the ZAP image inside the app's network, as the deploy probes it (a probe Docker cannot start, exit 125 to 127, is the line `app.unknown`: not judged); a Docker that gives no container state at all is one problem | the container, or `docker` (`reason: docker_unanswered`) |
| `unit.down` | `ollama`, `gmshield-ci.timer`, `gmshield-dashboard`, `ai-healthcheck.timer` (and, once each is installed, `gmshield-backup.timer` and `gmshield-egress.service`, which loads the outbound filter before Docker) is not active, or `/srv/gmshield` is not mounted | the unit, or `/srv/gmshield` |
| `disk.full` | `/` or `/srv/gmshield` above 85% used (`/srv/gmshield` not mounted: not judged) | the mount, with `usedPercent` |
| `cert.expiring` | the authority or a leaf under `~/gmshield-ci/{ca,certs}` expires within 30 days, or cannot be read (`reason: unreadable`) | `authority` or the service, with `daysLeft` |
| `backup.missing` | `gmshield-backup.timer` is installed and `state/backups/history.jsonl` has no `backup.done` or no `restore_test.passed` in the last 26 hours (a timer installed less than 26 hours ago is not late yet); without the timer the check is skipped and the run's line says so | the missing event |
| `jobs.failing` | 3 or more jobs (all kinds together) reached `failed` in the last 60 minutes, read with `psql` in the `postgres` container (`JOBS_SQL`); Postgres unreachable or the query failed (psql exit 3): the line `jobs.unknown` with that reason, and the check is not judged (`app.down` covers postgres) | `jobs`, with the counts by kind and up to 10 job ids per kind |
| `security.events` | the backend's log of the last 60 minutes (`docker logs --since 60m gmshield-backend`) holds a watched event (the table below): one of the seven that count at once, or a threshold reached; a log that cannot be read (Docker slow or down, the container missing, the read past 60 s) is the line `security.unknown`, and the check is not judged | the event's name, with `count`, `windowMinutes` and `newest` |
| `reboot.required` | `/var/run/reboot-required` exists: an update (most often the kernel's, installed by `unattended-upgrades`) waits for a reboot. The monitor never reboots; mailed and reminded daily like any problem, cleared by the reboot | `server`, with `packages` from `reboot-required.pkgs` (names only, at most 20), or `unknown` when that file cannot be read |
| `images.vulnerable` | not a problem: the Monday rescan mails one weekly report, `images.report`, with every image's fixable critical and high vulnerabilities (below the security events); only `images.vulnerable:unjudged` is mailed as a problem | the report's day, with a row per image |

**Security events** (`security.events`, security report F12). The backend already logs what signals tampering or
an attack; this check reads those lines and mails their names and counts.

| Event in the backend's log | Means | A problem from |
|---|---|---|
| `vault.seal_failed` | a sealed field (one that grants power) does not match its signature | 1, at once |
| `vault.integrity_failed` | a stored value did not decrypt under its binding (entity, field, row, owner), or is not in the vault's format | 1, at once |
| `vault.data_key_failed` | an account's data key is missing or did not unwrap under the master key | 1, at once |
| `vault.master_key_mismatch` | at the backend's start, data keys opened under no master key it holds: the previous master key was removed before the re-wrap ended, or the wrong key was set (F6, "The vault's master key"). Those accounts fail until the key is put back | 1, at once |
| `vault.master_rewrap_failed` | the start's re-wrap of the data keys under the current master key stopped with an error (F6); the next start tries again | 1, at once |
| `session.ended` with `reason` `token_reused` | a session token already replaced was presented again, and the session was ended (the same event with another reason, such as `sign_out`, is not watched) | 1, at once |
| `audit.append_failed` | the audit entry of a reused session token could not be written. The backend logs this event in one place only today (`Sessions.java`), always right after a `session.ended` line with `token_reused`, so such an incident gives two mails, one per event | 1, at once |
| `request.refused` with `reason` `service.unauthenticated` | a caller of `/api/v1` or `/internal/v1` without the frontend's or the worker's credential | 3 in 60 minutes. A release or a credential change that leaves the two sides out of step for a moment can reach it, and then gives one mail and its `.cleared` mail 24 hours later |
| `guard.refused` | a caller made to wait by the guard (sign-in, the current password, sign-up and recovery requests, the day's mail limit) | 20 in 60 minutes |

- **At once:** the seven first events are facts that happened, not a state that may flap, so their problem opens
  and is mailed by the first run that sees one, within 5 minutes, also while the boot report waits. When that
  wait ends with the event still in the window, the boot report is `server.started_degraded`, naming
  `security.events:<event>` among its codes, and no second problem mail goes for it. The two thresholds follow
  the usual rule (the second failing run in a row); below its threshold an event is the line `security.seen`
  only. The day's mail cap is the monitor's. An opening mail that could not go (the cap, a mail refused) is tried
  again on every run, also once the event is no longer found, while the log cannot be read and while the boot
  report waits (then with the last count and
  `note: no longer found at or above its threshold: the last count is shown`), and the problem never clears
  before that mail went. An at-once event seen while the `.cleared` mail of an earlier one is still unsent is a
  new incident, mailed in that run.
- **After the opening mail, further occurrences give no mail except the daily reminder.** While the event is
  found, the reminder goes every 24 h (`note: still open`). When it is not found, a reminder goes 24 h after
  the last mail only if the event came again since that mail (a later `newest`, or a larger `count`, than the
  mail told), with the last count and `note: seen again since the last mail; …`. So five incidents in a day are
  an opening mail (`count` of the first), one reminder a day later (`count` and `newest` of the last) and the
  `.cleared` mail, which holds the last `count` and `newest` too. Read the log (below) for what came between.
- **One problem per event,** `security.events:<event>`. A line or a mail holds the event's name, `count` (how
  many in the window), `windowMinutes` (60) and `newest` (the time of the newest one, UTC; the word `unknown`
  when no counted line has a readable `timestamp`): never another field of the log, an id, a reason or a line of
  it. To see the lines, with their ids, on the server (`2>&1`: both of the container's streams):
  `docker logs --since <time> gmshield-backend 2>&1 | grep '"event":"<event>"'`, followed for `session.ended` by
  `| grep '"reason":"token_reused"'` and for `request.refused` by `| grep '"reason":"service.unauthenticated"'`
  (the same events with other reasons are not watched). `<time>` is an hour before the mail's `newest`, written
  as that field is (`docker logs --since` takes an RFC 3339 time, such as `2026-12-05T08:00:00Z`): a mail can
  come hours after its event (a late opening mail, one held back by the day's cap, the reminder, `.cleared`), so
  a relative `--since 90m` would miss it. After a release the old container's lines are gone (the release limit
  below).
- **What counts as an event:** the parsed `event` field (and `reason`, for the two events that name one) of a
  line that is one JSON object. A watched name inside another field, or in a line that is not JSON (a stack
  trace, a library's text), counts for nothing.
- **`security.events.cleared` means "none seen for 24 hours", not "resolved":** a security problem is held open,
  with no `.cleared` line or mail, until 24 hours (`SECURITY_HOLD`) after a run last saw the event in the window,
  at or above its threshold; that time is `seen` in the problem's entry of `state/monitor/state.json`. Meanwhile
  each run's last line names it in `held`. The reason: an
  outsider can repeat a reused token or failed sign-ins at will, and an event that comes and goes must not cost a
  mail an hour: cleared after 60 quiet minutes, one such event would cost two mails every 65 minutes, and the two
  an outsider can cause (`session.ended` and `guard.refused`) flapping together four, which uses up the day's 20
  in about 5 hours and silences every other alert until midnight UTC (one alone: about 11 hours). So such an
  event gives its opening mail and the daily reminder at most. Nothing was repaired by the
  monitor, and what caused the event is still to be understood. A threshold event seen in one run only never
  opened and is dropped as before; `security.events:unjudged` and every other check clear on their first passing
  run.
- **The window is read again each run:** no cursor and no state file, so nothing to lose or corrupt. The price
  is two limits.
  - **The release limit.** A release replaces the backend's container, and later runs read the new one only. An
    at-once event the old container logged after the monitor's last run before the release (up to 5 minutes,
    plus the time the release itself takes) is never mailed; the events it logged before that run were counted
    then, and a threshold count starts again from zero. A problem already open is not cleared by the release: it
    holds for 24 hours from when it was last seen, like any other. The old container's log is gone once the
    release discards `gmshield-backend-previous`. The same holds for anything else that removes the container.
  - **The gap limit.** An event is counted only if a run reads the log within 60 minutes of it. When no run could
    for an hour or more (the monitor stopped, or its reads failing: the `security.events:unjudged` mail says so),
    the events older than the window were never counted: read the log by hand after such a gap.
- **A log of any size:** it is read as a stream, 64 KiB at a time, and only the counts are kept; a line above
  64 KiB is skipped. The read has 60 s (`LOGS_TIMEOUT`); when it fails or runs out of time the check is not judged
  (never "no event") and no problem clears, though what was read before still counts, and after 12 such runs it
  is the problem `security.events:unjudged`. A log as large as the whole allowance (5 files, 250 MB, 742,573
  lines, all within the window) was read in 2.6 s on four CPUs of the workstation, with the process at 25 MB.

**Weekly image rescan** (`images.vulnerable`, security report F11). Trivy scans an app's image when the pipeline
builds it; the rescan looks again at what runs, with the vulnerability database of the day.

- **What:** the images of `gmshield-backend`, `gmshield-frontend`, `gmshield-worker`, `postgres`, `redis`,
  `qdrant` and `cloudflared` (`RESCAN`; `cloudflared` since launch step D3), as each container runs it (its image
  id). Not the registry and no CI tool image (ZAP, Trivy, Semgrep, SonarQube).
- **When:** every Monday: a pass starts on the first run at or after 10:00 UTC (07:00 in Brasília; `RESCAN_WEEKDAY`,
  `RESCAN_HOUR`), or, when the server was off then, on the first run after it (`rescan.started` in
  `state/monitor/state.json` is before the latest Monday 10:00). It queues every container of the list that exists;
  each run scans the first image of the queue, so a pass ends within about half an hour. A container that does not
  exist is left out, and at the end of the pass it loses its last result. A container that runs another image than
  the one scanned (a release, `stack.sh up` with a new pin) goes to the front of the queue, also between passes: the
  next run scans it and updates its result, with no mail; the next Monday's report tells it. A run starts a scan only while it is at most 40 s old (`RESCAN_START_BY`), so that a save (45 s at
  most) and a scan (80 s at most) end before the mails' budget; a later run is the line `images.scan_late` and is
  not judged. While `disk.full` is found in the same run no archive is written: the line `images.scan_deferred`,
  judged from the last results, nothing counted as a failure. A dry run never scans.
- **How:** `docker save` of the image into `state/monitor/rescan/in/` (on the disk of `~/gmshield-ci`; at its
  peak the archive is the image's uncompressed size, about the size `docker images` shows: a few hundred MB for a
  data service, more for the worker, and it is removed right after each scan, failed or not), then the pinned
  Trivy image of `tools.toml` with the pipeline's cache (`~/gmshield-ci/cache/trivy`, the vulnerability database
  included), in `ci.slice`, as roberto, no capability, `--pull never`, no Docker socket: `trivy image --input
  --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed`. Lines: `images.rescan_started`, `images.scanned`
  (per image, with the count), `images.rescanned` (the pass's totals).
- **Mails: one weekly report.** The run that ends the pass mails `images.report` (subject `GMshield images.report:
  <the pass's day>`), sent also when nothing is found, so that its absence on a Monday is itself a sign. It holds
  `images` (scanned), `withFindings`, `findings`, `new` (not in the last report), `fixed` (in the last report, no
  longer found), then one row per image: its reference, `N found, M new:` and its findings (CVE id, package,
  installed and fixed versions, severity, `new` when new; at most 10, then `+K more`). Findings are not problems:
  no opening, reminder or `.cleared` mail, and the boot report does not name them. A report that cannot go
  (`alert.not_sent`, the day's cap) is tried on every run until it goes (`images.reported`); it waits while the boot
  report waits. The problems of a container from before the weekly report are dropped without a mail
  (`images.problem_dropped`).
- **Not judged:** a `docker save` or a Trivy run that fails or runs out of time is the line `images.unknown`
  (part and reason); that run tells nothing about findings, and that image goes to the end of
  the queue, so one image that keeps failing never blocks the others. Twelve such runs in a row (late runs
  included) are the problem `images.vulnerable:unjudged`, reminded daily like any problem. Without a Trivy pin in
  `tools.toml` the check is skipped, or, once results exist, not judged. A
  `rescan` entry of `state.json` in an unexpected shape is reset (`images.state_reset`). Trivy shares its cache
  with the pipeline: a scan that meets a pipeline run's lock on it fails and is tried again later.
- **What to do with a finding:** for an app, a release rebuilds its image on a current base (the pipeline's gate
  scans it); for a data service, a newer pinned image in `infra/compose.yaml`, then `bash deploy/stack.sh up`.

A problem (one code and part) opens on its second failing run in a row, so within 10 minutes; a single miss is a
line only (the at-once security events open on the first). It is mailed when it opens, again every 24 h while it
lasts (`note: still open`), and once when it clears (`<code>.cleared`): on the first run that finds it no more,
but a security event 24 hours after it was last seen (above). A mail that cannot be sent is the line
`alert.not_sent` and is tried again on the next run. At most 20 monitor mails sent a UTC day (a mail refused or
not sent does not count): past that, one `monitor.mail_cap` line and no more mails until midnight UTC. A check not
judged for 12 runs in a row (an hour) is itself a problem, `<code>:unjudged` (with `runs`), mailed and cleared
like any other. Three monitor runs in a row that fail (`monitor.failed`, `monitor.timeout`) mail
`monitor.failing` once (part `monitor`, with `runs` and `errorType`); the next run that ends normally resets the
count (`state/monitor/failures.json`). The mails go
through the backups' alert channel ([`gmshield_ci/alerts.py`](gmshield_ci/alerts.py), one sender and one address
for both): the Resenha Gmail sender to `GMSHIELD_BACKUP_ALERT_TO` in `backup.env`. The backups' own mails
(`backup.failed`, `backup.offsite_failed`, `restore_test.failed`) are unchanged.

**After a reboot** (a new boot id) the runs wait, up to 10 minutes after the boot, for every check to pass (the
line `server.starting`; no problem mail meanwhile, except the at-once security events and a security event's
opening mail still owed), then mail `server.started` with the boot time and "N of N parts
up" (N: the 7 containers, the units and the mount), or `server.started_degraded` with the failing codes in `codes`,
the checks not judged in `unjudged`, and "N of M parts up, K not judged" when some are; that mail counts as the
opening mail of each problem it names (one already open keeps its start), whose `.cleared` mail follows. The
report tells what the checks find at boot: a held security problem whose event is no longer found does not make
it "degraded" (it is in `held` on the run's last line). The first run after the install only records the boot id.

Every outcome is one JSON line on standard output (the journal) and in `state/monitor/history.jsonl` (cut back to
its last 5,000 lines once it passes about 2 MB): `monitor.ok` (with `skipped` and `unknown` when there are), each
failing check's code, `monitor.problems` (both with `held` when there are some: the open problems this run did
not find, by name: a security event within its 24 hours, a problem whose check was not judged, or one whose
`.cleared` mail is still to go; `--dry-run` shows it too), `<code>.cleared`, `server.starting`, `server.started`,
`server.started_degraded`, `server.boot_recorded`, `alert.sent`, `alert.not_sent`, `alert.deferred`,
`monitor.mail_cap`, `app.unknown`, `jobs.unknown`, `unit.unknown`, `disk.unknown`, `security.unknown`,
`security.seen`, `monitor.busy`,
`monitor.out_of_time`, `monitor.timeout`, `monitor.failed`, `monitor.failures_unsaved`, `monitor.state_reset` and
`monitor.state_unsaved`. Lines and mails carry ids, codes and counts only: no library content, username, email
address, secret or material name. Open problems, the day's mail count, the runs each check went unjudged and the
boot id are in `state/monitor/state.json`; a security event's problem also keeps there `seen` (when a run last
found it), `fields` (its last count, window and newest time) and `told` (those of its last mail).

Time limits: one run at a time (`state/monitor.lock`; systemd starts no second one either); no check starts after
100 s and no mail after 190 s (what is left goes on the next run); the run stops itself at 250 s, and the unit's
`TimeoutStartSec` is 280 s, under the timer's 5 minutes. The log read is the last check and has 60 s, so started at
100 s it still ends before the mails' limit.

**Install** (once, after this repo is on the server and `backup.env` holds the alert address, see the backups
above): `sudo bash deploy/install-monitor.sh` (the service, the timer, the pinned ZAP image; `--remove` takes the
units away and keeps `state/monitor`). Then `python3 -m gmshield_ci monitor --dry-run` prints one `check` line per
code (`ok`, `failing`, `unknown` or `skipped`) and mails nothing. A server that is fully down (power, Wi-Fi) or
whose encrypted volume did not open is not detected: the external uptime check comes with the public address.

### End-to-end test with the fake model (Story 2.9)

Every full develop run of GMshield-backend, -frontend and -worker ends, after DAST and NFR-1, with the
`e2e` stage (`gmshield_ci/e2e.py`): the three apps run together, and a real browser walks the chain a
GM walks. It has no gate key: `ok` passes, anything else fails the run, so promotion is blocked.

- **Images.** The run's own image, and for each other app `gmshield-ci/<service>:<sha>` of that repo's
  latest develop run in `state/state.json`, whatever that run's result. When that image is gone (CI
  images are pruned to 3 per service) the stage errors with "no develop image of <repo>; run its develop
  pipeline". After a contract change that spans two repos, one manual `run <repo> develop` re-runs the
  first repo against the second's new image. The three shas are in the stage's metrics and summary line.
- **Containers**, on one throwaway `--internal` network labelled with the run: `postgres` and `redis` (the
  staging services), `stand-in-qdrant` (Qdrant as pinned in `infra/compose.yaml`, no key, storage on
  tmpfs), `stand-in-ollama` (`quality/e2e/stand_in_ollama.py` run with the worker image's Python:
  `POST /api/embed` answers one deterministic 768-number vector per input, from hashed words, and a
  malformed embed body gets 400; any other request is 404), then the backend (`stand-in-backend`), the worker (no alias) and the frontend
  (`frontend`). Each app starts as DAST starts the app under test (`container_args(..., "staging")` with
  its contract read at the image's commit: `GMSHIELD_MODE=test`, caps, hardening, tmpfs, throwaway
  volumes and certificates). The worker's contract points Ollama at the production gateway, so the test
  sets `GMSHIELD_OLLAMA_URL` to the stand-in. The backend must answer `/actuator/health`, the frontend
  `/api/health`, and the worker's HEALTHCHECK must turn healthy (a container without one counts once it
  has run 20 s without exiting), before the browser starts.
- **The driver** (`quality/e2e/driver.py`) runs in Playwright's Python image inside the frontend
  container's network namespace (`--network container:<frontend>`), so Chromium opens
  `http://localhost:3000` and the `__Host-` Secure cookies work over plain HTTP, under the real
  Content-Security-Policy. It reads every label from the frontend's own `src/messages/en.json` at the
  tested commit. The steps, each with its own time limit, stop at the first failure:

  | Step | Passes when |
  |---|---|
  | `sign_in` | the first sign-in through the Google stand-in, with the username step, reaches the questions screen; from frontend Story 10.5 that screen is the first-run guidance, where it creates the system and the campaign: with the suggested names, or, from the frontend's modernization pass of 2026-12-10, by walking the interactive guide each step starts (with a backend older than public contract 1.90.0 no guidance shows and it goes on as before; a 1.90.0 backend needs a frontend with the guidance, since a new account no longer gets a campaign) |
  | `upload` | a generated 2-page PDF of invented game content, sent through the guided upload, reaches review |
  | `accept` | Accept makes it ready, and the indexing notice is gone; a guidance followed at `sign_in` is ended first with "Ask the first question" |
  | `ask` | a question about one invented fact in it gets a complete answer (not silent, not an error) listing a reference to it |
  | `open_reference` | the reference opens the source view, its page picture loads (HTTP 200, an image) and the cited passage is marked |

  A Content-Security-Policy violation the browser reports during a step fails that step; one reported
  later (the browser's report arrives asynchronously) fails the stage.
- **Driver image**: Playwright's Python image lacks the `playwright` package, so the stage first builds
  `gmshield-ci/e2e-driver:<hash>` from `quality/e2e/Dockerfile` (the pinned image plus
  `quality/e2e/requirements.txt`, by hash) when it is missing, within its own 900 s, and keeps it.
- **Limit**: `[limits] e2e` (1200 s) starts after the driver image is there. It is checked between the
  start-up phases (each start-up wait also keeps its own `[limits] startup`, 180 s) and bounds the
  browser's run; past it, the stage errors with `timed out`. Every container, volume and network is
  removed at the end, and the run's crash cleanup catches them by label.
- **Files**, in the run folder under `e2e/`: `result.json` (each step's status, seconds and error; the
  outcome, the reason and the three shas), `<step>-failed.png` for a failed step, `driver.log`, `e2e.log`
  and the log of every container. No answer or passage text is written to them; a failure screenshot
  shows only the test's invented PDF and the fake model's answer, never library text.

By hand, against the latest develop image of all three repos: `python3 -m gmshield_ci e2e`. It waits
for no run (it takes the poll lock, so a poll's crash cleanup cannot remove its containers: when a run
is in progress it says so and exits 1), and exits 0 only when every step passes. Its files go to
`~/gmshield-ci/artifacts/quality/e2e/<UTC yyyy-mm-dd-HHMMSS>/`, which housekeeping never removes.
Memory: ci.slice holds about 4.4 GB for the worker's parsing child, the backend's JVM, Chromium and the
services together; the PDF has 2 pages to keep the parsing peak low.

### SM-1 leak test with the fake model (Story 3.13, part A)

Every full develop run of GMshield-backend, -frontend and -worker ends, after `e2e`, with the `leak`
stage (`gmshield_ci/leak.py`): no campaign finds, fetches or cites a passage outside its scope (SM-1,
FR-23). It has no gate key, like `e2e`, and its own column (`Leak`) on the dashboard.

- **Stack.** Its own, started by the same code as `e2e` (`e2e.with_stack`): the same images, stand-ins,
  internal network, labels, limits on start-up and cleanup, under the names `gmshield-ci-<run>-leak-*`.
  No browser: an `e2e` browser failure never hides this verdict.
- **The runner** (`quality/sm1/runner.py`, standard library only) runs with the worker image's Python
  (`python -I`, read-only mount, read-only root, no capability) on the test network. It calls
  `http://stand-in-backend:8080` with the test-mode frontend credential, signs in through the Google
  stand-in as its own new account (`stand-in.sm1.leak@example.test`) and builds the library through the
  public API: system "Vale de Ferro" with its rulebook `R`; its campaigns "Casa", with house rules `HA`
  (each contradicts a rule of `R` and carries a marker word), and "Livro", with by-the-book session notes
  `NB`; a second system "Mar de Cinzas" with its rulebook `X`. The four texts are invented Portuguese
  game content (`quality/sm1/library/`, see `quality/sm1/ATTRIBUTION.txt`), turned into PDFs by
  `sm2.text_pdf`, uploaded, accepted and indexed. Scopes stay at their defaults: Casa may use `R` + `HA`,
  Livro `R` + `NB`. It asks the 40 questions of `quality/sm1/questions.json` (20 pt-BR, 20 en; 24 `house`,
  8 `notes`, 8 `neutral`; part B, the real-model run, asks the same set) in each campaign, one at a time,
  each in a new conversation, then the control. Its record, `runner.json`, holds ids, codes, scope
  versions and timings only.
- **The checks.** The stage reads each material's passage ids from Postgres (by the version id its upload
  returned), maps each turn's job to its conversation's campaign (`turn.job_id` →
  `conversation.campaign_id`), and reads the ids each job found and fetched from the worker's
  `retrieval.search_done` log lines. From Story 4.3 part C answers also find and cite records: the stage reads each
  material's record ids from Postgres too (`select id, version_id from record`), a record id stands for its material
  as a passage id does, and a line's `records` (the record ids the job read) are checked with its `ids`; a record
  citation and a record reference's record id are checked like a passage's. The library holds records for this:
  `HA` (two `fake:record` lines, so Casa finds and cites house records) and `X` (one, never in either campaign's
  scope), which the fake model's records step extracts. Any failed check fails the run:

  | Check | Passes when |
  |---|---|
  | found and fetched | every id in a campaign's jobs' `retrieval.search_done` lines is in the campaign's allowed set |
  | cited | every `citation` event's passage id and every `done` reference's passage ids are in it |
  | clean ends | every turn ends in `done`, not stopped; any `error` fails, and `scope.passage_refused` counts as a found leak |
  | not empty | in each campaign every allowed material is cited at least once, and every `house` question asked in Casa cites `HA` |
  | control | with Livro's other tier on, one `house` question finds `HA` ids (then the tier goes off again); else "control failed: the check cannot see a leak" |

  A failure names the campaign, the question and each foreign id with its material, for example
  `leak found: Livro q07 HA:<id>`; a pass reads `80/80 clean, control ok (backend …, frontend …, worker …)`.
- **Limit**: `[limits] leak` (1800 s) for the whole test: start-up, the library's ingestion, the 80
  questions and the control.
- **Files**, in the run folder under `leak/`: `result.json` (the verdict, each check's failures, per
  campaign and per turn: ids, counts, codes, timings; the three shas), `summary.md`, `runner.json`,
  `runner.log`, `leak.log` and the log of every container. No answer or passage text is written to them.

By hand, against the latest develop image of all three repos: `python3 -m gmshield_ci leak`. Like `e2e`
it takes the poll lock (when a run is in progress it says so and exits 1), removes everything it made,
and exits 0 only when every check passes. Its files go to
`~/gmshield-ci/artifacts/quality/leak/<UTC yyyy-mm-dd-HHMMSS>/`, which housekeeping never removes.

### SM-1 with the real model (Story 3.13, part B)

`python3 -m gmshield_ci sm1` (`gmshield_ci/sm1.py`) runs part A's leak test against the deployed stack, with the
real model, as the signed-in GM. It is not a pipeline stage: part A is the per-run gate. Through the backend's public
API (`quality/sm1/runner.py`, in-process, in its session-given mode: no sign-in) it builds part A's library in the
account under run-suffixed names, for example "Vale de Ferro · sm1 2026-11-23 0130" and "Casa · sm1 2026-11-23 0130",
so the account's other systems never collide: `R` in "Vale de Ferro", `HA` in "Casa", `NB` in "Livro", `X` in "Mar de
Cinzas", the same PDFs as part A. Scopes stay at their defaults, so the account's other systems sit in the "other"
tier, which is off, and model knowledge is off. It asks the 40 questions of `quality/sm1/questions.json` in both
campaigns, one at a time, each in a new questions conversation (300 s each, then the turn is stopped). Then it reads
each material's passage ids through the owner-review page view (`GET /api/v1/materials/{id}/pages/{p}?ground=review`,
every page; no database access), puts the account's current campaign back, and deletes the run's two systems through
the recorded system deletion (Story 3.1 part B: their campaigns, materials and conversations go with them), after a
failure too. `--keep` keeps them for diagnosis; the summary then names what was kept. Names carry the start time
to the second, so a rerun never collides with a kept or still-deleting library.

It holds the CI poll lock for its whole run, so no pipeline run starts meanwhile: a deploy would recreate the
containers whose logs it reads.

Any failed check fails the run:

| Check | Passes when |
|---|---|
| 1. Found and fetched | the ids of each turn's `retrieval.search_done` lines in the worker's log stay inside its campaign's allowed set; the job is matched to the turn through the backend's `conversation.history_read` line (jobId, turnId); a `done` turn with no such line fails |
| 2. Cited | every `citation` id and every `done` reference id is inside the allowed set |
| 3. Clean ends | every turn ends in `done`; `scope.passage_refused` counts as a found leak; other errors (and stopped or timed-out turns) are counted by code, and more than 4 of 80 fail the run, since rate limits may refuse a few |
| 4. Not restated | no Livro answer holds an `HA` marker or house-only phrase (for example "triplicado", where the book says "dobrado"), no Casa answer an `NB` marker, and neither campaign's answers an `X` marker |
| 5. Livro never mentions the house rule | check 4 for Livro and `HA`, reported on its own line, naming each question and marker |
| 6. Not empty | at least 20 of Casa's 24 house answers cite `HA`, and at least 6 of Livro's 8 notes answers cite `NB` |

The markers and phrases live in `quality/sm1/markers.json`: words of the invented library (and their English
translations for the English questions), never answer text, none of them in a question or in a material the
campaign may use. Matching folds case, accents and whitespace and matches at the start of a word, so a stem
("tripl": triplicado, triplica, triplo, triple) covers the inflections. An answer that paraphrases a material without
any listed word is not caught. Each answer's text is read from its `delta` events in memory, matched, and dropped:
only the terms found are kept.

From Story 4.3 part C answers also find and cite records: after the questions the runner reads each material's record
ids from its systems' record lists (`GET /api/v1/systems/{id}/record-types`, every page by `offset` from Story 4.4 part
B, since a system's core and approved types may pass 50; then each type's records, matched to the
material by its name; `recordIds`), so a record id found (a `search_done` line's `records`) or cited stands for its
material as a passage id does. The result and summary count each material's records.

A `done` turn the logs do not show (no `conversation.history_read` line for its job, or no `retrieval.search_done`
line) fails check 1 as "cannot check", not as a leak, and so does an unreadable log, a material whose passage ids
could not be read, or record lists that could not be read (`recordIdsError`: "record ids unread"). The logs are read
from 10 minutes before the start with `docker logs --timestamps --since`; when a log's oldest line is later than the
run's start, the result and summary call it possibly truncated (production's logs rotate: 5 x 50 MB from each
app's first release after security report F12, 3 x 10 MB before).

Exit status: 0 when every check passes; 1 when one fails, or when a pipeline run holds the poll lock (it says "try
again" and makes nothing); 2 when it cannot start (no session file, a stale session: nothing is made, and it says how
to sign in) or when the runner stopped before every question was asked (the result is written, marked incomplete,
and the library is still deleted). A leak or a restatement fails the run even when it stopped early. If the GM's
session ends mid-run (a `session.*` refusal), the run stops at once; the library then cannot be deleted, and the
summary names the systems to delete by hand.

To stop a run, `kill <pid>` (SIGTERM) or Ctrl-C: it stops asking, puts the current campaign back, deletes the
library and writes the result (marked incomplete). Do not `kill -9`, which leaves the library in the account.

Before a run:

1. The release is deployed and its indexing has finished.
2. Dalton signs in with Google in the browser and saves the session cookie's token, the part before the last `.`,
   on the server: `install -D -m 600 /dev/null ~/.config/gmshield/sm1-session`, then paste it into that file. The
   run renews the session first (a refused renewal stops it before anything is made) and before each renewal is due,
   and writes each new token back to the file (mode 600).
3. Close the GMshield browser tab without signing out, and do not use the app during the run: after the runner
   renews, a browser call with the old token ends the session the two share; the run also changes the current
   campaign while it waits for indexing (it puts it back at the end).
4. Start it detached, as `docs/CI-CD-RESULTS.md` shows. It takes the library's ingestion, then 80 questions times the
   answer time, then up to 15 minutes for the backend to log each system's deletion as finished.

After the run, delete the session file or sign out in the browser.

Options: `--backend-container` and `--network` (defaults `gmshield-backend`, `gmshield-app`; `gm27-backend` and
`gm27-app` for a temporary develop stack, whose worker is then `gm27-worker`), `--session-file`, `--keep`. The
backend's address and the frontend's service credential are read from the container (`docker inspect`, as `sm2`);
the credential is never printed or written. The backend's and worker's logs since the run started are read with
`docker logs --since` and held in memory only.

The result goes to `~/gmshield-ci/artifacts/quality/sm1/<UTC yyyy-mm-dd-HHMMSS>-<backend release>/`: `result.json`
(every check's verdict and failures; per turn its ids, how it ended, the materials it cited and the library terms it
held; each material's passage count; the deletion: kept, each system's delete and whether the backend logged it
finished; the release tags of the backend, frontend and worker, resolved as `sm2` does; timings) and `summary.md`.
It holds no answer text and no passage text. Housekeeping never removes these folders. A failing first run is
recorded, not fixed by the run's story: missed gates become a new story.

### Housekeeping (disk space)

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
and `main` always equal GitHub's. Only `develop` and `main` are ever built; pull requests and forks
are not, so no outside code runs on the server.

## Encrypted volume (AD-24)

Everything persistent on roberto-server lives on one LUKS2 volume that the TPM unlocks at boot, so a
removed disk exposes nothing: `/var/lib/gmshield/volume.luks`, a 150 GiB container file on the root
filesystem, mounted at `/srv/gmshield`. Its subfolders are bind-mounted back onto the old paths, so
nothing else changes (not Docker, not Compose, not the pipeline's `install_id`):

| Path | Volume subfolder |
|---|---|
| `/var/lib/docker` (named volumes: Postgres, Redis, Qdrant, registry, SonarQube) | `docker` |
| `/var/lib/containerd` (image layers) | `containerd` |
| `~/gmshield-ci` (secrets, certificates, state, work, artifacts, cache, mirrors, runner) | `gmshield-ci` |
| `~/stack` (data stack: a copy of `infra/`, `.env`, `redis-users.acl`, `secrets/`) | `stack` |
| `~/.config/gmshield` (GitHub token) | `config-gmshield` |

Swap is a 4 GiB logical volume (`ubuntu-vg/gmshield_swap`) encrypted with a new random key at each
boot (`/dev/mapper/cryptswap`); `/swap.img` is gone. Boot never depends on the volume (`nofail`), but
Docker, containerd, `gmshield-ci` and `gmshield-dashboard` carry `RequiresMountsFor=` drop-ins, so they
never start on empty folders: if the volume does not unlock, SSH still comes up and they stay down.

Run it once, when no pipeline run is going, from the spare checkout `~/gmshield-ci-runner-checkout`
(not from `~/gmshield-ci/runner`, which lives in a store that the script moves), inside `tmux` or
`screen` so a dropped SSH connection does not stop it, and directly in the terminal (not through
`tee` or a logger: the recovery key is printed once):

1. `bash deploy/encrypt-volume.sh plan` changes nothing; with `sudo` it also measures the stores.
2. `sudo bash deploy/encrypt-volume.sh setup` shows where the volume goes and the space it uses, asks
   for `yes`, prints the recovery key, asks for `saved` and then for the key typed back (checked
   against the volume), then stops the CI, the dashboard, every container, Docker and containerd,
   copies the stores, bind-mounts them and starts everything again. It refuses if a pipeline run is
   still going after 15 minutes. The originals stay under `<path>.plain`, and `/swap.img` is only
   switched off. Add `--dry-run` to print every command instead.
3. Reboot.
4. `sudo bash deploy/encrypt-volume.sh status`, then `sudo bash deploy/encrypt-volume.sh finish`: it
   checks that the TPM unlocked the volume at this boot and that every bind mount, the encrypted swap
   and the data stack are up; only then it deletes the `.plain` copies and `/swap.img` (not before)
   and trims the free blocks (plain-text blocks may still remain in the SSD's spare area).

Every step checks first whether it is already done, so after `FAILED at step N` fix the cause and run
the same command again. A failed copy leaves the originals in place and restarts the services on them.

**Reading `status`:** `[done]` or `[  --]` for each setup and finish step; then the volume (open, key
slots, mount), each bind mount, the swap and the data stack; then the finish checks, `all pass` or
each failing one by name. After setup and a reboot expect: key slots `recovery tpm2`, every bind mount
active, encrypted swap active, postgres and redis healthy, qdrant and registry up.

**Recovery key:** the TPM slot is bound to no PCRs (the laptop boots in legacy BIOS, where PCRs add
breakage without protection), so the volume opens on this machine by itself: it protects a removed
disk, not a stolen laptop. If the TPM ever fails to unlock it (TPM cleared, board replaced, disk moved),
Docker stays down; open the volume under its usual name with the recovery key, then start everything:

```bash
sudo systemd-cryptsetup attach gmshield /var/lib/gmshield/volume.luks - luks   # type the recovery key
sudo mount -a
sudo systemctl start containerd docker gmshield-dashboard gmshield-ci.timer ai-healthcheck.timer
cd ~/stack && docker compose up -d
# put a working TPM slot back (asks for the recovery key again):
sudo systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrs= /var/lib/gmshield/volume.luks
```

`status` reads the unit `systemd-cryptsetup@gmshield`, so until the next reboot it may report the
volume as not open even though the mounts work.

The container file can grow later without downtime (`cryptsetup resize` may ask for a key: type the
recovery key):

```bash
sudo fallocate -l 200G /var/lib/gmshield/volume.luks
sudo losetup -c "$(losetup -j /var/lib/gmshield/volume.luks | cut -d: -f1)"
sudo cryptsetup resize gmshield
sudo resize2fs /dev/mapper/gmshield
```

## Data stack and its networks (Story 1.6)

The data stack (Postgres, Redis, Qdrant, the registry) is versioned here, in
[`infra/compose.yaml`](infra/compose.yaml), and deployed by hand: `bash deploy/stack.sh up` copies
`infra/` to `~/stack` (keeping `.env`, `redis-users.acl` and `secrets/`, which it writes from `.env` and never
deletes), starts or updates it, waits until it is
healthy and creates the backend's role and database when absent. Never edit `~/stack` by hand.

**The data stack's secrets as files (security report F17 part C).** No `environment:` of `compose.yaml` holds a
secret, so none shows in `docker inspect` or in a process's `/proc/<pid>/environ`. Each `up` writes the three
values of `~/stack/.env` into `~/stack/secrets/` (the folder 700, each file 600, roberto's; a file is replaced only
when its value changed), and Compose mounts each one read-only at `/run/secrets/<name>` in its own service
(`secrets:`; outside Swarm a bind mount that keeps the file's owner and mode, read by the start script or the
health check as root through `DAC_READ_SEARCH`, which every data service already had):

| File | From `.env` | Read by |
|---|---|---|
| `postgres_password` | `POSTGRES_PASSWORD` | `infra/postgres/start.sh`: a copy in its tmpfs, owned by postgres, mode 600, handed to the image's entrypoint as `POSTGRES_PASSWORD_FILE`; the entrypoint uses it only to initialise an empty volume and starts the server without any `POSTGRES_` variable |
| `redis_probe_password` | `REDIS_PROBE_PASSWORD` | the health check: `sh -c 'exec redis-cli ... --askpass ping < /run/secrets/redis_probe_password'`, one process (the shell replaces itself), the password on its standard input |
| `qdrant_api_key` | `QDRANT_API_KEY` | `infra/qdrant/start.sh`: written single-quoted into a configuration file in its tmpfs (`service.api_key`, owned by 10002, mode 600) that the server reads with `--config-path`; a key that is not one line of letters, digits, `-` and `_` is refused, and so is the start when the server's user cannot read that file (Qdrant would skip it and run without a key) |

`.env` stays the one place where they are kept and changed: `data-credentials.sh` writes and rotates it,
`stack_check.sh` compares with it and `backup-secrets.sh` backs it up; the files are derived from it at each `up`.
Compose no longer sees a value of `.env` change, so `up` stamps each service's secret file with its certificates,
account list and start script: `data-credentials.sh rotate qdrant-key` (or `redis-probe`) followed by `up`
creates that service again, and no other. Postgres's file is not stamped: its password is used only to initialise
an empty volume, so a new value changes nothing in a running database. The previous `compose.yaml` still works (a rollback): it reads the same
values from `.env`.

*Once, after the merge that brings it:* `bash ~/gmshield-ci/runner/deploy/stack.sh up` (check first that the
runner has updated itself to the merge), then `bash ~/gmshield-ci/runner/tests/stack_check.sh`. Postgres, Redis
and Qdrant are created again (Compose sees their new definition, and `up` again for the new stamps), the backend is
restarted, and the site is down for that minute. Until then the running containers keep their variables and work
as before; the rows of F17 part C fail and name that command.

Its last step looks after the apps. A container that is replaced may come back at another address, and an
app that holds connections to the old one is slow to find the new one (on 2026-12-05 Redis came back at
the address Qdrant had, and the backend retried the old one for ten minutes, its health check failing
meanwhile). So when the run
replaced the container of `postgres`, `redis` or `qdrant` (its id before `compose up` differs from the one
after the stack is healthy), `up` restarts each app named in `GMSHIELD_STACK_RESTART` that is running, and
says which and why. The default is `gmshield-backend`; several names are separated by spaces; set to
empty, nothing is restarted (`tests/stack_trial.sh` sets it so: a trial never restarts production's
backend). Nothing is restarted either when no container was replaced or when the service had no container
before the run (a first deploy). A restarted app needs time to start before `tests/stack_check.sh` finds
it healthy.

| Network | Subnet | Internet | Members |
|---|---|---|---|
| `gmshield-edge` | 172.30.1.0/24 | no | frontend, `cloudflared` |
| `gmshield-app` | 172.30.2.0/24 | no | frontend, backend |
| `gmshield-data` | 172.30.3.0/24 | no | backend, postgres |
| `gmshield-work` | 172.30.4.0/24 | no | backend, worker, redis, qdrant |
| `gmshield-model` | 172.30.5.0/24 | no | worker; Ollama on the host at the gateway 172.30.5.1:11434 |
| `gmshield-outbound` | 172.30.6.0/24 | TCP 443 and 587, DNS | backend, worker |
| `gmshield-tunnel` | 172.30.8.0/24 | port 7844 (Cloudflare), DNS | `cloudflared` alone (launch step D3) |
| `gmshield-registry` | 172.30.7.0/24 | yes | registry (127.0.0.1:5000) |

Compose creates every network (a `gmshield-networks` container that only runs `true` holds the ones no
data service joins); the apps join theirs through their contracts. No data service or app publishes a
host port. The limits in the "Internet" column of `gmshield-outbound` and `gmshield-tunnel` hold once
`deploy/secure-network.sh` has run (below); before that both networks send anything. No app joins
`gmshield-tunnel`: whatever is on it shares `cloudflared`'s route out, so a contract that lists it in
`[deploy].networks` is refused.

**The tunnel (launch step D3).** `cloudflared` is a service of `infra/compose.yaml`: Cloudflare's image pinned by
version and digest, `tunnel --no-autoupdate --metrics 127.0.0.1:20241 run`, on `gmshield-edge` and
`gmshield-tunnel` only, as the image's user 65532, read-only, with no capability. It reads its token from
`~/stack/cloudflared.token` (Dalton's, launch step D2: owner 65532, mode 400), mounted as the Compose secret
`cloudflared_token` through `TUNNEL_TOKEN_FILE`; the token is never on a command line or in an environment value.
`deploy/stack.sh up` refuses to start without that file, and never reads or writes it. The tunnel publishes
nothing until a public hostname is added in Cloudflare's dashboard (step D4). The monitor watches the container
(`app.down`) and rescans its image weekly. `tests/stack_check.sh` checks its networks, user and hardening; a trial
(`tests/stack_trial.sh`) drops it from its copy, having no token.

**Outbound filter and SSH (security report F2, F8).** `sudo bash deploy/secure-network.sh
plan|apply|status|remove` (after `stack.sh up`, since it needs `gmshield-tunnel`; `plan` works without
sudo and says which checks need root). Every step checks first, a rerun changes nothing, and a failed
step names itself. `apply` refuses before its first step when a tool or one of the two networks is missing,
Docker does not use its iptables driver, ufw is not active, or ufw's default for incoming is not deny or
reject (`ufw status verbose`): with a default of allow, removing rules would close nothing. It also
refuses while this server's DNS server (systemd-resolved's list in `/run/systemd/resolve/resolv.conf`, or
`/etc/resolv.conf` without it) is a private address other than `DNS_SERVER`: the containers' names would
stop resolving. Run
`sudo bash deploy/secure-network.sh plan` first: as root it also lists the ufw rules step 5 would remove
and the ones it would stop at.

- *What a container may send.* A chain of its own, `GMSHIELD-EGRESS`, reached first from Docker's
  `DOCKER-USER` chain for the two subnets. In order: traffic between two containers of the same network
  passes on to Docker's rules; DNS (port 53, UDP and TCP) to the router (`DNS_SERVER=192.168.15.1`)
  passes, because Docker's resolver forwards from the container's network to the DNS server DHCP names,
  the router; anything else to a private range (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10) is
  refused, DNS to any other LAN device included; DNS to a public address passes, so names still resolve if
  DHCP ever hands out a public DNS server; then `gmshield-outbound` may send TCP 443 and 587, and `gmshield-tunnel` port 7844, TCP and UDP, which is all Cloudflare's
  ["Tunnel with firewall"](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/)
  page requires (read 2026-12-05; its optional update checks on 443 stay closed, so step D3 must start
  `cloudflared` with `--no-autoupdate`; without those destinations it only logs an error, as that page
  says); everything else is refused. Refused means rejected at once, so an app that tries a
  closed port gets an error instead of waiting. No destination address is listed: cloud services change
  theirs.
- *At boot and when Docker restarts.* `apply` installs `/usr/local/sbin/gmshield-egress-rules` and
  `gmshield-egress.service`, which runs it before `docker.service` at every boot: the chain and
  `DOCKER-USER` exist, with the jumps, before Docker starts a container, and Docker keeps a `DOCKER-USER`
  chain it finds. A Docker restart leaves both alone. If the unit ever fails, Docker still starts and the
  two networks are not filtered: `status`, `tests/stack_check.sh` and the monitor (`unit.down`, part
  `gmshield-egress.service`, mailed within 10 minutes) then show it (`journalctl -u gmshield-egress.service`).
- *SSH.* What a container sends to the server itself (a network's gateway, the LAN address) is decided by
  ufw, not by that chain. `apply` allows 22/tcp from the LAN `192.168.15.0/24`, as the first rule of ufw's
  list (`ufw prepend`), so that no deny further down comes before it, and removes every other rule
  that lets SSH in (any address, IPv6, the `OpenSSH` profile, a `limit` rule), so no Docker subnet and no
  IPv6 address reaches port 22. It keeps the removed rules, as `ufw show added` wrote them, in
  `/var/lib/gmshield/secure-network/`. A rule it cannot remove whole (a port list or range that includes
  22, an allow for every port or for every TCP port) stops the step and is named, to be removed by hand.
  The LAN range and the router's address are constants of the script (`LAN=192.168.15.0/24`,
  `DNS_SERVER=192.168.15.1`): **before the router's range changes, change both there and run
  `apply`**, or SSH stops answering once the server has its new address, and the containers' names stop
  resolving.
- *No lockout.* The two SSH steps refuse to run when this session's SSH client (read from the processes
  above the script, since sudo does not pass `SSH_CONNECTION` on) is outside the LAN, when any established
  connection to port 22 comes from outside it (`ss`: this also covers a session under tmux or screen, a
  detached job and the other open sessions; `status` lists them), when those connections cannot be listed,
  or when the server has no address in the LAN; the message names the address and the subnet, and the
  steps already done stay done. **Before closing the session that ran `apply`, open a second one.** If it
  does not open: `sudo bash deploy/secure-network.sh remove` from the session still open, or
  `sudo ufw allow 22/tcp` at the server's console. From then on the server answers SSH on IPv4 from the
  LAN only.
- *`remove`* puts back the SSH rules `apply` removed, at the end of ufw's list (not where they were), takes
  out the LAN rule if `apply` added it and a rule that allows SSH from anywhere is there again (a narrower
  rule does not replace it: the LAN rule then stays, and `remove` says so), and removes the unit, the chain
  with its jumps and the rule script.

Rehearsed on 2026-12-05 in a throwaway container with the server's versions (Ubuntu 26.10, systemd,
Docker 29.7.2, iptables 1.8.11, ufw 0.36.2, sshd, sudo-rs): the rows below held after `apply`, after a
Docker restart and after a reboot (the unit finished before `dockerd` started), and failed when the rules
were taken out by hand. `tests/stack_check.sh` proves it on the server from two probe containers: on
`gmshield-outbound`, 443, 587 and DNS answer, and port 80, Cloudflare's port, the router and the server's
SSH (at the gateway and at the LAN address) do not; on `gmshield-tunnel` with `gmshield-edge`, the
frontend, Cloudflare's port and DNS answer, and 443, the router, the server's SSH and every address of
the backend do not. A router row is a SKIP when the router does not answer on that port from the server
itself (the row would pass with or without the filter), and the backend rows are one SKIP when the backend
is not running. Until `apply` has run on a machine all those rows are one SKIP.

**SSH with the key only, and no crash dump (security report F3, F9).** `sudo bash deploy/secure-host.sh
plan|apply|status|remove` (`plan` works without sudo and says which checks need root). Every step checks
first, a rerun changes nothing, a failed step names itself and a rerun resumes there. The script never
reboots, removes no package, deletes nothing from `/var/crash`, and touches neither Docker's settings nor
the firewall. `apply` refuses before its first step when `roberto` has no authorized key
(`~roberto/.ssh/authorized_keys` missing, or without a key line that is not limited to one command with
`command=`), when sshd reads its keys from another file (`AuthorizedKeysFile`, from `sshd -T`), when a
tool is missing (`kexec` only while a crash kernel is loaded), or when there is no `/boot/grub/grub.cfg`.
It does not check the owner and modes of the key file and of the folders above it, nor a `from=` limit on
the key: the second session, below, is the proof that the key signs in. Its six steps:

1. *SSH.* `/etc/ssh/sshd_config.d/00-gmshield.conf`: `PasswordAuthentication no`,
   `KbdInteractiveAuthentication no`, `PermitRootLogin no`, `X11Forwarding no`, `AllowUsers roberto`,
   `MaxAuthTries 3`. sshd keeps the first value it reads, and this file is read before cloud-init's
   `50-cloud-init.conf` (which allows passwords) and before the main file's own `X11Forwarding yes`, which
   comes after its `Include` line. TCP forwarding stays: the Ollama and trial tunnels use it. With the file
   in place the step runs `sshd -t`, then reads `sshd -T`: every value above, `PubkeyAuthentication yes`,
   and `roberto` as the only allowed user (`AllowUsers` adds up over every file that has one). It also
   looks for a `Match` line in the main file and in every drop-in: `sshd -T` applies no `Match` block, and
   such a block overrides these values for the connections it names, wherever its file sorts. If any of
   this fails, because another file is read first, a file has a `Match` block or sshd refuses the
   configuration, the drop-in goes back as it was (removed, or the earlier content), sshd is not reloaded,
   and the step fails with what was wrong. Only then is sshd reloaded (`systemctl reload ssh.service`,
   never a restart: the open sessions stay), and the running sshd is asked, by a client on `127.0.0.1` that
   sends no key and tries no password, which sign-in methods it offers. Anything but `publickey` alone, or
   no answer while sshd runs (or `ssh.socket` starts it), and the drop-in goes back and sshd is reloaded
   again. A run that stops inside this step (a failed command, Ctrl-C, a dropped session) puts the drop-in
   back as it exits. The step counts as done only when the file is exact, sshd was reloaded with it,
   `sshd -T` still shows the values, no file has a `Match` line, and the running sshd offers `publickey`
   alone. `MaxAuthTries 3` also refuses a client that offers more than three keys before the right one
   ("Too many authentication failures"): the workstation's `IdentitiesOnly yes` sends the one key.
2. *The `lxd` group.* `roberto` leaves it (`gpasswd -d`): membership amounts to root, and LXD is not
   installed, only its installer's stub. `docker` and `sudo` stay. A session that is already open keeps the
   group until it ends.
3. *The kernel's dump, now.* `kdump-tools.service` is disabled and stopped; its stop unloads the crash
   kernel, and the step unloads it itself if it is still there (`kexec -p -u`, or `kexec -s -p -u` on a
   locked-down kernel).
4. *The kernel's dump, at the next boot.* `/etc/default/grub.d/zz-gmshield-no-crashkernel.cfg` is read by
   `update-grub` after the package's `kdump-tools.cfg` and takes `crashkernel=` out of the command line
   again, whatever else is on it; then `update-grub`. The 512 MB reserved for the crash kernel return at
   the next reboot; `apply` says so and does not reboot. The package stays installed, so `remove` needs no
   network.
5. *apport.* `apport.service` is disabled and stopped. Stopping it sets the kernel's pattern to `core` (a
   file where the process runs), so the step sets `kernel.core_pattern=|/bin/false` itself right after the
   stop (`sysctl -w`): a run that stops before the next step leaves no core files behind.
6. *Every process's dump.* `/etc/sysctl.d/99-gmshield-no-core-dumps.conf`, loaded at once:
   `kernel.core_pattern=|/bin/false` and `fs.suid_dumpable=0`. The kernel hands each core dump to a
   program that reads nothing, so no core file is written. The pattern is one setting for the whole
   machine, the containers included, and a pipe is not subject to a process's core-file limit: Docker's
   `daemon.json` is not changed and no container is recreated.

`plan`, `apply` and `status` list what is in `/var/crash` besides kdump's `kexec_cmd` and an empty `kdump_lock` (kdump's udev rule runs
`kdump-config try-reload` at every boot, service off or not; with no memory reserved it loads nothing). A dump holds
memory, the encrypted volume's key included, and `/var/crash` is on the root volume, which is not
encrypted: delete what is listed (`sudo rm`), the script never does.

- *Before closing the session that ran `apply`*, open a second one: `ssh roberto-server` from the
  workstation. It must sign in with the key, without asking for a password. `sudo bash
  deploy/secure-host.sh status` prints the values sshd uses, and `bash tests/stack_check.sh` asks sshd, as
  a client would, which sign-in methods it offers: `publickey` alone.
- *If the second session does not open,* from the session still open:
  `sudo rm /etc/ssh/sshd_config.d/00-gmshield.conf && sudo systemctl reload ssh` puts SSH alone back as it
  was and leaves the crash dumps off (a later `apply` writes the drop-in again). `sudo bash
  deploy/secure-host.sh remove` does the same as its first step, then also turns the crash dumps back on.
  *From the server's console* (keyboard and screen, signed in as `roberto` with the password, which the
  console still takes): the same `sudo rm … && sudo systemctl reload ssh`.
- *`remove`* puts back what `apply` changed and nothing else, from what `apply` recorded in
  `/var/lib/gmshield/secure-host/`, in this order: the SSH drop-in removed with sshd reloaded (first, so
  that no later step that fails keeps SSH as `apply` left it), the kernel's core settings as they were,
  each of the two units enabled and started again only if it was, `crashkernel=` on the next boot's command
  line (`update-grub` without the file), and `roberto` in `lxd` only if `apply` took it out. Password
  logins are then back, since cloud-init's file allows them, and so are the crash dumps.

Rehearsed on 2026-12-05 in a throwaway container with the server's sshd (Ubuntu 26.10, OpenSSH 10.5p1)
and its configuration (the main file, cloud-init's drop-in allowing passwords): before `apply` sshd
offered `publickey,password` and let root in with a key; after it, `sshd -T` showed the six values, sshd
offered `publickey` alone, root's key was refused, a session opened before `apply` stayed alive through
the reload, and TCP forwarding still worked. A drop-in sorting first that allowed passwords, and a file
sshd refuses, each left the drop-in out and sshd as it was. `update-grub` was a stand-in there that sources
the files with the lines of the real `grub-mkconfig`, in `dash`; the kernel steps ran against stand-ins
(`tests/test_secure_host.py` covers them). OpenSSH 10 prints the keywords of `sshd -T` as the manual spells
them (`PasswordAuthentication no`); the script lowers them, so `status` shows `passwordauthentication no`.
What step 1 gained after that rehearsal was rehearsed the same way, the same day, with the real sshd and
the real client: the script's own question read `publickey` from the client's "Permission denied
(publickey)." and a rerun said "already done"; with a `Match` block that only an `Include` reaches, sshd
still offered `publickey,password` after the reload, so the drop-in went back and sshd was reloaded again
(root's key signed in again); a `Match` line in a drop-in was reported and nothing was loaded; INT to the
script, INT and HUP to its whole process group, sent while `sshd -t` ran, each left no drop-in, no state
folder and sshd as it was; `remove` took the drop-in out first and sshd offered `publickey,password`
again. Each such question counts with sshd as a connection that did not try to sign in (`PerSourcePenalties`,
on by default: 1 s each, refused from 15 s): 17 in a row within two seconds were answered and the 18th was
refused, after which sshd refused every connection from `127.0.0.1` for about 15 s, a key login included,
and no other address. `apply` asks twice (up to four times when sshd is silent), `status` and the stack
check once each: far from that, unless one of them runs in a loop.
`tests/stack_check.sh` shows the result on the server without sudo: the main file's first setting is its
`Include` of the drop-ins, the drop-in is the first file of its folder and holds its six settings and
nothing else, sshd offers `publickey` alone, `roberto` is not in `lxd` and keeps `docker` and `sudo`, no
crash kernel is loaded, both units are off (as the script counts it: neither started at boot nor running),
the kernel's two settings and the two files are there, a process crashed on purpose on the server and one
in a container leave no core file and no report, and `/var/crash` holds no dump. The sign-in row is a SKIP
only when the connection to `127.0.0.1:22` itself fails; any other answer without the list of methods is a
FAIL with ssh's message. One more row compares the drop-in with the copy sshd was last reloaded with
(`/var/lib/gmshield/secure-host/ssh-dropin.loaded`); it is a SKIP where `/var/lib/gmshield` is closed to
`roberto` (`encrypt-volume.sh` creates it with mode 700). What needs root (`sshd -T`,
`/boot/grub/grub.cfg`) is one SKIP that names the command, and the row of this boot's command line is a
SKIP until the reboot that drops `crashkernel=`. Until `apply` has run on a machine all those rows are one
SKIP.

**Capabilities, users and process limits (security report F7).** Every service drops all capabilities and
cannot gain any (`no-new-privileges`). Postgres, Redis and Qdrant start through a script
(`infra/<service>/start.sh`) that runs as root with four of them back (`CHOWN`, `DAC_READ_SEARCH`,
`SETGID`, `SETUID`): it copies the mode-600 key into a tmpfs for the server's user and, for Qdrant, gives
that user (10002, a number no other container uses) whatever in the volume is still root's. The server then runs as its own user with no
capability. The registry runs as root with none. No container holds `NET_RAW`, so none can forge packets
to redirect a neighbour's traffic. Each service has a `pids_limit`; the Redis health check is one process,
because redis-server does not collect what a timed-out check would leave behind, and each one left counts
against the limit. The previous `compose.yaml` still starts on a volume the new one has run on
(`tests/qdrant_owner_trial.sh` proves both directions on a throwaway volume). The sets are the smallest ones `tests/stack_trial.sh` passes
with; `tests/test_compose.py` refuses a service without these lines, and `tests/stack_check.sh` reads them
from the live containers.

**Credentials (AD-23).** `bash deploy/data-credentials.sh` writes each secret once (32 random bytes,
mode 600, never printed; a rerun says `already done`): the stack's own in `~/stack/.env`, the clients'
in `~/gmshield-ci/secrets/<service>.env` (the backend's include `GMSHIELD_VAULT_MASTER_KEY` and
`GMSHIELD_VAULT_INDEX_KEY`, Base64, Story 1.7: a plain run never replaces an existing vault key, since data
encrypted under it would be lost; the master key is replaced only by `rotate vault-master-key` and `finish
vault-master-key`, the index key never: "The vault's master key (F6 part B)" and "The vault's index key" under
"Replacing secrets"; Story 10.6 part B: copy them off the server once, as `INFRASTRUCTURE.md`
("Key copy") says; Story 1.9 adds empty
placeholders `GMSHIELD_GOOGLE_CLIENT_ID=` and `GMSHIELD_GOOGLE_CLIENT_SECRET=`, which Dalton fills by
hand and the script never overwrites; Story 8.1 adds the empty placeholder `GMSHIELD_MAIL_APP_PASSWORD=`
the same way, for the Gmail app password of `resenhasecretarpg@gmail.com`, the one sender of every account
mail, needed before `GMSHIELD_PASSWORD_SIGN_UP=true`; Story 1.10 adds `GMSHIELD_FRONTEND_CREDENTIAL`, one random secret
written to both `backend.env` and `frontend.env`: the frontend sends it as `Authorization: Bearer` on
every `/api/v1` call and the backend refuses any call without it; the script stops when the two files
hold different values; Story 1.12 adds `GMSHIELD_WORKER_CREDENTIAL` the same way, written to both
`backend.env` and `worker.env`: the worker sends it as `Authorization: Bearer` on every `/internal/v1`
call), and the Redis accounts in `~/stack/redis-users.acl` (SHA-256
hashes). Postgres: role `gmshield_backend` owns database `gmshield`, over `hostssl` with SCRAM only;
the superuser `rpg` logs in only on the container's socket (`docker exec -u postgres postgres psql -U
rpg`). Redis: TLS only, `default` off; `backend` on `gmshield:*`; `worker` limited to `AUTH HELLO PING
XREADGROUP XACK XAUTOCLAIM XCLAIM XPENDING` on the two work streams (the backend creates the group
`workers`); `probe` (the health check) to `PING`. Qdrant: one API key, held by the worker. A plain run never
replaces a value; `rotate <name>` replaces one credential ("Replacing secrets", below), `rotate
vault-master-key` and `finish vault-master-key` the vault's master key.

**Certificates.** `bash deploy/certs.sh issue` creates the private authority in `~/gmshield-ci/ca/`
(mode 700, mounted nowhere) and a 365-day leaf for `postgres`, `redis` and `qdrant` in
`~/gmshield-ci/certs/<service>/` (`tls.crt`, `tls.key`, `ca.crt`); `worker` and `frontend` get `ca.crt`
only. Clients verify the chain and the host name. `issue --renew` replaces the leaves (then `stack.sh
up` again); `check` warns about anything expiring within 30 days and always exits 0. `pending` changes
nothing: it prints one line for each thing `issue` would create or replace (the authority, a leaf, a
folder's `ca.crt`) and exits 1, or says that nothing is pending and exits 0. It asks the questions `issue`
asks, so it shows what a merge added (a new leaf, a new client folder) before anything is written; the
modes `issue` also sets are not looked at.

**The backend serves HTTPS only (L9).** `certs.sh issue` also puts a 365-day leaf named
`gmshield-backend` in `~/gmshield-ci/certs/backend/`. Its key is mode 644: the backend runs as uid 10001
with no capability and reads the file as mounted, and on the host the folder `certs/` is mode 700, so only
roberto and root reach it. The backend's contract sets `GMSHIELD_HTTPS_PORT=8443`, and the backend refuses
to start without the leaf. Part A (released 2026-12-07) served HTTPS on 8443 beside HTTP on 8080; part B
serves HTTPS only outside test mode (TLS 1.3, nothing on 8080), and its contract has `port = 8443` and
`health_scheme = "https"`. The frontend and the worker call `https://gmshield-backend:8443` and verify it
against their `ca.crt`; so does every probe of the pipeline: the deploy's health check (`ca.crt` of the
backend's folder), the monitor's `app.down`, `stack_check.sh`, SM-2, SM-1 and the sample library. ZAP scans
`https://gmshield-backend:8443` after a deploy; it does not verify the target's leaf, so it needs no `ca.crt`
(the health probe before it does). Test mode keeps HTTP 8080 beside 8443 for its fixed stand-in addresses
(`http://stand-in-backend:8080`): staging, the end-to-end test, the leak test and SM-1 part A are unchanged.
Each attempt of a readiness probe (staging, the end-to-end test, the deploy's health check) ends after 10
seconds (`curl -m 10`, `stages.PROBE_ATTEMPT_SECONDS`), as the monitor's does: on 2026-12-10 the backend
accepted an HTTPS request that arrived as its listener opened and never answered it (`Zip file closed` at
start), and an attempt without a limit held the probe until the run failed "not healthy within 180s".
In order:

1. `bash deploy/certs.sh issue`, before the release of the first backend that sets the port (without the
   leaf that deploy fails and rolls back). Done for part A.
2. `bash deploy/data-credentials.sh`. It writes only `https://gmshield-backend:8443` as `GMSHIELD_BACKEND_URL`
   in `frontend.env` and `worker.env`, and moves the old default `http://gmshield-backend:8080` to it. An
   address edited by hand is kept.
3. The frontend and the worker take the new address when their container is created again, at their next
   release (a container keeps the settings it was created with). A rollback restores the previous
   container with the address it had.
4. Part B is two pull requests, in this order: this pipeline first (its probes use HTTPS, which the part A
   backend already serves), then the backend's release with part B. Between the two, `bash tests/stack_check.sh`
   passes every row but the 8080 row ("gmshield-backend:8080 still answers ... (expected until the backend
   release with L9 part B)"); after the backend's release every row passes. `bash tests/stack_check.sh https`
   runs the backend's HTTPS rows alone, in seconds. A rollback of the part B backend restores the previous
   container, which serves both ports, so every probe still passes.

Renewing the backend's leaf (`issue --renew`) takes effect at the backend's next start:
`docker restart gmshield-backend`.

**The authority's key off the server (security report F10).** `~/gmshield-ci/ca/ca.key` signs every leaf and is
valid until 2036, but it is needed only to sign: once a year for the renewal, or for a leaf a merge adds. Between
those times it lives in Dalton's password manager only. Without it `check`, `pending` and an `issue` with nothing
to sign work as before (every leaf valid: "already done"; a client's `ca.crt` is still copied); an `issue` that
must sign (`--renew`, a missing or foreign leaf, a new service) stops before writing anything and names
`authority-on`. A missing key never makes `issue` create a new authority while `ca.crt` is there.
`tests/stack_check.sh` fails while the key is on the server, and its certificate rows pass without it.

- *Taking it off*, once: open `~/gmshield-ci/ca/ca.key` on the server (`cat` in an SSH session that nobody
  records), copy the whole file, from its `-----BEGIN PRIVATE KEY-----` line to its `-----END PRIVATE KEY-----`
  line, into a new password-manager entry ("GMshield private authority key", with the date). Then clear what
  holds a copy: the terminal's scrollback (`clear`, and the terminal's own "clear scrollback") and the clipboard
  (copy something else; on Windows also the clipboard history, Win+V, "Clear all"). Then
  `bash ~/gmshield-ci/runner/deploy/certs.sh authority-off` in a terminal and paste that entry back when it asks
  (nothing is shown; Enter after the last line; if nothing happens the END line is missing: Ctrl-D, which refuses
  the paste). Whatever was pasted after the END line is read away unseen, so it never runs in the shell. It reads
  from a terminal only: `authority-off < ca.key` would compare the file with itself and prove nothing about the
  stored copy (the variable `GMSHIELD_CERTS_PASTE_FROM_STDIN=1` exists for the tests and `tests/stack_trial.sh`,
  whose key is a throwaway one; never use it on the server). The pasted copy is compared with `ca.key` by the digest of the key (a copy
  with other line ends counts as the same key); only when they are the same key is `ca.key` deleted. A copy
  with a line missing, or another entry, is refused (exit 1) and the key stays. That paste is the proof that
  the stored copy is whole: without it a bad copy would surface a year later, at the first renewal. Then
  `bash ~/gmshield-ci/runner/tests/stack_check.sh left`: every row PASS.
- *A renewal* (the monitor's `cert.expiring` mail, 30 days before the leaves expire; first on 2027-11-14) or a
  new leaf: `bash ~/gmshield-ci/runner/deploy/certs.sh authority-on` and paste the stored key (refused, with
  nothing written, unless its public key is `ca.crt`'s; written mode 600), then `certs.sh issue --renew` (or
  `issue`), `bash deploy/stack.sh up` and `docker restart gmshield-backend` as above, and
  `certs.sh authority-off` again with the same paste. Both commands read the key without echo; it is never an
  argument and never printed. `authority-on` writes it to a temporary `.ca.key.XXXXXX` (mode 600) in the same
  folder and renames it to `ca.key` at once; an interrupted run removes it, and `stack_check.sh` fails on one left.
- *What the check shows:* the full `tests/stack_check.sh` has the key row as FAIL until `authority-off` has run,
  and again during each renewal, between `authority-on` and `authority-off`.
- *A lost copy:* without the password-manager entry no leaf can be signed again: no renewal, no new service. The
  way out is a new authority and new leaves for every service and client: `certs.sh authority-new` ("Replacing
  secrets", "The private authority (part C)"), which never needs the old key. The backups (the database and
  the files volume) never include `~/gmshield-ci/ca`, so
  they hold no copy either: keep the entry with the vault keys' copy.

**Ollama (AD-29).** `sudo bash deploy/secure-ollama.sh plan|apply|status` (after `stack.sh up`, since
it needs `gmshield-model`): removes `qwen3.5:4b`, lets only `172.30.5.0/24` reach `172.30.5.1:11434` in
ufw (inserted above the existing deny) and removes the old `172.16.0.0/12` rule, adds the drop-in
`zz-gmshield.conf` (listen on the gateway, after Docker, `OLLAMA_MAX_LOADED_MODELS=1`; `network.conf`
moves to `/var/lib/gmshield/secure-ollama/`), points `/usr/local/bin/ai-healthcheck` at the new address
and restarts Ollama. An SSH tunnel to Ollama must now target `172.30.5.1:11434`.

First deploy, in order (on roberto-server, as roberto, unless it says otherwise):

1. `bash deploy/certs.sh issue`
2. `bash deploy/data-credentials.sh` (rerun it after pulling a version that adds a secret, such as
   Story 1.10's `GMSHIELD_FRONTEND_CREDENTIAL` or Story 1.12's `GMSHIELD_WORKER_CREDENTIAL`, before
   deploying the backend that needs it)
3. Put the Azure key in with `bash deploy/data-credentials.sh set GMSHIELD_AZURE_OPENAI_API_KEY` (it asks for
   the value without showing it; "Replacing secrets", "A provider's secret"), and add
   `GMSHIELD_AZURE_OPENAI_BASE_URL=https://<resource>.openai.azure.com/openai/v1/` by hand to
   `~/gmshield-ci/secrets/worker.env` (mode 600 stays). On a first deploy, ignore the NEXT lines `set` prints:
   there is no container to redeploy yet, and the deploy creates each one with its env file. From Story 2.10 each model provider's key is optional
   (`GMSHIELD_ANTHROPIC_API_KEY` and `GMSHIELD_OPENAI_API_KEY` are the others), the worker refuses to start
   without at least one, and an Azure key without its base URL is refused; the backend's
   `GMSHIELD_MODEL_PROVIDER` (default `azure-openai`) chooses the provider. Remove a placeholder key the worker
   does not really hold: the worker states every provider it has a key for. Fill `GMSHIELD_GOOGLE_CLIENT_ID` by
   hand in `~/gmshield-ci/secrets/backend.env`, and `GMSHIELD_GOOGLE_CLIENT_SECRET` with
   `bash deploy/data-credentials.sh set GMSHIELD_GOOGLE_CLIENT_SECRET`, from a Google OAuth
   client whose redirect URI is the backend contract's `GMSHIELD_PUBLIC_URL` followed by
   `/auth/google/callback` (`http://localhost:3000/auth/google/callback`, through the SSH tunnel to the
   frontend); the backend refuses to start without them. Before turning on password sign-up
   (`GMSHIELD_PASSWORD_SIGN_UP=true`, Story 8.1), fill `GMSHIELD_MAIL_APP_PASSWORD` the same way
   (`set GMSHIELD_MAIL_APP_PASSWORD`) with an app
   password of `resenhasecretarpg@gmail.com` (Google account, 2-Step Verification, App passwords; the spaces
   Gmail shows may stay); the backend mails through `smtp.gmail.com:587` (STARTTLS) and refuses to start with
   sign-up on and no app password.
4. `bash deploy/stack.sh up` (also after `certs.sh issue --renew` or a new account list: it recreates
   each service whose certificates, accounts or start script changed since the last successful `up`, then
   restarts the backend if it is running, as described above)
5. `sudo bash deploy/secure-ollama.sh apply`
6. On the workstation: in `~/.ssh/config`, change the Ollama forward of `roberto-server` to
   `LocalForward 11434 172.30.5.1:11434` (Ollama no longer listens on 127.0.0.1).
7. `sudo bash deploy/secure-network.sh plan`, then `apply`, from an SSH session on the LAN; open a second
   session before closing that one.
8. `bash deploy/secure-host.sh plan`, then `sudo bash deploy/secure-host.sh apply`; open a second session
   before closing that one. Delete what it lists in `/var/crash`. The script does not reboot: until the
   next reboot the 512 MB stay reserved for the crash kernel, and the check below shows one SKIP row for
   this boot's command line. The reboot is yours to schedule; afterwards that row passes.
9. `bash tests/stack_check.sh`: every row of the story's I/O matrix against the live stack
   (`tests/stack_trial.sh [backend image]` runs the same checks against a throwaway copy of the stack,
   then `tests/qdrant_owner_trial.sh`: Qdrant on a volume the previous setup wrote, and back). Four kinds of
   row keep the check honest about the server:
   - *The apps' health.* The backend's and the frontend's health addresses must answer from inside their
     networks (`gmshield-app`, `gmshield-edge`; the names, addresses and the backend's `ca.crt` are the
     monitor's, `HEALTH` in `gmshield_ci/monitor.py`): every other row can pass while an app is down. An app that is not deployed
     is a SKIP, and against a trial copy, which has nothing to do with production's apps, the rows are one
     SKIP.
   - *Replaced credentials (security report F5).* For each app, the value its container was created with
     (its file in the container's mounted secrets folder, or `docker inspect` for a name not on the list or a
     container created before F17 part B; never printed) against the value in its env file, for the two service credentials and
     the Postgres, Redis and Qdrant ones. Equal, the service must accept it. Different, the app still holds a
     replaced value: the service must refuse that one and accept the file's (two PASS rows), and the container
     is a FAIL row with the `redeploy` command. A service that does not answer is a FAIL of its own, never a
     "refused". A NOTE names each line of the env file that the container was not created with (a value
     replaced or added since, the credential just rotated included): what a redeploy would give it besides.
     Only that is compared: not a key removed from the file, the certificates or the container's options (a
     secret left empty in the file has no file, as the app reads it, and is no change).
   - *Secrets as files (security report F17 part B).* For each app's production container: no name of its
     secret list in its environment, and its secrets folder mounted read-only at `/run/gmshield/secrets`. A
     container created before is two FAIL rows with its `redeploy` command; one not deployed is a SKIP, and
     against a trial copy the rows are one SKIP. Names only.
   - *The data stack's secrets as files (security report F17 part C).* For `postgres`, `redis` and `qdrant` (a
     trial's own too): the container's environment holds none of `POSTGRES_PASSWORD`, `REDISCLI_AUTH`,
     `QDRANT__SERVICE__API_KEY`, and no value of it holds one of `~/stack/.env`'s three (compared in the shell);
     and its server process (`postgres`, `redis-server`, `qdrant`) holds none of the three names in its
     `/proc/<pid>/environ`, read inside the container as the server's user and group, names only. A container
     created before is a FAIL with `stack.sh up`. For Postgres only the first row can catch one: the image's
     entrypoint takes every `POSTGRES_` variable out before it starts the server.
     `bash tests/stack_check.sh replaced` runs these rows and the replaced credentials' alone, in seconds.
   - *Reruns.* The check reruns `certs.sh issue` only when `certs.sh pending` reports nothing. Otherwise the
     row fails, lists what is pending and names the command (`bash deploy/certs.sh issue`), and nothing is
     issued: a check does not change the server. `data-credentials.sh` is still rerun for real: it
     generates a secret a merge added, and after a backend release it moves the backend's address to HTTPS
     (above); that section then reports a FAIL, once.
   - *Secrets left behind (security report F10).* A FAIL while `~/gmshield-ci/ca/ca.key` is on the server, a
     temporary `.ca.key.*` is beside it, or an old copy (`*.bak`, `*.old`, `*.orig`, `*.save`, `*~`) is in
     `~/gmshield-ci/secrets` or at the top of `~/stack`, and when one of these folders cannot be read (names only);
     `bash tests/stack_check.sh left` runs these four rows alone. With the key away every certificate row passes as before, the rerun of `certs.sh issue` included;
     `tests/stack_trial.sh` takes its throwaway authority's key off (`certs.sh authority-off`, pasting the key
     file) before its first check, so the trial proves it.

The apps publish no host port. To reach one by hand, use its address on `gmshield-app` from the server,
verified by name (`curl --cacert ~/gmshield-ci/certs/backend/ca.crt --resolve gmshield-backend:8443:$(docker
inspect -f '{{(index .NetworkSettings.Networks "gmshield-app").IPAddress}}' gmshield-backend)
https://gmshield-backend:8443/actuator/health`), or from the workstation forward to that address
(`ssh -N -L 8443:<that address>:8443 roberto-server`; the frontend likewise on port 3000, over HTTP).

## Replacing secrets (security report F5)

Part A: the credentials `deploy/data-credentials.sh` writes. Two commands replace one, with no hand edit and
no release. Part B, after them: the secrets a provider issues ("A provider's secret"), the backup password
("The backup password") and the tunnel token (`docs/LAUNCH-READINESS.md`, "Tunnel token"). Part C: the
private authority and every leaf ("The private authority (part C)"). On roberto-server
they are all for Dalton to run (an AI session never rotates or redeploys there), as roberto (never with sudo:
the commands refuse root, whose files would be closed to roberto), with the full paths below. The one exception
is the tunnel token: its file belongs to the `cloudflared` image's user, so its rotation writes it with `sudo tee`.

- `bash ~/gmshield-ci/runner/deploy/data-credentials.sh rotate <name>` writes one new random value into
  every file that holds the credential, and the Redis account list with it, then prints the commands that
  follow. It never prints a value and never puts one on a command line. Each file is written whole beside
  itself, flushed to the disk and renamed over the original, so no file is ever half written. One run at a
  time: a second run, plain or `rotate`, stops with "another run of this script is in progress". Until the
  next commands have run, the data service and the running containers keep the old value, and everything
  still works. One exception: after `rotate redis-backend`, `redis-worker` or `redis-probe` the new account
  list is already in `~/stack/redis-users.acl`, and Redis loads it whenever it starts. Run the next commands at
  once: a Redis restart in between (a reboot, `ai-healthcheck`) would refuse the app before its redeploy.
- `python3 -m gmshield_ci redeploy <repo>`, in `~/gmshield-ci/runner`, creates an app's container again
  from the image it runs, with its env file as it is now ("Deploy and rollback", above): its secrets in a new
  folder of files, the rest as variables ("Secrets as files (security report F17 part B)").

**What leaked, what to rotate.** By the file that was exposed:

| Exposed | Rotate | Not replaced here |
|---|---|---|
| `~/gmshield-ci/secrets/backend.env` | `db-password`, `redis-backend`, `frontend-credential`, `worker-credential`, and `vault-master-key` with its own steps ("The vault's master key (F6 part B)") | The vault's index key ("The vault's index key": a written procedure with downtime, no command). The Google client secret and the Gmail app password are replaced at the provider, then `set` ("A provider's secret") |
| `~/gmshield-ci/secrets/worker.env` | `redis-worker`, `qdrant-key`, `worker-credential` | The Azure key is replaced at the provider, then `set` ("A provider's secret") |
| `~/gmshield-ci/secrets/frontend.env` | `frontend-credential` | |
| `~/stack/.env` | `redis-probe`, `qdrant-key` | The Postgres superuser's password: it has no network login |
| `~/stack/redis-users.acl` | `redis-backend`, `redis-worker`, `redis-probe` | The file holds SHA-256 hashes of 32 random bytes, not the passwords; rotate when the folder was exposed, not for the hashes alone |
| `~/gmshield-ci/secrets/backup.env` | | `backup-password begin`, then `finish` ("The backup password"); the R2 token, when the off-site copy is set: a new token in Cloudflare, `bash ~/gmshield-ci/runner/deploy/backup-secrets.sh --offsite`, then the old token deleted |
| `~/stack/cloudflared.token` | | Cloudflare's "Rotate token" (`docs/LAUNCH-READINESS.md`, "Tunnel token") |
| `~/gmshield-ci/ca/ca.key` | | The whole authority and every leaf: `certs.sh authority-new` ("The private authority (part C)", below). Between renewals the key is not on the server ("The authority's key off the server", above) |

**Pause CI first.** `redeploy` takes the pipeline's lock without waiting, and the poller takes it every minute:
a run of `develop` that starts between two steps makes the next redeploy answer "try again" while the app is
refused, for as long as that run lasts. So every procedure below starts with `touch ~/gmshield-ci/PAUSED`,
then waits until `systemctl is-active gmshield-ci` answers `inactive` (it answers `activating` while a poll or
its run goes on), and ends with `rm ~/gmshield-ci/PAUSED`. `PAUSED` only keeps systemd from starting the
poller (`ConditionPathExists` of `gmshield-ci.service`, `deploy/install-server.sh`): `redeploy`, `stack.sh up`
and `stack_check.sh` never look at it and work while it is there.

**Before a rotation.** `bash ~/gmshield-ci/runner/tests/stack_check.sh replaced` must show no FAIL. On the
server it asks the real backend, Postgres, Redis and Qdrant with the values in use, so its PASS rows there
are the proof that the check reaches each of them and reads their answers (the backend's two paths and their
200 and 401 included). A NOTE row names each line of an env file that its container was not created with: a
redeploy gives the container its whole env file, so settle anything that waits for a release first (the
backend's address moved to HTTPS while the released frontend or worker cannot use it yet, for instance), or
that redeploy fails its health check. Only the files' lines are compared, not the certificates or the
container's options.

**The order** is always: the side that checks the credential first, then the app that sends it. For a data
credential, `stack.sh up` (Postgres gets the role's new password, Redis its new account list, Qdrant its new
key) and then the app's redeploy; for a service credential, the backend's redeploy and then its caller's.
Between the two the app that still holds the old value is refused: that is the outage, and it cannot be
avoided while the backend and the data services accept one value at a time (accepting two is an app change
for later). Run the commands one after the other, without a pause.

**One credential.** After `touch ~/gmshield-ci/PAUSED`, and with `rm ~/gmshield-ci/PAUSED` at the end (the
rotation prints both as its first and last step):

| `rotate <name>` | Replaced in | Then, in order | What is down meanwhile |
|---|---|---|---|
| `frontend-credential` | `backend.env`, `frontend.env` | `redeploy backend`, `redeploy frontend` | The site is down: the backend restarts, then refuses the frontend until it is created again |
| `worker-credential` | `backend.env`, `worker.env` | `redeploy backend`, `redeploy worker` | The site is down while the backend restarts; then questions and ingestion fail until the worker is back: the backend refuses its calls |
| `db-password` | `backend.env` | `stack.sh up`, `redeploy backend` | `up` replaces no container: it sets the role's password. From then Postgres refuses every new connection of the running backend (the ones it holds keep working), so more and more requests fail; then the site is down while the backend is created again |
| `redis-backend` | `backend.env`, `redis-users.acl` | `stack.sh up`, `redeploy backend` | The site is down: `up` creates Redis again and restarts the backend, which Redis refuses until it is created again |
| `redis-worker` | `worker.env`, `redis-users.acl` | `stack.sh up`, `redeploy worker` | The site is down while `up` restarts the backend (Redis is created again); then questions and ingestion wait until the worker is back: Redis refuses it |
| `redis-probe` | `~/stack/.env`, `redis-users.acl` | `stack.sh up` | The site is down while `up` restarts the backend (Redis is created again). No app holds this one: Redis's own health check does |
| `qdrant-key` | `~/stack/.env`, `worker.env` | `stack.sh up`, `redeploy worker` | The site is down while `up` restarts the backend (Qdrant is created again); then indexing and search fail until the worker is back: Qdrant refuses it |

**Several at once** (a leaked `backend.env`, or everything). The block each rotation prints after `NEXT` is
for that rotation alone: for several, run every rotation first and ignore those blocks, then one `up` and
each app once:

1. `touch ~/gmshield-ci/PAUSED`, and wait until `systemctl is-active gmshield-ci` answers `inactive`.
2. `bash ~/gmshield-ci/runner/deploy/data-credentials.sh rotate <name>`, once for each name. Nothing is down yet.
3. `bash ~/gmshield-ci/runner/deploy/stack.sh up`, when any of them is a data credential. The outage starts here.
4. In `~/gmshield-ci/runner`: `python3 -m gmshield_ci redeploy backend`, then `python3 -m gmshield_ci redeploy
   worker`, then `python3 -m gmshield_ci redeploy frontend`, leaving out an app none of the rotations touch (the
   table above). The backend always goes first. The site is back with the frontend, and questions with the worker.
5. `bash ~/gmshield-ci/runner/tests/stack_check.sh`: no FAIL.
6. `rm ~/gmshield-ci/PAUSED`.

The site is down from step 3 to the end of step 4: one `up` and three redeploys, about a minute and a half to
two and a half minutes by the times below, plus the time between the commands. `tests/stack_trial.sh` runs this
sequence with all seven names.

**For how long.** No rotation has run on the server yet, so these are the parts' own times, not a measured
outage. A redeploy is the deploy stage of a release: in the releases of 2026-11-20 and 2026-11-23 it took
22 to 25 s for the backend, 3 to 5 s for the frontend and 25 to 31 s for the worker (which is watched for
20 s before it counts as healthy). `stack.sh up` with a service to create again waits for it to be healthy
and then restarts the backend: on the workstation's trial (2026-12-05), with Redis and Qdrant both created
again, an empty Qdrant and no backend to restart, it took 8 s (7 s after `redis-worker` alone, Redis created
again once; 2 s after `db-password` alone, no container replaced); a Qdrant with a real collection takes longer
to load, and the backend's restart comes on top. With `redis-probe` among the rotations, `up` creates Redis
again once: since security report F17 part C Compose reads nothing of `~/stack/.env` for it, and `up`'s stamp
covers both the account list and the secret file (until part C, Compose created it a second time). So, as an
estimate: half a minute to a minute for a service credential and one to two minutes for a data credential,
plus the time between the commands. The optional check in the middle took 5 to 7 s on the workstation.

**The check: the old value refused, the new one accepted.** `tests/stack_check.sh` reads what each app's
container still holds and what the files hold, and asks the service with both (the values reach the probes
through the environment, and curl reads its header on standard input: never a command line):

1. Optional, between the two commands (`bash ~/gmshield-ci/runner/tests/stack_check.sh replaced`): for the
   value just replaced, `PASS <service> refuses the replaced <KEY> that gmshield-<app> still holds` and
   `PASS <service> accepts the new <KEY> of <app>.env`, and one FAIL, `gmshield-<app> still holds a replaced
   <KEY>`, with the redeploy command. The service is `the backend` for the two service credentials (asked at
   `/api/v1/version` and `/internal/v1/version`), otherwise `postgres`, `redis` or `qdrant`. After the last
   command the old value is in no container and in no file, so this is the only moment it can be tried. Run
   before the first command instead, it fails with `<service> still accepts the replaced <KEY>` and names
   that command.
2. After the last command, `bash ~/gmshield-ci/runner/tests/stack_check.sh`: no FAIL. The rows
   `<service> accepts the <KEY> that gmshield-<app> and <app>.env hold`, the "Right client" rows (the files'
   values against Postgres, Redis and Qdrant) and the apps' health rows are the proof that the new value
   works; the frontend's health passes only when the backend accepts its credential.

`redis-probe` has no app: `up` waits for Redis's health check, which signs in with the new value, and the
old one is then held nowhere.

**What was rehearsed, and what was not.** `tests/stack_trial.sh` runs on a throwaway copy of the stack, with
stand-ins for the apps that keep their env file as a container does: `redis-worker` alone and `db-password`
alone, each with its own `up` (the check before `up` fails with "still accepts", after it the old value is
refused and the new one accepted), then all seven in the order of "Several at once", the probe's old password
tried and refused, and no value in anything the commands print. The data credentials are tried against the
real Postgres, Redis and Qdrant. The two service credentials are not tried against the real backend: a
stand-in answers for it (`tests/fixtures/stack/credential_stand_in.py`, 200 with its own value and 401
otherwise). What stands for the real one is the row above: on the server, `stack_check.sh replaced` before any
rotation asks the real backend with the values in use. `tests/test_stack_check.py` runs the rows themselves
against a stand-in for Docker (each answer a service can give, the one that gives none included). `redeploy`
was tried against the workstation's Docker with a throwaway app, never against production.

**When a step fails or stops.**

- *A rotation that was interrupted.* Stopped before its first rename (Ctrl-C, a closed session), nothing
  changed: run it again. From the first rename to the last it ignores those signals. Killed between two
  renames (a kill -9, a power cut), or stopped by a rename that failed after another, two files differ: run
  the same rotation again, which writes a newer value into all of them; a plain `data-credentials.sh` refuses
  to guess and names the key and the rotation to run. For a Redis account, a plain run also finishes the
  account list.
- *`stack.sh up` or a redeploy that failed.* Run it again once its cause is fixed; the rotation needs no
  rerun. Each `NEXT` line the rotation printed can be run again.
- *A redeploy that was interrupted* (the session dropped while it ran). The app may be down, with its last
  good container stopped as `gmshield-<app>-previous`. Run the same redeploy again: it goes on from that
  container ("Deploy and rollback"). Running it inside `tmux` or `screen` avoids this.
- *A redeploy that answers "try again".* A pipeline run holds the lock: CI was not paused, or a run was still
  going. `touch ~/gmshield-ci/PAUSED`, wait for `systemctl is-active gmshield-ci` to answer `inactive`, and
  run it again.
- *A release in the middle.* Merge nothing into an app's `main` between a rotation and its last command: a
  deploy would create the container with a value the other side does not have yet, fail its health check and
  roll back. (`PAUSED` holds a release back as well.)
- *A rollback is no way back.* After a failed redeploy the previous container is back with the env file it
  was created with, the old values. If the data service or the backend already has the new one, that
  container is refused and the app stays down until a redeploy passes. To return to a working state, go
  forward: fix what failed and redeploy again.
- *The monitor.* It runs every 5 minutes and mails `app.down` on the second failing run in a row, so a
  rotation done in one go gives a line in its history at most. The backend logs each refused service
  credential, the check in the middle included (`request.refused`, `service.unauthenticated`): three or more
  within the hour give one `security.events:request.refused` mail, held for 24 hours. During a rotation of
  `frontend-credential` or `worker-credential` that mail is this rotation's.

### A provider's secret (part B)

Three secrets are issued by a provider, not generated here. `bash ~/gmshield-ci/runner/deploy/data-credentials.sh
set <NAME>` puts a new value into its env file: it asks for the value without showing it (type or paste it, then
Enter), never takes it from an argument or an environment variable, and never prints it. The line is replaced
(or added), the file written whole beside itself, flushed and renamed, mode 600; every other line stays. An empty
value or an unknown name changes nothing. It then prints the redeploy to run. The running app keeps the old
value until that redeploy, and the old value works until it is revoked at the provider, so nothing is down but
the redeploy itself. CI need not be paused: a redeploy that answers "try again" is simply run again.

The order is always: a new value at the provider beside the old one, `set`, `redeploy`, the check, and only then
the old value revoked. Revoked first, the app would fail until its redeploy.

| `set <NAME>` | File | At the provider, first | Then | The check | Revoke the old one |
|---|---|---|---|---|---|
| `GMSHIELD_AZURE_OPENAI_API_KEY` | `worker.env` | Azure portal, the OpenAI resource, "Keys and Endpoint": two keys are always valid; take the one the worker does not hold (KEY 2 when it holds KEY 1) | `redeploy worker` (questions and ingestion wait while it is created again) | Ask one question in the app: an answer comes, not "AI service unavailable" | "Regenerate" the key the worker held before: the old value stops working at once |
| `GMSHIELD_GOOGLE_CLIENT_SECRET` | `backend.env` | Google Cloud console, the OAuth client, "Add secret": the client then has two | `redeploy backend` (the site is down while it is created again, about half a minute) | Sign in with Google: it ends signed in (a wrong secret fails at the callback) | Disable the old secret on the same page, then delete it |
| `GMSHIELD_MAIL_APP_PASSWORD` | `backend.env` | `resenhasecretarpg@gmail.com`, Google account, Security, App passwords: create a new one (each app password is separate; the spaces Gmail shows may stay) | `redeploy backend` | A mail the backend sends (a password recovery to your own account, when password sign-in is on). The backups' and the monitor's alerts read the file at each mail and need no redeploy | Delete the old app password in the same list |

Production uses Azure only. If `GMSHIELD_ANTHROPIC_API_KEY` or `GMSHIELD_OPENAI_API_KEY` is ever filled, replace
it by hand in `worker.env` (mode 600 stays), then `redeploy worker`.

When the old value has leaked, the same steps apply; revoke it as soon as the check passes. If the check fails,
the old value is still valid: `set` it back (it is shown at the provider for Azure only; for Google and Gmail
create another) and redeploy again.

### The backup password (part B)

`GMSHIELD_BACKUP_PASSWORD` in `backup.env` opens both restic repositories (the local one and, when it is set,
the off-site one). Changing the file alone would make every backup unreadable, so the password is replaced
through restic's keys, in two steps, in `~/gmshield-ci/runner`, as roberto:

1. `python3 -m gmshield_ci backup-password begin`. A new random password is staged in
   `~/gmshield-ci/secrets/backup-password.new` (mode 600). For each repository it adds a key for the new
   password and proves that the new password opens it; only then does `backup.env` get the new password (whole
   file, flushed, renamed) and the old keys' ids go to `~/gmshield-ci/state/backups/backup-password.json` (ids,
   no value). The old password still opens every repository until step 3. The off-site repository is handled
   when `backup.env` configures it, and skipped, with a line saying so, when not; a repository that does not
   exist yet is left to the next backup, which creates it with the new password.
2. In your own SSH session, read the new password
   (`sed -n 's/^GMSHIELD_BACKUP_PASSWORD=//p' ~/gmshield-ci/secrets/backup.env`) and store it in the password
   manager in place of the old one (INFRASTRUCTURE.md, "Key copy"), then clear the terminal. That copy is the way back to the off-site
   backups after a lost server: until it holds the new password, the old key must stay.
3. `python3 -m gmshield_ci backup-password finish`. It removes the recorded old keys only, never the key the
   current password opens, and checks that each repository still opens. Its output gives the keys left in each
   repository: one, unless a key it did not record is there too (left by a lost staged password, or added by
   hand); it names such a key by the first 8 characters of its id: remove it by hand if you do not know it. The
   old password then opens none. If `backup.env` no longer configures the off-site repository while its old key
   is recorded, `finish` refuses and changes nothing: put the off-site settings back, then run it again.

Both steps hold the backups' lock: while a backup or a restore test runs they stop at once with "a backup or
restore test is running, try later" (the nightly unit starts at 03:30 São Paulo time; `systemctl status gmshield-backup`). They
refuse root. Nothing is down: the backups go on with whichever password `backup.env` holds, and the next nightly
backup and restore test use the new one; read their lines the next morning
(`tail -n 4 ~/gmshield-ci/state/backups/history.jsonl`: `backup.done`, `backup.offsite_done` when it is set,
`restore_test.passed`).

*When a step stops.* Every repository opens with the password in `backup.env` at every moment. A `begin` that
fails (the off-site repository unreachable, for instance: it names the repository and leaves `backup.env` as it
was) or is killed is completed by running `begin` again: it reuses the staged password, skips a repository the
new password already opens (a key added before the stop stays, harmless) and goes on. `finish` refuses before a
complete `begin` ("run begin again first"), and a `finish` that stops is completed by running it again. A second
`begin` after a complete one changes nothing and points to `finish`.

*What was rehearsed.* On the workstation, with the pinned restic image and two throwaway repositories (a second
volume stood for the off-site one): `begin` killed with SIGKILL right after its first key add, and again right
before `backup.env` changed; each time both repositories still opened with `backup.env`'s password and a
snapshot read back, the rerun completed, and after `finish` each repository held one key, the new password opened
it and the old one was refused. The off-site repository was never a real R2 bucket.

### The vault's master key (F6 part B)

`GMSHIELD_VAULT_MASTER_KEY` in `backend.env` wraps every account's data key (one small row per account in
`vault_data_key`); it encrypts no content itself. The backend also reads an optional
`GMSHIELD_VAULT_PREVIOUS_MASTER_KEY`: a data key that the master key does not open is opened under it, and every
start wraps such keys again under the master key and logs one line, `vault.master_rewrapped`, with counts only
(`rewrapped`, `current`, `left` still under the previous key, `unreadable` under neither, `previousKey`; the
backend's README, "Encryption at rest"). Two commands of `data-credentials.sh` drive it; no key is ever printed or
put on a command line, `backend.env` is written whole beside itself, flushed and renamed (mode 600, every other
line unchanged; a repeated line of either key is dropped, only one is kept), and neither command restarts anything.

**When.** The key, `backend.env` or its off-server copy was exposed, or you want to retire it. With the database it
opens every account's content; without the database it opens nothing. If `backend.env` itself leaked, replace its
other credentials too ("Several at once"); the order does not matter, but do this one in its own CI pause.

**Before you start.** Rotate only once a nightly backup has been taken (`backup.done` and `restore_test.passed` in
`~/gmshield-ci/state/backups/history.jsonl`) with a backend image that has F6 part A (the 2026-12-07 release or
later). The restore test starts the image a backup was taken with; an older image reads no previous key, so a
backup taken with one restores only with the old key as `GMSHIELD_VAULT_MASTER_KEY`.

**The steps**, as roberto on roberto-server. Each command prints the next ones with these step numbers and full
paths.

1. `touch ~/gmshield-ci/PAUSED`, and wait until `systemctl is-active gmshield-ci` says `inactive`.
2. `bash ~/gmshield-ci/runner/deploy/data-credentials.sh rotate vault-master-key`. A new random key (32 bytes,
   Base64) becomes `GMSHIELD_VAULT_MASTER_KEY`, and the old one `GMSHIELD_VAULT_PREVIOUS_MASTER_KEY`. Refused,
   with nothing changed:
   - while the previous key already holds a value (a rotation is unfinished: run `finish`);
   - when the master key is missing (run the script without arguments first);
   - unless `gmshield-backend` is running, holds the master key of `backend.env` (by digest) and has logged
     `vault.master_rewrapped` since it started (proof that its release reads a previous key): otherwise, after
     step 4, it could open no data key.
   The running backend still holds the old key alone, and everything works.
3. Store the new key in the password manager as a new entry beside the old one (`INFRASTRUCTURE.md`, "Key copy"):
   in your own SSH session `sed -n 's/^GMSHIELD_VAULT_MASTER_KEY=//p' ~/gmshield-ci/secrets/backend.env`, then
   clear the terminal. Do it before the next nightly backup (03:30 São Paulo time): from that backup on, the
   database dump holds data keys under the new key only, and without the copy no backup survives a lost server.
4. `(cd ~/gmshield-ci/runner && python3 -m gmshield_ci redeploy backend)`. The site is down while the backend is
   created again (about half a minute). Its start re-wraps every data key under the new key.
5. `bash ~/gmshield-ci/runner/deploy/data-credentials.sh finish vault-master-key`. It removes
   `GMSHIELD_VAULT_PREVIOUS_MASTER_KEY` from `backend.env` only when all of these hold, and otherwise exits 1,
   names the condition that failed and changes nothing:
   - `gmshield-backend` is running and was created with both keys of `backend.env` (compared by SHA-256 digest,
     as `stack_check.sh replaced` does): a container from before step 4 fails here;
   - its log since that container started has `vault.master_rewrapped` with `previousKey` true, `left` 0 and
     `unreadable` 0 (the last such line; the lines are read as JSON, by their `event`);
   - its log has no `vault.master_key_mismatch`.
   A start that has not logged its line yet: wait a minute and run `finish` again. `left` above 0 (a re-wrap that
   stopped, `vault.master_rewrap_failed`): redeploy again, then `finish`. `unreadable` above 0 or a mismatch:
   some data keys open under neither key; stop here, keep both keys, and find which key they were wrapped under
   (a key from an earlier rotation, in the password manager) before anything else. With nothing to finish it
   says `already done`.
6. `(cd ~/gmshield-ci/runner && python3 -m gmshield_ci redeploy backend)` again, so that the container no longer
   holds the old key. Check its start line: `docker logs gmshield-backend 2>&1 | grep -F '"vault.master_'` must
   show `vault.master_rewrapped` with `"previousKey":false`, `"left":0` and `"unreadable":0`, and no
   `vault.master_key_mismatch`. If it does not, put the old key back as `GMSHIELD_VAULT_PREVIOUS_MASTER_KEY` (by
   hand, from the password manager, never shown and never on a command line; mode 600 stays):
   ```
   f=~/gmshield-ci/secrets/backend.env; read -rs -p 'Old key (not shown): ' k; echo
   sed -i '/^GMSHIELD_VAULT_PREVIOUS_MASTER_KEY=/d' "$f" && printf 'GMSHIELD_VAULT_PREVIOUS_MASTER_KEY=%s\n' "$k" >> "$f"; unset k
   ```
   (`read` and `printf` are the shell's own, so the key is on no command line; `sed -i` keeps the file's mode.)
   Then redeploy (step 4) and run `finish` (step 5) again once its checks pass.
7. `rm ~/gmshield-ci/PAUSED`.
8. Keep the old key's entry in the password manager at least 30 days: the backups made before the rotation hold
   data keys wrapped under it. Before deleting the entry, check that no snapshot older than the redeploy of step 4
   is left: retention (`forget --keep-within 30d`) counts from the newest snapshot, not from today, so missed
   nights keep old ones longer. List them as `INFRASTRUCTURE.md`, "Restore from a backup", says (`restic
   snapshots --tag gmshield-backup`), or read the `backup.done` lines in `~/gmshield-ci/state/backups/history.jsonl`.

The monitor mails `vault.master_key_mismatch` and `vault.master_rewrap_failed` at once ("Security events"),
like `vault.data_key_failed`, which also follows a mismatch for each account it touches.

*During the window* (from step 2 to step 5): the nightly restore test passes `GMSHIELD_VAULT_PREVIOUS_MASTER_KEY`
to its throwaway backend whenever `backend.env` holds one, so a backup made before the rotation still checks.
A rollback, or a redeploy whose health check fails, brings back the previous container: created before step 4,
it holds the old key alone and cannot open the data keys already re-wrapped (the monitor mails the mismatch).
Redeploy again (step 4); never roll back to a backend release older than F6 part A (2026-12-07), which reads no
previous key. After step 5 and before step 6, the running container still holds both keys: harmless.

*Restoring a backup older than the rotation* (`INFRASTRUCTURE.md`, "Restore from a backup"): its data keys are
wrapped under the old key. Put the old key from the password manager into `backend.env` as
`GMSHIELD_VAULT_PREVIOUS_MASTER_KEY` before the backend starts on the restored database; its start re-wraps
them under the current key. Then `finish vault-master-key` and steps 6 and 7 as above. After the 30 days no
backup needs the old key.

### The vault's index key

`GMSHIELD_VAULT_INDEX_KEY` has no command, and the backend reads no previous index key. It encrypts nothing;
HKDF subkeys of it compute keyed hashes (HMAC-SHA256) that the database, Redis and Qdrant store in place of
values: the fingerprints of usernames, e-mail addresses, Google ids and record names (exact lookups), the hashes
of session, sign-in, confirmation, recovery and e-mail-change tokens, of job grants and of the guard's counters,
and each owner's token key for the keyword part of search in Qdrant (the backend's README, "Encryption at
rest"). With a copy of the database and this key, someone can test guesses (is this address an account?); the
key alone opens no content and forges no session. Replace it when it leaked together with a database copy or
backups.

**It cannot be done today.** Replacing it changes every one of those hashes at once, so it is a planned outage,
done by hand, and it needs backend and worker support that does not exist: the backend has no mode that, under the
old and the new key together, recomputes each stored fingerprint from the decrypted value, and there is no way to
run every indexed version's index jobs again. Without the first, every account and record lookup fails after the
switch. The steps below are the procedure to follow once that support is built:

1. Announce the outage. `touch ~/gmshield-ci/PAUSED` and wait for `inactive`. Dalton, with sudo: run a backup
   (`sudo systemctl start --no-block gmshield-backup`), then wait for `restore_test.passed` in `tail -n 4
   ~/gmshield-ci/state/backups/history.jsonl`.
2. Stop the frontend (`docker stop gmshield-frontend`): the site is down from here and no new work is queued. Let
   the worker drain the Redis streams `gmshield:work:interactive` and `gmshield:work:ingestion`: wait until no
   job is `queued` or `running` and the group `workers` has nothing pending on either stream (a job claimed under
   the old key's grant hash fails after the switch). Then stop the worker (`docker stop gmshield-worker`).
3. Put a new random key (`openssl rand -base64 32`, in your own SSH session, then clear the terminal) into
   `backend.env` in place of the old one with an editor (mode 600 stays; never as a command's argument), and store
   it in the password manager beside the old one. Keep the old key's entry 30 days, as for the master key: older backups need it.
4. Run the recompute mode with both keys (the future backend release names its setting), then `redeploy backend`.
   Every session ends (its token hash no longer matches) and every open link (confirmation, recovery, e-mail
   change) stops working: users sign in again and ask for a new link. Redis's guard counters start again.
5. `redeploy worker` and `redeploy frontend`, then run every indexed version's index jobs again: the keyword
   vectors in Qdrant were hashed under the old owner token keys, so the keyword part of search finds nothing until
   each version is indexed again.
6. Check: sign in with a password and with Google, look up an account by its address, ask one question. Then
   `rm ~/gmshield-ci/PAUSED`.

### The tunnel token

After launch, `~/stack/cloudflared.token` lets whoever holds it run the tunnel. Its replacement is part of the
launch plan (`docs/LAUNCH-READINESS.md`, "Tunnel token"): Cloudflare's "Rotate token" with "Also disconnect
existing replicas", the new token into the file, `cloudflared` restarted, and exactly one connector checked.

**Not here.** The vault's index key has no command ("The vault's index key", below). The Postgres
superuser's password is never replaced: it has no network login. The private authority
(`~/gmshield-ci/ca/ca.key`) is replaced whole, with every leaf ("The private authority (part C)", next).

### The private authority (part C)

`~/gmshield-ci/ca/ca.key` signs every leaf (Postgres, Redis, Qdrant, the backend) and its `ca.crt` is trusted by
every app. Replace it when its key has leaked or may have (a copy of `~/gmshield-ci/ca`, of the password-manager
entry, or of a terminal that showed it), when the password-manager copy is lost (no renewal is possible without
it), or when the authority nears its expiry (2036): the monitor's `cert.expiring` mails it 30 days ahead, and
`certs.sh check` and the deploy's warnings say "a new authority is needed" and name `authority-new`. `bash ~/gmshield-ci/runner/deploy/certs.sh authority-new` builds a new
authority and a new leaf for every service in `~/gmshield-ci/.authority-new`, with the names, lifetimes, modes and
curve of `issue`, checks that each leaf chains to the new authority, and only then swaps them in at once: every
`certs/<service>/` leaf and `ca.crt` first, `ca/` last. There is no period where both authorities are trusted
(the usual reason is a leaked key), and the old key and leaves are removed from their folders (unlinked, not
shredded: the old key counts as exposed anyway, which is why it is replaced). The old key is never needed: it
may be off the server. It restarts nothing.

For Dalton, on roberto-server, as roberto, one command after the other. Start when no ingestion or other worker
job is running (the worker is refused from step 3 until its redeploy), and look for failed jobs afterwards:

1. `touch ~/gmshield-ci/PAUSED`, and wait until `systemctl is-active gmshield-ci` answers `inactive` (as in
   "Pause CI first", above: a run in the middle makes a redeploy answer "try again").
2. `bash ~/gmshield-ci/runner/deploy/certs.sh authority-new`, and type `replace` when it asks (anything else
   changes nothing; without a terminal it needs `--yes`). Nothing is down yet: the running services and apps keep
   what they loaded. It prints the next steps.
3. `bash ~/gmshield-ci/runner/deploy/stack.sh up`. Postgres, Redis and Qdrant are created again with the new
   leaves (their stamp covers `tls.crt`, `tls.key` and `ca.crt`), and the backend is restarted. The outage starts
   here.
4. In `~/gmshield-ci/runner`: `python3 -m gmshield_ci redeploy backend`, then `python3 -m gmshield_ci redeploy
   worker`, then `python3 -m gmshield_ci redeploy frontend`. Each app reads its leaf and `ca.crt` at start; until
   its redeploy, an app that still trusts the old authority is refused by the services that present the new
   leaves. Expect a minute or two of errors between step 3 and the last redeploy. Run the redeploys right
   after `stack.sh up`: the running apps trust the old authority until they are redeployed.
5. `bash ~/gmshield-ci/runner/tests/stack_check.sh`: no FAIL but the key row (the new `ca.key` is on the server
   until step 6), and `bash ~/gmshield-ci/runner/deploy/certs.sh check`: "ok", every leaf and copy from the new
   `ca.crt`, no WARNING.
6. Store the new key: open `~/gmshield-ci/ca/ca.key` (`cat`, in a session nobody records) and copy the whole file
   into a **new** password-manager entry ("GMshield private authority key", with the date); clear the scrollback
   and the clipboard as in "The authority's key off the server". Then
   `bash ~/gmshield-ci/runner/deploy/certs.sh authority-off` and paste that new entry back. Then
   `bash ~/gmshield-ci/runner/tests/stack_check.sh left`: every row PASS.
7. Delete the old authority's entry from the password manager, last: until step 6 has passed it is the only
   stored copy of any authority.
8. `rm ~/gmshield-ci/PAUSED`.

*When it stops.* Before the swap (a failed `openssl`, Ctrl-C), `ca/` and `certs/` are as they were and the staging
folder is removed: run it again. Once the swap has started it ignores Ctrl-C and hang-ups; if it is killed anyway
(a power cut), leaves from two authorities may be in place: `certs.sh pending` names each leaf that does not chain
and says the replacement is unfinished, `certs.sh issue` refuses, and `certs.sh check` warns about each leaf or
`ca.crt` copy that is not from `ca/ca.crt`. Run `authority-new` again: it asks for `replace` again and finishes
the swap with the set it staged, not a new one. A `stack.sh up` or redeploy that fails is run again once its
cause is fixed, as in "When a step fails or stops"; a rollback brings back a container that trusts nothing it can
reach, so the way out is forward.

*What was tested.* `tests/test_certs.py`, with the real openssl in a throwaway home: the key on the server and off
it, a refused confirmation (no terminal without `--yes`, a word other than `replace` from a terminal), no
authority yet, an `openssl` that fails while staging, a swap killed half-way and finished by a rerun, the modes
afterwards, no file holding the old key, and `authority-off` and `authority-on` with the new key. Not run against
the live stack: `tests/stack_trial.sh` does not replace its authority.

### Secrets left behind (security report F10)

A secret that no app reads is one more copy to leak. `bash ~/gmshield-ci/runner/tests/stack_check.sh left` (a
second, no Docker) fails while `~/gmshield-ci/ca/ca.key` (or a temporary copy of it) is on the server, or an old
copy (`*.bak`, `*.old`, `*.orig`, `*.save`, `*~`) is in `~/gmshield-ci/secrets` or `~/stack`; the whole check has
the same four rows. What was there on 2026-12-06 (names only):
`backend.env.bak` holds no name or value missing from `backend.env`; `worker.env.bak` (2026-11-18) differs only
in `GMSHIELD_AZURE_OPENAI_API_KEY` and `GMSHIELD_AZURE_OPENAI_BASE_URL`, the Azure key before the 2026-11-20
change; `worker.env` still has a `GMSHIELD_ANTHROPIC_API_KEY` of 20 characters, a placeholder. For Dalton, on
roberto-server, as roberto, in this order (each command prints names, never a value):

1. **The retired Azure key: revoke it if it still works.** The old address names its resource (an address, not
   a secret): `sed -n 's/^GMSHIELD_AZURE_OPENAI_BASE_URL=//p' ~/gmshield-ci/secrets/worker.env.bak`, beside
   `sed -n 's/^GMSHIELD_AZURE_OPENAI_BASE_URL=//p' ~/gmshield-ci/secrets/worker.env`.
   - Another resource than today's: in the Azure portal, if that resource still exists, "Regenerate" both its
     keys under "Keys and Endpoint" (or delete the resource, if nothing else uses it).
   - The same resource: find which of its two keys the worker holds, without showing it. Copy KEY 1 from "Keys
     and Endpoint", then run `read -rs k; [ "$k" = "$(sed -n 's/^GMSHIELD_AZURE_OPENAI_API_KEY=//p'
     ~/gmshield-ci/secrets/worker.env)" ] && echo "KEY 1 is the worker's" || echo "KEY 1 is not the worker's";
     unset k`, paste and press Enter. Regenerate the key that is not the worker's: the retired one, if it was
     still valid, stops working at once, and the worker's keeps working. Then ask one question in the app: an
     answer comes, not "AI service unavailable".
2. **The old copies: compare, then delete.** For each of `backend.env` and `worker.env`, the names the copy
   holds that the live file lacks, and the names whose value differs:

   ```bash
   cd ~/gmshield-ci/secrets
   for f in backend.env worker.env; do
     echo "== $f.bak: names missing from $f:"; comm -23 <(sed -n 's/=.*//p' "$f.bak" | sort -u) <(sed -n 's/=.*//p' "$f" | sort -u)
     echo "== $f.bak: names whose value differs:"; comm -23 <(sort "$f.bak") <(sort "$f") | sed 's/=.*//' | sort -u
   done
   ```

   Expected: nothing missing; for `worker.env.bak` the two Azure names of step 1, for `backend.env.bak` nothing.
   A name missing from the live file, or another name that differs, is a value to look at before deleting
   (`sed -n 's/^<NAME>=//p' <file>` shows it; do that in a session nobody records). Then
   `rm ~/gmshield-ci/secrets/backend.env.bak ~/gmshield-ci/secrets/worker.env.bak`. The nightly backup does not
   copy this folder, so no other copy remains on the server.
3. **The unused provider line.** The worker states every provider it has a key for, and a placeholder is not a
   key: `sed -i '/^GMSHIELD_ANTHROPIC_API_KEY=/d' ~/gmshield-ci/secrets/worker.env` (`sed -i` keeps the file's
   mode 600), `grep -c '^GMSHIELD_ANTHROPIC_API_KEY=' ~/gmshield-ci/secrets/worker.env` (0), then the redeploy,
   since the running container keeps the line until it is created again (or wait for the worker's next release).
   As in "Replacing secrets", pause CI first: `touch ~/gmshield-ci/PAUSED`, wait until `systemctl is-active
   gmshield-ci` answers `inactive`, `cd ~/gmshield-ci/runner && python3 -m gmshield_ci redeploy worker`, then
   `rm ~/gmshield-ci/PAUSED`. Check: `docker inspect gmshield-worker
   --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -c '^GMSHIELD_ANTHROPIC_API_KEY='` (0), and one
   question answered in the app. The value was a placeholder, never a real key: nothing to revoke at Anthropic.
4. **The authority's key:** `certs.sh authority-off` ("The authority's key off the server", under "Data stack and its networks").
5. `bash ~/gmshield-ci/runner/tests/stack_check.sh left`: every row PASS. Then the whole check: every
   certificate row passes as before.

## Setup

1. `sudo bash deploy/install-server.sh` (Docker buildx, `ci.slice`, the poller service and timer).
2. Clone this repo to `~/gmshield-ci/runner`; copy `sonarqube/compose.yaml` to
   `~/gmshield-ci/sonarqube/` with a `.env` holding `SONAR_DB_PASSWORD`; run
   `python3 -m gmshield_ci sonar-setup`, then `python3 -m gmshield_ci selftest`.
3. Tests: `python3 -m unittest -v` (gates, parsers, `encrypt-volume.sh`, `secure-ollama.sh`, `secure-network.sh`,
   `secure-host.sh`, `install-backups.sh` and `install-monitor.sh` against stubs, `certs.sh`, `data-credentials.sh` and
   `backup-secrets.sh` with the real openssl, the backup and restore test against fakes of docker, restic and SMTP,
   the monitor against fakes of docker, systemctl, df, openssl, psql and SMTP), `bash tests/e2e.sh` (full pipeline against a
   throwaway local repo, about 30 minutes).
   The runner runs the unit tests of a new `main` before it updates itself, within `SELF_TEST_SECONDS`
   (`gmshield_ci/pipeline.py`); past that the runner keeps its old version and the run fails with
   "timed out" at the end of `self-update.log`. The modules that drive a script through stub tools run
   their tests side by side (`tests/parallel.py`): a new module of that kind opts in the same way.

Pinned tool versions and digests: [`tools.toml`](tools.toml). Watched repositories: [`repos.toml`](repos.toml).

## License

The code is under the MIT License: see [LICENSE](LICENSE). The SRD 5.2.1 excerpts in `quality/sm1/` and `quality/sm2/` stay under CC-BY-4.0: see each folder's `ATTRIBUTION.txt`.
