# Pipeline contract

What an application repository provides so that the pipeline can build, test, scan and deploy it: the stages of its `Dockerfile` and the options of `.gmshield/pipeline.toml`. The template ([`templates/pipeline.toml`](../templates/pipeline.toml)) documents each option and its default; this page is the reference for what the pipeline does with them, including the signed-in DAST scan, the log allowance and test mode. How a container is deployed, rolled back and redeployed is in [deployment.md](deployment.md).

## Dockerfile stages

Each app repository describes itself in `.gmshield/pipeline.toml` (template:
[`templates/pipeline.toml`](../templates/pipeline.toml)) and builds with a multi-stage `Dockerfile`:

| Stage | Purpose |
|---|---|
| `test` | Runs the unit tests; a failing test fails the build |
| `test-reports` (optional) | `FROM scratch` stage whose files are exported to the artifacts and to SonarQube (`.gmshield-reports/`) |
| `[test].target` (optional) | Integration tests, run as a container beside throwaway services |
| `[[staging.companions]]` targets (optional) | Run beside the app in staging, e.g. a stand-in backend |
| last stage | The production image |

Runtime secrets live only on the server, in `~/gmshield-ci/secrets/<service>.env` (mode 600),
and are injected at deploy time. Nothing secret goes in git. For the backend, the worker and the frontend, the
secrets of the app's list reach the production container as files, the rest of the file as variables
([Secrets as files](secrets.md#secrets-as-files)).

## Options of `.gmshield/pipeline.toml`

Every option is optional, and with every default the containers start exactly as they did before
these options existed. The template documents each option and its default; in short:

| Table | Options | What they do |
|---|---|---|
| `[service]` | `port`, `health_path` | Integer 0-65535; a URL path of letters, digits and `._~%:@+,;=/-` (an optional `?query` may add `&`). `[dast].path` follows the same rule. |
| | `health_scheme` | `"https"`: probes verify the app with `curl --cacert /certs/ca.crt` (only the CA certificate is mounted into the probe). Needs `certs = true`. |
| `[deploy]` | `memory`, `cpus` | Limits, in production and staging alike. `memory` such as `"512m"`, at least `6m`; `cpus` from 0.01 to 64 (normalised, e.g. `"1.50"` -> `1.5`). |
| | `pids_limit` | The processes and threads the container may hold (`docker --pids-limit`), a whole number from 16 to 32768, in production and staging alike. Every container has one: without the key it is 1024. |
| | `slice` | Production cgroup slice: `containers.slice` or `ai.slice`. Staging always runs in `ci.slice`. |
| | `networks` | Production networks: created on the first, `docker network connect` to the rest, then started. Probes and ZAP join the first only. Every network is checked first; a missing one fails the deploy and production is not touched. |
| | `read_only`, `user`, `cap_drop`, `tmpfs` | Hardening, in production and staging alike; any of the first three adds `--security-opt no-new-privileges` |
| | `mounts` | `{ name, target, read_only }`: the source is a name, never a host path. Production: the Docker named volume `gmshield-<service>-<name>`; staging: a throwaway volume of the run (`gmshield-ci-<run>-<service>-<name>`, carrying the run's label, removed afterwards and by crash cleanup). Docker fills a new volume from the image's folder at `target`, owner included, so the image should create that folder owned by its user. Two mounts, tmpfs entries or the certificates may not share a target, and no target may be `/`. |
| | `certs` | Production: the service's own folder `~/gmshield-ci/certs/<service>/` (`tls.crt`, `tls.key`, `ca.crt`; never another service's key or the CA key) read-only at `/run/gmshield/certs` (beside it, for a service on the secret lists, its container's own secrets folder at `/run/gmshield/secrets`: [Secrets as files](secrets.md#secrets-as-files); the env file's other lines are variables); a missing folder (or, with `"https"`, a missing `ca.crt` in it) fails the deploy before production is touched. Staging: a throwaway CA and leaf (`ca.crt`, `tls.crt`, `tls.key`, for `app` and `<service>`) made with `openssl` for that run; the private authority never enters `ci.slice`. |
| `[dast]` | `path`, `openapi` | Where ZAP starts crawling; or, with `openapi` (e.g. `/v3/api-docs`), an API scan of that description on develop. |
| | `auth_header` | One header line `"Name: value"` (an HTTP token as the name, printable ASCII as the value, no line break) that ZAP adds to every scan request, passed to the ZAP container as `ZAP_AUTH_HEADER=<name>` and `ZAP_AUTH_HEADER_VALUE=<value>`. The value goes through the docker CLI's environment and is never printed (not in errors, command lines or the stage summary). Only a public test-mode value belongs here, e.g. the backend's test-mode frontend credential, so that the API scan reaches the controllers instead of meeting 401s. `""` or absent: no header. |
| | `public_url` | The app's public address, `"https://<host>"` (a lower-case dotted host name, no port, path or query; a trailing `/` is dropped), for the main run's scan of it ([The public address](public-address.md#the-public-address)). Absent: no such scan. |
| `[dast.sign_in]` | `kind`, `header`, `check_path`, `keep_out` | Develop's active staging scan signs in (see "Authenticated scans" below); never production. `kind`: `"google-stand-in"` (a new account through the backend's test-mode Google stand-in; its session goes as `X-Session-Token`) or `"header"` (the fixed line `header`, `"Name: value"` as `auth_header`, e.g. a stand-in's session cookie; required with `"header"`, refused with `"google-stand-in"`, never printed). `check_path` (required): a URL path that answers 200 only when signed in. `keep_out`: URL paths without a query that ZAP requests without the session (sign-out, renewal, account deletion); default `[]`. A `Cookie` header replaces the whole Cookie header, so the app's other cookies are not sent. `keep_out` ignores the HTTP method (a kept-out path is left out for GET as for DELETE), and the kept-out paths are scanned signed out. An unknown key or a wrong value is refused, naming the key, never the value. Absent: the scan runs signed out. |
| `[staging]` | `env` | Added over `[deploy].env` in staging only |
| | `services` | `postgres` and/or `redis`, started on the run's internal network under those names and ready (`pg_isready`, `redis-cli ping`) before the app starts |
| | `companions` | `[[staging.companions]] target, alias`: that Dockerfile stage (it must exist) is built and run beside the app as a stand-in, with `GMSHIELD_MODE=test` but without the contract's limits and hardening |
| `[nfr1]` | `seed_path`, `readback_path` | The NFR-1 gate on develop: the routes through which the pipeline stores its known text and reads it back (`POST` `seed_path`, `GET` `readback_path` with `{id}` replaced). Needs `[service].port`. Without the table: skipped. Details: [NFR-1 at rest](product-tests.md#nfr-1-at-rest). |
| `[test]` | `target`, `services` | Integration tests on develop (full run, after the image): the stage (it must exist) runs on an internal network beside its services, exit 0 passes, limit `limits.integration_tests` (1800 s). No target: skipped. |

Env keys (`[deploy].env`, `[staging].env`) must be variable names (`[A-Za-z_][A-Za-z0-9_]*`).

## Log allowance

The production container of each of the three apps (the containers built from a contract) is
created with `--log-driver json-file --log-opt max-size=50m --log-opt max-file=5` (`PROD_LOG_DRIVER` and
`PROD_LOG_OPTS` in [`gmshield_ci/config.py`](../gmshield_ci/config.py)): Docker keeps its last
5 log files of 50 MB each, 250 MB a container, where the server's default is 3 files of 10 MB. The driver is set
for the container, so the two options hold whatever the daemon's default driver is; the daemon's settings are
untouched. There is no contract key for it. The data services, the CI services and staging containers keep the
daemon's default. A container keeps the allowance it was created with, so each app gets it at its next release:
`docker inspect --format '{{.HostConfig.LogConfig}}' gmshield-backend` then shows
`{json-file map[max-file:5 max-size:50m]}`. The logs stay on the server only.

## Authenticated scans

With `[dast.sign_in]`, develop's DAST stage signs the staging copy in after its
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

## Test mode

The pipeline alone sets `GMSHIELD_MODE=test`, in the staging copy, its companions and
the integration tests; a contract that names `GMSHIELD_MODE` in any env table is refused. The
throwaway services use fixed credentials that match GMshield-backend's `application-test-mode.yaml`:
Postgres at `postgres:5432` with database and user `gmshield` and password `gmshield-test-mode`; Redis
at `redis:6379` without a password. Their images are pinned in `tools.toml`; they join only the run's
internal network, carry the run's label, keep their data in memory, and are removed when the stage
ends (and by the crash cleanup, which also removes the run's labelled volumes and companion and
integration-test images). Never asked for: host paths, `--privileged`, `--cap-add`, host
networking.
