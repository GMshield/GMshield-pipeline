# Installation and server setup

How the pipeline and the data stack are put on roberto-server for the first time, in order, and how the pipeline's own tests are run. The pieces installed separately have their own pages: the encrypted volume ([encrypted-volume.md](encrypted-volume.md)), the backups ([backups.md](backups.md#install)), the monitor ([monitoring.md](monitoring.md#install)) and the dashboard ([operations.md](operations.md#dashboard-on-the-servers-screen)).

## Setup

1. `sudo bash deploy/install-server.sh` (Docker buildx, `ci.slice`, the poller service and timer).
2. Clone this repo to `~/gmshield-ci/runner`; copy `sonarqube/compose.yaml` to
   `~/gmshield-ci/sonarqube/` with a `.env` holding `SONAR_DB_PASSWORD`; run
   `python3 -m gmshield_ci sonar-setup`, then `python3 -m gmshield_ci selftest`.

Pinned tool versions and digests: [`tools.toml`](../tools.toml). Watched repositories: [`repos.toml`](../repos.toml).

## First deploy of the data stack

First deploy, in order (on roberto-server, as roberto, unless it says otherwise):

1. `bash deploy/certs.sh issue`
2. `bash deploy/data-credentials.sh` (rerun it after pulling a version that adds a secret, such as
   `GMSHIELD_FRONTEND_CREDENTIAL` or `GMSHIELD_WORKER_CREDENTIAL`, before
   deploying the backend that needs it)
3. Put the Azure key in with `bash deploy/data-credentials.sh set GMSHIELD_AZURE_OPENAI_API_KEY` (it asks for
   the value without showing it; [A provider's secret](secrets.md#a-providers-secret)), and add
   `GMSHIELD_AZURE_OPENAI_BASE_URL=https://<resource>.openai.azure.com/openai/v1/` by hand to
   `~/gmshield-ci/secrets/worker.env` (mode 600 stays). On a first deploy, ignore the NEXT lines `set` prints:
   there is no container to redeploy yet, and the deploy creates each one with its env file. Each model provider's key is optional
   (`GMSHIELD_ANTHROPIC_API_KEY` and `GMSHIELD_OPENAI_API_KEY` are the others), the worker refuses to start
   without at least one, and an Azure key without its base URL is refused; the backend's
   `GMSHIELD_MODEL_PROVIDER` (default `azure-openai`) chooses the provider. Remove a placeholder key the worker
   does not really hold: the worker states every provider it has a key for. Fill `GMSHIELD_GOOGLE_CLIENT_ID` by
   hand in `~/gmshield-ci/secrets/backend.env`, and `GMSHIELD_GOOGLE_CLIENT_SECRET` with
   `bash deploy/data-credentials.sh set GMSHIELD_GOOGLE_CLIENT_SECRET`, from a Google OAuth
   client whose redirect URI is the backend contract's `GMSHIELD_PUBLIC_URL` followed by
   `/auth/google/callback` (`http://localhost:3000/auth/google/callback`, through the SSH tunnel to the
   frontend); the backend refuses to start without them. Before turning on password sign-up
   (`GMSHIELD_PASSWORD_SIGN_UP=true`), fill `GMSHIELD_MAIL_APP_PASSWORD` the same way
   (`set GMSHIELD_MAIL_APP_PASSWORD`) with an app
   password of `resenhasecretarpg@gmail.com` (Google account, 2-Step Verification, App passwords; the spaces
   Gmail shows may stay); the backend mails through `smtp.gmail.com:587` (STARTTLS) and refuses to start with
   sign-up on and no app password.
4. `bash deploy/stack.sh up` (also after `certs.sh issue --renew` or a new account list: it recreates
   each service whose certificates, accounts or start script changed since the last successful `up`, then
   restarts the backend if it is running, as [data-stack.md](data-stack.md#restarting-the-apps-after-up) describes)
5. `sudo bash deploy/secure-ollama.sh apply`
6. On the workstation: in `~/.ssh/config`, change the Ollama forward of `roberto-server` to
   `LocalForward 11434 172.30.5.1:11434` (Ollama no longer listens on 127.0.0.1).
7. `sudo bash deploy/secure-network.sh plan`, then `apply`, from an SSH session on the LAN; open a second
   session before closing that one.
8. `bash deploy/secure-host.sh plan`, then `sudo bash deploy/secure-host.sh apply`; open a second session
   before closing that one. Delete what it lists in `/var/crash`. The script does not reboot: until the
   next reboot the 512 MB stay reserved for the crash kernel, and the check below shows one SKIP row for
   this boot's command line. The reboot is yours to schedule; afterwards that row passes.
9. `bash tests/stack_check.sh`: every row of its checks against the live stack
   (`tests/stack_trial.sh [backend image]` runs the same checks against a throwaway copy of the stack,
   then `tests/qdrant_owner_trial.sh`: Qdrant on a volume the previous setup wrote, and back). These kinds of
   row keep the check honest about the server:
   - *The apps' health.* The backend's and the frontend's health addresses must answer from inside their
     networks (`gmshield-app`, `gmshield-edge`; the names, addresses and the backend's `ca.crt` are the
     monitor's, `HEALTH` in `gmshield_ci/monitor.py`): every other row can pass while an app is down. An app that is not deployed
     is a SKIP, and against a trial copy, which has nothing to do with production's apps, the rows are one
     SKIP.
   - *Replaced credentials.* For each app, the value its container was created with
     (its file in the container's mounted secrets folder, or `docker inspect` for a name not on the list or a
     container created before its secrets were files; never printed) against the value in its env file, for the two service credentials and
     the Postgres, Redis and Qdrant ones. Equal, the service must accept it. Different, the app still holds a
     replaced value: the service must refuse that one and accept the file's (two PASS rows), and the container
     is a FAIL row with the `redeploy` command. A service that does not answer is a FAIL of its own, never a
     "refused". A NOTE names each line of the env file that the container was not created with (a value
     replaced or added since, the credential just rotated included): what a redeploy would give it besides.
     Only that is compared: not a key removed from the file, the certificates or the container's options (a
     secret left empty in the file has no file, as the app reads it, and is no change).
   - *Secrets as files.* For each app's production container: no name of its
     secret list in its environment, and its secrets folder mounted read-only at `/run/gmshield/secrets`. A
     container created before is two FAIL rows with its `redeploy` command; one not deployed is a SKIP, and
     against a trial copy the rows are one SKIP. Names only.
   - *The data stack's secrets as files.* For `postgres`, `redis` and `qdrant` (a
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
     ([certificates.md](certificates.md#the-backend-serves-https-only)); that section then reports a FAIL, once.
   - *Secrets left behind.* A FAIL while `~/gmshield-ci/ca/ca.key` is on the server, a
     temporary `.ca.key.*` is beside it, or an old copy (`*.bak`, `*.old`, `*.orig`, `*.save`, `*~`) is in
     `~/gmshield-ci/secrets` or at the top of `~/stack`, and when one of these folders cannot be read (names only);
     `bash tests/stack_check.sh left` runs these four rows alone. With the key away every certificate row passes as before, the rerun of `certs.sh issue` included;
     `tests/stack_trial.sh` takes its throwaway authority's key off (`certs.sh authority-off`, pasting the key
     file) before its first check, so the trial proves it.

## The pipeline's own tests

- `python3 -m unittest -v`, from the repository's root: the unit suite. It covers the gates and parsers;
  `encrypt-volume.sh`, `secure-ollama.sh`, `secure-network.sh`, `secure-host.sh`, `install-backups.sh` and
  `install-monitor.sh` against stubs; `certs.sh`, `data-credentials.sh` and `backup-secrets.sh` with the real
  openssl; the backup and restore test against fakes of docker, restic and SMTP; and the monitor against fakes of
  docker, systemctl, df, openssl, psql and SMTP.
- `bash tests/e2e.sh`: the full pipeline against a throwaway local repo, on roberto-server, about 30 minutes.
- `bash tests/stack_check.sh`: the live stack on roberto-server, row by row (step 9 above).
  `tests/stack_trial.sh [backend image]` runs the same checks against a throwaway copy of the stack, and
  `tests/qdrant_owner_trial.sh` proves Qdrant's change of owner on a throwaway volume.

The runner runs the unit tests of a new `main` before it updates itself, within `SELF_TEST_SECONDS`
(`gmshield_ci/pipeline.py`); past that the runner keeps its old version and the run fails with
"timed out" at the end of `self-update.log`. The modules that drive a script through stub tools run
their tests side by side (`tests/parallel.py`): a new module of that kind opts in the same way.
