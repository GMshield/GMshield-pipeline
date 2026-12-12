# Secrets

Where the secrets of GMshield live on the server, how they reach the containers, which script writes them, and the procedure to replace each one: the generated credentials, a provider's secret, the backup password, the vault's keys and the tunnel token. The private authority's key is in [certificates.md](certificates.md); the data stack's own secret files are in [data-stack.md](data-stack.md#the-data-stacks-secrets-as-files). `INFRASTRUCTURE.md` and `LAUNCH-READINESS.md`, which some steps name, are in the workspace documentation, outside this repository.

Runtime secrets live only on the server, in `~/gmshield-ci/secrets/<service>.env` (mode 600), and are injected at deploy time. Nothing secret goes in git.

## Secrets as files

An environment variable shows in `docker inspect`, sits in
`/proc/1/environ` and is inherited by every child process. So when the pipeline creates a production container
(deploy, `redeploy`, and the container a rollback brings back was created the same way), it splits
`~/gmshield-ci/secrets/<service>.env`, reading it as `docker --env-file` does:

- each name on the service's secret list (`SECRET_FILES` in `gmshield_ci/config.py`, equal to the app's own:
  the backend's `StartupSettings.SECRETS`, the worker's `FILE_SECRETS`, the frontend's
  `GMSHIELD_FRONTEND_CREDENTIAL`) becomes a file of that name holding the value and one line feed, in a new
  folder for that container, `~/gmshield-ci/run-secrets/<service>-<run>-<random>/`, mounted read-only at
  `/run/gmshield/secrets` (the apps read it since the 2026-12-07 release). An empty value writes no file,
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

*Once, for a container created before its secrets were files:* each app takes the change at its next deploy or redeploy. That first deploy or
redeploy keeps aside a container created with variables: if it rolls back, the container that comes back holds
its secrets in its environment again, and the "Secrets as files" rows of `stack_check.sh` fail until another
redeploy passes. Pause CI and create the three again, the backend first, then check (all as roberto on
roberto-server). Stop at a redeploy that fails or rolls back: leave CI paused, read the `deploy.log` (and
`deploy-app.log`) of the run it names before going on with the next app.

```bash
touch ~/gmshield-ci/PAUSED      # then wait until `systemctl is-active gmshield-ci` answers inactive
cd ~/gmshield-ci/runner && git log -1 --oneline   # the runner has updated itself
python3 -m gmshield_ci redeploy backend       # exit 1 (failed or rolled back): stop here, CI stays paused
python3 -m gmshield_ci redeploy worker        # the same after each
python3 -m gmshield_ci redeploy frontend
bash ~/gmshield-ci/runner/tests/stack_check.sh    # every row passes, the "Secrets as files" ones included
rm ~/gmshield-ci/PAUSED
```

The site is down while the backend is created again (about a minute), as at any redeploy of it.

## Credentials

`bash deploy/data-credentials.sh` writes each secret once (32 random bytes, mode 600, never printed; a rerun says
`already done`). A plain run never replaces a value; `rotate <name>` replaces one credential
([Replacing secrets](#replacing-secrets)), `rotate vault-master-key` and `finish vault-master-key` the vault's
master key. (Architecture decision AD-23.)

- **The stack's own** go in `~/stack/.env`.
- **The clients'** go in `~/gmshield-ci/secrets/<service>.env`:
  - `GMSHIELD_VAULT_MASTER_KEY` and `GMSHIELD_VAULT_INDEX_KEY` (Base64), the backend's. A plain run never replaces
    an existing vault key, since data encrypted under it would be lost; the master key is replaced only by
    `rotate vault-master-key` and `finish vault-master-key`, the index key never
    ([The vault's master key](#the-vaults-master-key), [The vault's index key](#the-vaults-index-key)). Copy them
    off the server once, as `INFRASTRUCTURE.md` ("Key copy") says.
  - `GMSHIELD_GOOGLE_CLIENT_ID=` and `GMSHIELD_GOOGLE_CLIENT_SECRET=`, empty placeholders in `backend.env`, which
    Dalton fills by hand and the script never overwrites.
  - `GMSHIELD_MAIL_APP_PASSWORD=`, an empty placeholder the same way, for the Gmail app password of
    `resenhasecretarpg@gmail.com`, the one sender of every account mail, needed before
    `GMSHIELD_PASSWORD_SIGN_UP=true`.
  - `GMSHIELD_FRONTEND_CREDENTIAL`, one random secret written to both `backend.env` and `frontend.env`: the
    frontend sends it as `Authorization: Bearer` on every `/api/v1` call and the backend refuses any call without
    it; the script stops when the two files hold different values.
  - `GMSHIELD_WORKER_CREDENTIAL`, the same way, written to both `backend.env` and `worker.env`: the worker sends
    it as `Authorization: Bearer` on every `/internal/v1` call.
- **The Redis accounts** go in `~/stack/redis-users.acl` (SHA-256 hashes).

What each data service accepts:

- Postgres: role `gmshield_backend` owns database `gmshield`, over `hostssl` with SCRAM only; the superuser `rpg`
  logs in only on the container's socket (`docker exec -u postgres postgres psql -U rpg`).
- Redis: TLS only, `default` off; `backend` on `gmshield:*`; `worker` limited to `AUTH HELLO PING XREADGROUP XACK
  XAUTOCLAIM XCLAIM XPENDING` on the two work streams (the backend creates the group `workers`); `probe` (the
  health check) to `PING`.
- Qdrant: one API key, held by the worker.

## Replacing secrets

This section first covers the credentials `deploy/data-credentials.sh` writes: two commands replace one, with no
hand edit and no release. After them come the secrets a provider issues ([A provider's secret](#a-providers-secret)),
the backup password ([The backup password](#the-backup-password)), the vault's keys and the tunnel token
([The tunnel token](#the-tunnel-token); `LAUNCH-READINESS.md`, "Tunnel token"). The private authority and every
leaf are replaced as [certificates.md](certificates.md#the-private-authority) says. On roberto-server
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
  from the image it runs, with its env file as it is now ([Redeploy](deployment.md#redeploy)): its secrets in a new
  folder of files, the rest as variables ([Secrets as files](#secrets-as-files)).

**What leaked, what to rotate.** By the file that was exposed:

| Exposed | Rotate | Not replaced here |
|---|---|---|
| `~/gmshield-ci/secrets/backend.env` | `db-password`, `redis-backend`, `frontend-credential`, `worker-credential`, and `vault-master-key` with its own steps ("The vault's master key") | The vault's index key ("The vault's index key": a written procedure with downtime, no command). The Google client secret and the Gmail app password are replaced at the provider, then `set` ("A provider's secret") |
| `~/gmshield-ci/secrets/worker.env` | `redis-worker`, `qdrant-key`, `worker-credential` | The Azure key is replaced at the provider, then `set` ("A provider's secret") |
| `~/gmshield-ci/secrets/frontend.env` | `frontend-credential` | |
| `~/stack/.env` | `redis-probe`, `qdrant-key` | The Postgres superuser's password: it has no network login |
| `~/stack/redis-users.acl` | `redis-backend`, `redis-worker`, `redis-probe` | The file holds SHA-256 hashes of 32 random bytes, not the passwords; rotate when the folder was exposed, not for the hashes alone |
| `~/gmshield-ci/secrets/backup.env` | | `backup-password begin`, then `finish` ("The backup password"); the R2 token, when the off-site copy is set: a new token in Cloudflare, `bash ~/gmshield-ci/runner/deploy/backup-secrets.sh --offsite`, then the old token deleted |
| `~/stack/cloudflared.token` | | Cloudflare's "Rotate token" (`LAUNCH-READINESS.md`, "Tunnel token") |
| `~/gmshield-ci/ca/ca.key` | | The whole authority and every leaf: `certs.sh authority-new` ([The private authority](certificates.md#the-private-authority)). Between renewals the key is not on the server ([The authority's key off the server](certificates.md#the-authoritys-key-off-the-server)) |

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
again once: Compose reads nothing of `~/stack/.env` for it, and `up`'s stamp
covers both the account list and the secret file. So, as an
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
  container ([Redeploy](deployment.md#redeploy)). Running it inside `tmux` or `screen` avoids this.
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

### A provider's secret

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

### The backup password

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

### The vault's master key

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
`~/gmshield-ci/state/backups/history.jsonl`) with a backend image that reads a previous master key (the 2026-12-07 release or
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

The monitor mails `vault.master_key_mismatch` and `vault.master_rewrap_failed` at once ([Security events](monitoring.md#security-events)),
like `vault.data_key_failed`, which also follows a mismatch for each account it touches.

*During the window* (from step 2 to step 5): the nightly restore test passes `GMSHIELD_VAULT_PREVIOUS_MASTER_KEY`
to its throwaway backend whenever `backend.env` holds one, so a backup made before the rotation still checks.
A rollback, or a redeploy whose health check fails, brings back the previous container: created before step 4,
it holds the old key alone and cannot open the data keys already re-wrapped (the monitor mails the mismatch).
Redeploy again (step 4); never roll back to a backend release older than the one of 2026-12-07: an older one reads no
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
launch plan (`LAUNCH-READINESS.md`, "Tunnel token"): Cloudflare's "Rotate token" with "Also disconnect
existing replicas", the new token into the file, `cloudflared` restarted, and exactly one connector checked.

**Not here.** The vault's index key has no command ("The vault's index key", above). The Postgres
superuser's password is never replaced: it has no network login. The private authority
(`~/gmshield-ci/ca/ca.key`) is replaced whole, with every leaf ([The private authority](certificates.md#the-private-authority)).

### Secrets left behind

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
4. **The authority's key:** `certs.sh authority-off` ([The authority's key off the server](certificates.md#the-authoritys-key-off-the-server)).
5. `bash ~/gmshield-ci/runner/tests/stack_check.sh left`: every row PASS. Then the whole check: every
   certificate row passes as before.
