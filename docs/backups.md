# Backups and the restore test

The nightly backup of the database and the files volume into an encrypted restic repository, the restore test that proves each night's backup can be read, their exit statuses, codes and alerts, and how both are installed. Replacing the backup password is in [secrets.md](secrets.md#the-backup-password); the restore test needs the sample library ([product-tests.md](product-tests.md#the-sample-library)); the manual restore procedure and the off-server key copy are in `INFRASTRUCTURE.md` (workspace documentation, outside this repository).

## What runs every night

Every night (03:30 America/Sao_Paulo, `gmshield-backup.timer`; a missed night runs at the next boot) the
service `gmshield-backup` runs two commands, each holding `state/backup.lock`:

1. `python3 -m gmshield_ci backup` ([`gmshield_ci/backups.py`](../gmshield_ci/backups.py)) writes one run,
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
   from its official image, pinned in [`tools.toml`](../tools.toml); only the off-site steps have a network.
2. `python3 -m gmshield_ci restore-test` restores the newest complete run into a throwaway: an internal
   Docker network (no outbound, no production network), a new Postgres and Redis, the database through
   `psql -v ON_ERROR_STOP=1`, the files into a new volume, and a copy of the current ledger. It then starts
   the backend from the backup's image (its id from the manifest; the tag only when that id is gone) with
   production's vault keys (`GMSHIELD_VAULT_PREVIOUS_MASTER_KEY` too while `backend.env` holds one: "The vault's
   master key" under "Replacing secrets", [secrets.md](secrets.md#the-vaults-master-key)), dummy Google and mail settings, no
   worker and no Qdrant, in its restore-check mode (`GMSHIELD_RESTORE_CHECK`, see the backend's README):
   Flyway and the ledger's replay run as at any start, then every passage and file piece of the sample
   library is decrypted as its reserved owner, the counts compared with the manifest, and every account
   the ledger confirms must be `deleting` or gone. Everything it creates carries `gmshield.scratch=1` and
   `gmshield.restore-test=<id>` and is removed at the end, passed or failed. It waits up to an hour for a
   pipeline run to end (the poll lock), so it never competes with CI for the 4 CPUs.

## Exit statuses and journal lines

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

## Time limits

Time limits: every step has its own (`gmshield_ci/backups.py`: the dump 1 h, bounded inside the `postgres`
container too, the files 1 h, the copy to R2 2 h, each prune 30 min, the restore test's database and files
1 h each, the restore check 15 min); at worst they add up to about 5.7 h for `backup` and 4.6 h for
`restore-test` (one hour of it waiting for a pipeline run). The service's `TimeoutStartSec` is 11 h. A
night missed while the server was off runs at boot: the backup waits up to 5 minutes for `postgres` and
`gmshield-backend` before it fails `postgres_unavailable`.

## Cases and codes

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

## Alerts

Alerts go by mail from the Resenha Gmail sender (`resenhasecretarpg@gmail.com`, the app password
`GMSHIELD_MAIL_APP_PASSWORD` of `backend.env`) to `GMSHIELD_BACKUP_ALERT_TO`: the event, the code and the
ids and counts of its line, never a key, a password, a username, an email address or library content. A
mail that cannot be sent is the line `alert.not_sent`.

## Install

Once, after this repo is on the server: `bash deploy/backup-secrets.sh` (as roberto, no
sudo) writes `~/gmshield-ci/secrets/backup.env` (mode 600: a generated `GMSHIELD_BACKUP_PASSWORD`, which
this script never replaces: `backup-password begin` and `finish` do, "The backup password" under "Replacing
secrets", [secrets.md](secrets.md#the-backup-password); and the alert address); then `sudo bash deploy/install-backups.sh` (the service, the timer, the
pinned restic image; `--remove` takes the units away and keeps the repository). Copy the vault keys and
`GMSHIELD_BACKUP_PASSWORD` off the server as `INFRASTRUCTURE.md` ("Key copy") says: without them no backup
can be read. How to restore: `INFRASTRUCTURE.md`, "Restore from a backup".

## Off-site, later

Create an R2 bucket and an API token with Object Read & Write on that bucket only, then
`bash deploy/backup-secrets.sh --offsite` (it asks the endpoint, the bucket, the key id and the secret; run it
again for a new token or bucket). The next backup creates the off-site repository and copies every local
snapshot into it. Copy the R2 token off the server too.
