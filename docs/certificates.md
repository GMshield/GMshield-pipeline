# Certificates and the private authority

GMshield's services talk to each other over TLS with certificates from a private authority kept on the server. This page covers `deploy/certs.sh`: issuing and renewing the leaves, the backend's HTTPS, keeping the authority's key off the server between renewals, and replacing the whole authority. A deploy warns about a certificate that expires within 30 days ([deployment.md](deployment.md#deploy-and-rollback)), and so does the monitor (`cert.expiring`, [monitoring.md](monitoring.md)). The certificates of a staging copy are throwaway ones made for the run ([pipeline-contract.md](pipeline-contract.md), `certs`).

## Certificates

`bash deploy/certs.sh issue` creates the private authority in `~/gmshield-ci/ca/`
(mode 700, mounted nowhere) and a 365-day leaf for `postgres`, `redis` and `qdrant` in
`~/gmshield-ci/certs/<service>/` (`tls.crt`, `tls.key`, `ca.crt`); `worker` and `frontend` get `ca.crt`
only. Clients verify the chain and the host name. `issue --renew` replaces the leaves (then `stack.sh
up` again); `check` warns about anything expiring within 30 days and always exits 0. `pending` changes
nothing: it prints one line for each thing `issue` would create or replace (the authority, a leaf, a
folder's `ca.crt`) and exits 1, or says that nothing is pending and exits 0. It asks the questions `issue`
asks, so it shows what a merge added (a new leaf, a new client folder) before anything is written; the
modes `issue` also sets are not looked at.

## The backend serves HTTPS only

`certs.sh issue` also puts a 365-day leaf named
`gmshield-backend` in `~/gmshield-ci/certs/backend/`. Its key is mode 644: the backend runs as uid 10001
with no capability and reads the file as mounted, and on the host the folder `certs/` is mode 700, so only
roberto and root reach it. The backend's contract sets `GMSHIELD_HTTPS_PORT=8443`, and the backend refuses
to start without the leaf. Outside test mode it serves HTTPS only
(TLS 1.3, nothing on 8080; the release of 2026-12-07 still served HTTP on 8080 beside it), and its contract has `port = 8443` and
`health_scheme = "https"`. The frontend and the worker call `https://gmshield-backend:8443` and verify it
against their `ca.crt`; so does every probe of the pipeline: the deploy's health check (`ca.crt` of the
backend's folder), the monitor's `app.down`, `stack_check.sh`, SM-2, SM-1 and the sample library. ZAP scans
`https://gmshield-backend:8443` after a deploy; it does not verify the target's leaf, so it needs no `ca.crt`
(the health probe before it does). Test mode keeps HTTP 8080 beside 8443 for its fixed stand-in addresses
(`http://stand-in-backend:8080`): staging, the end-to-end test and the SM-1 leak test use them.
Each attempt of a readiness probe (staging, the end-to-end test, the deploy's health check) ends after 10
seconds (`curl -m 10`, `stages.PROBE_ATTEMPT_SECONDS`), as the monitor's does: on 2026-12-10 the backend
accepted an HTTPS request that arrived as its listener opened and never answered it (`Zip file closed` at
start), and an attempt without a limit held the probe until the run failed "not healthy within 180s".

Setting it up on a server, in order:

1. `bash deploy/certs.sh issue`, before the release of the first backend that sets the port (without the
   leaf that deploy fails and rolls back).
2. `bash deploy/data-credentials.sh`. It writes only `https://gmshield-backend:8443` as `GMSHIELD_BACKEND_URL`
   in `frontend.env` and `worker.env`, and moves the old default `http://gmshield-backend:8080` to it. An
   address edited by hand is kept.
3. The frontend and the worker take the new address when their container is created again, at their next
   release (a container keeps the settings it was created with). A rollback restores the previous
   container with the address it had.
4. The move to HTTPS only goes in this order: this pipeline first (its probes use HTTPS, which a backend that
   serves both ports already answers), then the release of the backend that serves HTTPS only. Between the two,
   `bash tests/stack_check.sh` passes every row but the 8080 row ("gmshield-backend:8080 still answers ...");
   after the backend's release every row passes. `bash tests/stack_check.sh https`
   runs the backend's HTTPS rows alone, in seconds. A rollback of the HTTPS-only backend restores the previous
   container, which serves both ports, so every probe still passes.

Renewing the backend's leaf (`issue --renew`) takes effect at the backend's next start:
`docker restart gmshield-backend`.

## The authority's key off the server

`~/gmshield-ci/ca/ca.key` signs every leaf and is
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
  way out is a new authority and new leaves for every service and client: `certs.sh authority-new`
  ([The private authority](#the-private-authority)), which never needs the old key. The backups (the database and
  the files volume) never include `~/gmshield-ci/ca`, so
  they hold no copy either: keep the entry with the vault keys' copy.

## The private authority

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
   "Pause CI first" under [Replacing secrets](secrets.md#replacing-secrets): a run in the middle makes a redeploy answer "try again").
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
cause is fixed, as in "When a step fails or stops" ([Replacing secrets](secrets.md#replacing-secrets)); a rollback brings back a container that trusts nothing it can
reach, so the way out is forward.

*What was tested.* `tests/test_certs.py`, with the real openssl in a throwaway home: the key on the server and off
it, a refused confirmation (no terminal without `--yes`, a word other than `replace` from a terminal), no
authority yet, an `openssl` that fails while staging, a swap killed half-way and finished by a rerun, the modes
afterwards, no file holding the old key, and `authority-off` and `authority-on` with the new key. Not run against
the live stack: `tests/stack_trial.sh` does not replace its authority.
