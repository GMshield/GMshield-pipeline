# Monitoring and alerts

The monitor that checks the server every 5 minutes and mails when something is wrong: its checks, the security events it reads from the backend's log, the weekly image rescan, the rules for mails and reminders, what happens after a reboot, the lines it writes and how it is installed.

Every 5 minutes, and 2 minutes after each boot (`gmshield-monitor.timer`), the service `gmshield-monitor` runs
`python3 -m gmshield_ci monitor --once` ([`gmshield_ci/monitor.py`](../gmshield_ci/monitor.py)) as roberto in
`ci.slice`, also while CI is `PAUSED`. It only reads: restarts stay with `ai-healthcheck` and Docker's restart
policies. No new container runs for it but one short probe per app, and during a weekly rescan one Trivy container
per run. Two checks have their own section below the table: `security.events` ("Security events") and
`images.vulnerable` ("Weekly image rescan").

## The checks

| Code | Fails when | Part |
|---|---|---|
| `app.down` | `postgres`, `redis`, `qdrant`, `registry`, `gmshield-backend`, `gmshield-frontend` or `gmshield-worker` is missing, stopped, restarting or Docker-unhealthy; or the health URL of the backend (`https://gmshield-backend:8443/actuator/health` on `gmshield-app`, verified against `~/gmshield-ci/certs/backend/ca.crt`; `reason: ca_missing` without that file) or the frontend (`/api/health` on `gmshield-edge`) fails, probed once with `curl -m 10` from the ZAP image inside the app's network, as the deploy probes it (a probe Docker cannot start, exit 125 to 127, is the line `app.unknown`: not judged); a Docker that gives no container state at all is one problem | the container, or `docker` (`reason: docker_unanswered`) |
| `unit.down` | `ollama`, `gmshield-ci.timer`, `gmshield-dashboard`, `ai-healthcheck.timer` (and, once each is installed, `gmshield-backup.timer` and `gmshield-egress.service`, which loads the outbound filter before Docker) is not active, or `/srv/gmshield` is not mounted | the unit, or `/srv/gmshield` |
| `disk.full` | `/` or `/srv/gmshield` above 85% used (`/srv/gmshield` not mounted: not judged) | the mount, with `usedPercent` |
| `cert.expiring` | the authority or a leaf under `~/gmshield-ci/{ca,certs}` expires within 30 days, or cannot be read (`reason: unreadable`) | `authority` or the service, with `daysLeft` |
| `backup.missing` | `gmshield-backup.timer` is installed and `state/backups/history.jsonl` has no `backup.done` or no `restore_test.passed` in the last 26 hours (a timer installed less than 26 hours ago is not late yet); without the timer the check is skipped and the run's line says so | the missing event |
| `jobs.failing` | 3 or more jobs (all kinds together) reached `failed` in the last 60 minutes, read with `psql` in the `postgres` container (`JOBS_SQL`); Postgres unreachable or the query failed (psql exit 3): the line `jobs.unknown` with that reason, and the check is not judged (`app.down` covers postgres) | `jobs`, with the counts by kind and up to 10 job ids per kind |
| `security.events` | the backend's log of the last 60 minutes (`docker logs --since 60m gmshield-backend`) holds a watched event (the table below): one of the seven that count at once, or a threshold reached; a log that cannot be read (Docker slow or down, the container missing, the read past 60 s) is the line `security.unknown`, and the check is not judged | the event's name, with `count`, `windowMinutes` and `newest` |
| `reboot.required` | `/var/run/reboot-required` exists: an update (most often the kernel's, installed by `unattended-upgrades`) waits for a reboot. The monitor never reboots; mailed and reminded daily like any problem, cleared by the reboot | `server`, with `packages` from `reboot-required.pkgs` (names only, at most 20), or `unknown` when that file cannot be read |
| `images.vulnerable` | not a problem: the Monday rescan mails one weekly report, `images.report`, with every image's fixable critical and high vulnerabilities (below the security events); only `images.vulnerable:unjudged` is mailed as a problem | the report's day, with a row per image |

## Security events

The check `security.events`. The backend already logs what signals tampering or
an attack; this check reads those lines and mails their names and counts.

| Event in the backend's log | Means | A problem from |
|---|---|---|
| `vault.seal_failed` | a sealed field (one that grants power) does not match its signature | 1, at once |
| `vault.integrity_failed` | a stored value did not decrypt under its binding (entity, field, row, owner), or is not in the vault's format | 1, at once |
| `vault.data_key_failed` | an account's data key is missing or did not unwrap under the master key | 1, at once |
| `vault.master_key_mismatch` | at the backend's start, data keys opened under no master key it holds: the previous master key was removed before the re-wrap ended, or the wrong key was set ([The vault's master key](secrets.md#the-vaults-master-key)). Those accounts fail until the key is put back | 1, at once |
| `vault.master_rewrap_failed` | the start's re-wrap of the data keys under the current master key stopped with an error; the next start tries again | 1, at once |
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

## Weekly image rescan

The check `images.vulnerable`. Trivy scans an app's image when the pipeline
builds it; the rescan looks again at what runs, with the vulnerability database of the day.

- **What:** the images of `gmshield-backend`, `gmshield-frontend`, `gmshield-worker`, `postgres`, `redis`,
  `qdrant` and `cloudflared` (`RESCAN`), as each container runs it (its image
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

## Problems, mails and reminders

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
through the backups' alert channel ([`gmshield_ci/alerts.py`](../gmshield_ci/alerts.py), one sender and one address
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

## Journal lines and state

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

## Time limits

Time limits: one run at a time (`state/monitor.lock`; systemd starts no second one either); no check starts after
100 s and no mail after 190 s (what is left goes on the next run); the run stops itself at 250 s, and the unit's
`TimeoutStartSec` is 280 s, under the timer's 5 minutes. The log read is the last check and has 60 s, so started at
100 s it still ends before the mails' limit.

## Install

Once, after this repo is on the server and `backup.env` holds the alert address
([backups.md](backups.md#install)): `sudo bash deploy/install-monitor.sh` (the service, the timer, the pinned ZAP image; `--remove` takes the
units away and keeps `state/monitor`). Then `python3 -m gmshield_ci monitor --dry-run` prints one `check` line per
code (`ok`, `failing`, `unknown` or `skipped`) and mails nothing. A server that is fully down (power, Wi-Fi) or
whose encrypted volume did not open is not detected: the external uptime check comes with the public address.
