#!/usr/bin/env bash
# GMshield backups on roberto-server (Story 10.6 part B, AD-30, NFR-13): the nightly backup, its off-site copy and
# the restore test, as one systemd service started by a timer.
# Install: sudo bash /home/roberto/gmshield-ci/runner/deploy/install-backups.sh
# Remove:  sudo bash /home/roberto/gmshield-ci/runner/deploy/install-backups.sh --remove
#          (the units only: the repository volume, its password and the off-site copy stay)
#
# Each night, at BACKUP_TIME in BACKUP_TZ (03:30 America/Sao_Paulo by default, a few minutes' random delay):
#   1. python3 -m gmshield_ci backup        the database (pg_dump streamed), the backend's files volume and a manifest
#                                            into the restic repository, its copy to Cloudflare R2, 30 days kept
#   2. python3 -m gmshield_ci restore-test  the newest backup restored into a throwaway and checked by the backend
# A missed night (the server was off) runs at the next boot. The service waits for the encrypted volume
# (/srv/gmshield) and its bind mounts, never starts on empty folders, and runs in ci.slice as roberto.
# Before the first night: bash deploy/backup-secrets.sh (as roberto, no sudo) writes ~/gmshield-ci/secrets/backup.env.
# Nothing here reads or prints a secret.
set -euo pipefail

# GMSHIELD_ROOT exists for the tests only: every file path below is taken relative to it.
R=${GMSHIELD_ROOT:-}
p() { printf '%s%s' "$R" "$1"; }
die() { echo "FAILED: $*" >&2; exit 1; }

CI_USER=roberto
UHOME=/home/$CI_USER
CI_HOME=$UHOME/gmshield-ci
MNT=/srv/gmshield
UNITS=/etc/systemd/system
SERVICE=gmshield-backup.service
TIMER=gmshield-backup.timer
BACKUP_TZ=${BACKUP_TZ:-America/Sao_Paulo}
BACKUP_TIME=${BACKUP_TIME:-03:30}

case "${1:-}" in
  ""|--remove) ;;
  *) echo "Usage: $0 [--remove]" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || die "run with sudo"

if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now "$TIMER" 2>/dev/null || true
  rm -f "$(p "$UNITS/$SERVICE")" "$(p "$UNITS/$TIMER")"
  systemctl daemon-reload
  echo "REMOVED: no more nightly backups. The repository (volume gmshield-backup-repo), backup.env and the"
  echo "         off-site copy are kept; remove them by hand only if the backups are given up for good."
  exit 0
fi

[ -f "$(p "/usr/share/zoneinfo/$BACKUP_TZ")" ] || die "unknown time zone $BACKUP_TZ"
[[ $BACKUP_TIME =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "BACKUP_TIME must be HH:MM"
[ -f "$(p "$CI_HOME/runner/gmshield_ci/backups.py")" ] || die "the runner has no backups.py: deploy the pipeline first"
RESTIC_IMAGE=$(sed -n 's/^restic *= *"\(.*\)"$/\1/p' "$(p "$CI_HOME/runner/tools.toml")" 2>/dev/null | head -n 1)
[[ $RESTIC_IMAGE == restic/restic:*@sha256:* ]] || die "tools.toml in the runner names no pinned restic image"

echo "==> 1/4 Service: backup, then restore test; waits for $MNT and the folders it binds"
mkdir -p "$(p "$UNITS")"
cat > "$(p "$UNITS/$SERVICE")" <<UNIT
# Written by GMshield-pipeline deploy/install-backups.sh (Story 10.6 part B).
[Unit]
Description=GMshield backup, off-site copy and restore test
After=docker.service network-online.target
Requires=docker.service
Wants=network-online.target
# Never on empty folders: the encrypted volume and its bind mounts first (deploy/encrypt-volume.sh).
RequiresMountsFor=$MNT $CI_HOME $UHOME/.config/gmshield $UHOME/stack
ConditionPathExists=$CI_HOME/runner/gmshield_ci/backups.py

[Service]
Type=oneshot
User=$CI_USER
Group=$CI_USER
Slice=ci.slice
WorkingDirectory=$CI_HOME/runner
Environment=PYTHONUNBUFFERED=1
# The restore test runs even when the off-site copy failed (exit 3, alerted already); a failed backup stops here.
ExecStart=/usr/bin/python3 -m gmshield_ci backup
ExecStart=/usr/bin/python3 -m gmshield_ci restore-test
SuccessExitStatus=3
# Above the steps' own timeouts added up (gmshield_ci/backups.py BACKUP_MAX_SECONDS + RESTORE_TEST_MAX_SECONDS,
# about 10.3 h at worst, an hour of it waiting for a pipeline run; tests/test_deploy_backups.py checks it).
TimeoutStartSec=11h
Nice=5
UNIT

echo "==> 2/4 Timer: every night at $BACKUP_TIME $BACKUP_TZ; a missed night runs at the next boot"
cat > "$(p "$UNITS/$TIMER")" <<UNIT
# Written by GMshield-pipeline deploy/install-backups.sh (Story 10.6 part B).
[Unit]
Description=GMshield nightly backup and restore test

[Timer]
OnCalendar=*-*-* $BACKUP_TIME:00 $BACKUP_TZ
Persistent=true
RandomizedDelaySec=10m

[Install]
WantedBy=timers.target
UNIT

echo "==> 3/4 restic image (pinned in tools.toml)"
docker image inspect "$RESTIC_IMAGE" >/dev/null 2>&1 || docker pull -q "$RESTIC_IMAGE" >/dev/null
echo "    ${RESTIC_IMAGE%%@*}: present"

echo "==> 4/4 Enable"
systemctl daemon-reload
systemctl enable --now "$TIMER"
systemctl list-timers "$TIMER" --no-pager | head -3 || true
if [ ! -f "$(p "$CI_HOME/secrets/backup.env")" ]; then
  echo "    NOTE: $CI_HOME/secrets/backup.env is missing: run bash deploy/backup-secrets.sh as $CI_USER before"
  echo "          tonight, or the backup fails with secrets_missing (and cannot mail the alert)."
fi
echo "DONE. Run now: sudo systemctl start --no-block $SERVICE   Logs: journalctl -u $SERVICE"
