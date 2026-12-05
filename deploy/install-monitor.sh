#!/usr/bin/env bash
# GMshield monitoring and alerts on roberto-server (Story 10.7): one systemd service started by a timer, every 5
# minutes and 2 minutes after each boot.
# Install: sudo bash /home/roberto/gmshield-ci/runner/deploy/install-monitor.sh
# Remove:  sudo bash /home/roberto/gmshield-ci/runner/deploy/install-monitor.sh --remove
#          (the units only: state/monitor stays)
#
# Each run: python3 -m gmshield_ci monitor --once (gmshield_ci/monitor.py) checks the containers and the apps' health,
# the systemd units and the encrypted volume, the disks, the certificates, the backups and the failed jobs, and mails
# Dalton through the backups' alert channel (the Resenha Gmail sender, to the address in backup.env) when a problem
# opens, every 24 h while it lasts and when it clears; after a reboot, one report says whether every part came back.
# It only reads: it restarts nothing. It runs as roberto in ci.slice, also while CI is PAUSED, never two at once,
# and stops at its hard time limit, below the timer's 5 minutes. Nothing here reads or prints a secret.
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
SERVICE=gmshield-monitor.service
TIMER=gmshield-monitor.timer

case "${1:-}" in
  ""|--remove) ;;
  *) echo "Usage: $0 [--remove]" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || die "run with sudo"

if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now "$TIMER" 2>/dev/null || true
  systemctl stop "$SERVICE" 2>/dev/null || true
  rm -f "$(p "$UNITS/$SERVICE")" "$(p "$UNITS/$TIMER")"
  systemctl daemon-reload
  echo "REMOVED: no more monitor runs and no more alerts but the backups' own. $CI_HOME/state/monitor is kept."
  exit 0
fi

[ -f "$(p "$CI_HOME/runner/gmshield_ci/monitor.py")" ] || die "the runner has no monitor.py: deploy the pipeline first"
ZAP_IMAGE=$(sed -n 's/^zap *= *"\(.*\)"$/\1/p' "$(p "$CI_HOME/runner/tools.toml")" 2>/dev/null | head -n 1)
[[ $ZAP_IMAGE == *@sha256:* ]] || die "tools.toml in the runner names no pinned zap image (the health probe's curl)"

echo "==> 1/4 Service: one monitor run, as $CI_USER in ci.slice; waits for $MNT"
mkdir -p "$(p "$UNITS")"
cat > "$(p "$UNITS/$SERVICE")" <<UNIT
# Written by GMshield-pipeline deploy/install-monitor.sh (Story 10.7).
[Unit]
Description=GMshield monitor: checks and alerts
# Docker is not required: a Docker that is down is what the monitor must report (app.down).
After=docker.service network-online.target
Wants=network-online.target
# Never on empty folders: its state and the alert address live on the encrypted volume (deploy/encrypt-volume.sh).
RequiresMountsFor=$MNT $CI_HOME
ConditionPathExists=$CI_HOME/runner/gmshield_ci/monitor.py

[Service]
Type=oneshot
User=$CI_USER
Group=$CI_USER
Slice=ci.slice
WorkingDirectory=$CI_HOME/runner
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 -m gmshield_ci monitor --once
# The run stops itself at gmshield_ci/monitor.py HARD_LIMIT (250 s); this is the last stop, below the timer's 5 min
# (tests/test_deploy_monitor.py checks both).
TimeoutStartSec=280
Nice=5
UNIT

echo "==> 2/4 Timer: every 5 minutes, and 2 minutes after each boot"
cat > "$(p "$UNITS/$TIMER")" <<UNIT
# Written by GMshield-pipeline deploy/install-monitor.sh (Story 10.7).
[Unit]
Description=GMshield monitor every 5 minutes

[Timer]
OnBootSec=2min
OnCalendar=*-*-* *:00/5:00
AccuracySec=10s

[Install]
WantedBy=timers.target
UNIT

echo "==> 3/4 ZAP image (pinned in tools.toml; the health probe runs its curl)"
docker image inspect "$ZAP_IMAGE" >/dev/null 2>&1 || docker pull -q "$ZAP_IMAGE" >/dev/null
echo "    ${ZAP_IMAGE%%@*}: present"

echo "==> 4/4 Enable"
systemctl daemon-reload
systemctl enable --now "$TIMER"
systemctl list-timers "$TIMER" --no-pager | head -3 || true
if [ ! -f "$(p "$CI_HOME/secrets/backup.env")" ]; then
  echo "    NOTE: $CI_HOME/secrets/backup.env is missing: the alert address is there (bash deploy/backup-secrets.sh,"
  echo "          as $CI_USER). Until then every alert is the journal line alert.not_sent."
fi
echo "DONE. Check now: cd $CI_HOME/runner && python3 -m gmshield_ci monitor --dry-run   Logs: journalctl -u $SERVICE"
