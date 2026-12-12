#!/usr/bin/env bash
# GMshield backups (Story 10.6 part B): the backup's secrets in ~/gmshield-ci/secrets/backup.env (mode 600).
# Run as roberto, no sudo: bash /home/roberto/gmshield-ci/runner/deploy/backup-secrets.sh [--offsite]
#
#   GMSHIELD_BACKUP_PASSWORD                   the restic repositories' password (local and off-site: one password),
#                                              32 random bytes, generated once; this script never replaces it:
#                                              without it no backup can be read. To replace it, run
#                                              `python3 -m gmshield_ci backup-password begin`, then `finish`
#                                              (docs/secrets.md, "The backup password"): a key for the new password goes
#                                              into every repository before this file changes. Copy it off the
#                                              server (INFRASTRUCTURE.md, "Key copy")
#   GMSHIELD_BACKUP_OFFSITE_REPOSITORY         s3:<R2 S3 endpoint>/<bucket>/gmshield (asked: the endpoint, the bucket)
#   GMSHIELD_BACKUP_OFFSITE_ACCESS_KEY_ID      the R2 API token's access key id (asked)
#   GMSHIELD_BACKUP_OFFSITE_SECRET_ACCESS_KEY  the R2 API token's secret access key (asked, not echoed)
#   GMSHIELD_BACKUP_ALERT_TO                   where backup.failed, backup.offsite_failed and restore_test.failed go
#                                              (asked); they are sent by the Resenha Gmail sender of backend.env
# The three R2 values are optional (2026-12-04: no bucket yet): only --offsite asks them, the first time or again (a
# new token, another bucket); without them the backups stay local. A value already present is kept. The answers are
# read from stdin (the terminal; the secret key without echo), checked, written, and never printed: only the names are.
set -euo pipefail
umask 077

CI_HOME=${GMSHIELD_HOME:-$HOME/gmshield-ci}
FILE=$CI_HOME/secrets/backup.env
PASSWORD=GMSHIELD_BACKUP_PASSWORD
REPOSITORY=GMSHIELD_BACKUP_OFFSITE_REPOSITORY
KEY_ID=GMSHIELD_BACKUP_OFFSITE_ACCESS_KEY_ID
SECRET=GMSHIELD_BACKUP_OFFSITE_SECRET_ACCESS_KEY
ALERT_TO=GMSHIELD_BACKUP_ALERT_TO

OFFSITE=0
case "${1:-}" in
  "") ;;
  --offsite) OFFSITE=1 ;;
  *) echo "Usage: $0 [--offsite]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { echo "Usage: $0 [--offsite]" >&2; exit 2; }
die() { echo "FAILED: $*" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || die "run as roberto, not as root: the file belongs to the runner"
command -v openssl >/dev/null || die "openssl is missing"

value() { [ -f "$FILE" ] && sed -n "s/^$1=//p" "$FILE" | tail -n 1 || true; }
has() { [ -n "$(value "$1")" ]; }
prepare() {
  install -d -m 700 "$(dirname "$FILE")"
  [ -e "$FILE" ] || install -m 600 /dev/null "$FILE"
  chmod 600 "$FILE"
}
put() {   # put <key> <value>: replaces any line of KEY, then appends KEY=value
  local tmp
  prepare
  tmp=$(mktemp "$FILE.XXXXXX")
  grep -v "^$1=" "$FILE" > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$FILE"
}
ask() {   # ask <prompt> <pattern> [secret]: one line from the terminal, checked; the value goes to stdout only
  local answer=""
  if [ -n "${3:-}" ] && [ -t 0 ]; then
    read -r -s -p "$1: " answer || true
    echo >&2
  else
    read -r -p "$1: " answer || true
  fi
  [[ $answer =~ $2 ]] || die "$1: not valid (nothing was written for it)"
  printf '%s' "$answer"
}

echo "==> $FILE"
prepare

if has "$PASSWORD"; then
  echo "    $PASSWORD: already done (kept; to replace it: python3 -m gmshield_ci backup-password begin)"
else
  put "$PASSWORD" "$(openssl rand -hex 32)"
  echo "    $PASSWORD: generated. Copy it off the server now (INFRASTRUCTURE.md, \"Key copy\")"
fi

if [ "$OFFSITE" = 1 ]; then
  echo "    Cloudflare R2: the bucket's S3 API endpoint and an API token with Object Read & Write on that bucket only"
  endpoint=$(ask "R2 S3 endpoint (https://<account id>.r2.cloudflarestorage.com)" \
    '^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')
  bucket=$(ask "R2 bucket name" '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$')
  key_id=$(ask "R2 access key id" '^[A-Za-z0-9]{16,128}$')
  secret=$(ask "R2 secret access key (not shown)" '^[A-Za-z0-9]{16,256}$' secret)
  put "$REPOSITORY" "s3:$endpoint/$bucket/gmshield"
  put "$KEY_ID" "$key_id"
  put "$SECRET" "$secret"
  unset secret key_id
  echo "    $REPOSITORY, $KEY_ID, $SECRET: written"
elif has "$REPOSITORY" && has "$KEY_ID" && has "$SECRET"; then
  echo "    $REPOSITORY, $KEY_ID, $SECRET: already done (--offsite to change them)"
else
  echo "    off-site copy: not set, the backups stay on this server (run again with --offsite once a bucket exists)"
fi

if has "$ALERT_TO"; then
  echo "    $ALERT_TO: already done"
else
  alert_to=$(ask "Alert address" '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$')   # an invalid one stops here
  put "$ALERT_TO" "$alert_to"
  echo "    $ALERT_TO: written"
fi

[ "$(stat -c %a "$FILE")" = 600 ] || die "$FILE is not mode 600"
echo "DONE. The next backup reads it; nothing else to restart."
