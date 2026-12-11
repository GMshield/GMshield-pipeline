#!/usr/bin/env bash
# GMshield on roberto-server: deploy the data stack from this repository (Story 1.6). Run as roberto.
#
#   bash deploy/stack.sh up       copies infra/ to ~/stack, starts or updates the stack, waits until it
#                                 is healthy, then creates the backend's role and database when absent.
#                                 When it replaced the container of postgres, redis or qdrant, it restarts
#                                 the running apps named in GMSHIELD_STACK_RESTART (default gmshield-backend;
#                                 space separated; empty: none)
#   bash deploy/stack.sh status   the containers, their health and the networks
#
# Before the first `up`: bash deploy/certs.sh issue && bash deploy/data-credentials.sh
# ~/stack keeps .env and redis-users.acl (written by data-credentials.sh), secrets/ (written by `up` from .env) and
# cloudflared.token (Dalton's, launch step D2);
# everything else there is replaced by infra/ on each `up`, so never edit ~/stack by hand. Nothing secret is ever
# printed.
# Security report F17 part C: each `up` writes the three values of .env into ~/stack/secrets/ (folder 700, files
# 600), which compose.yaml mounts as Compose secrets; .env stays the one place where they are kept and changed.
set -euo pipefail
umask 077

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
INFRA=${GMSHIELD_INFRA:-$HERE/infra}           # tests and the trial run point these elsewhere
CI_HOME=${GMSHIELD_HOME:-$HOME/gmshield-ci}
STACK=${GMSHIELD_STACK:-$HOME/stack}
export GMSHIELD_CERTS=${GMSHIELD_CERTS:-$CI_HOME/certs}
WAIT=${GMSHIELD_STACK_WAIT:-240}
# The apps that keep connections to the data services open. Set but empty means none (no colon below):
# tests/stack_trial.sh sets it so, and a trial never restarts production's backend.
RESTART=${GMSHIELD_STACK_RESTART-gmshield-backend}
OLD_NETWORK=rpg_default                        # the shared network before Story 1.6

usage() { echo "Usage: $0 {up|status}" >&2; exit 2; }
[ $# -eq 1 ] || usage
CMD=$1
case $CMD in
  up|status) ;;
  *) usage ;;
esac

die() { echo "FAILED: $*" >&2; exit 1; }
value() { [ -f "$1" ] && sed -n "s/^$2=//p" "$1" | tail -n 1 || true; }
compose() { docker compose --project-directory "$STACK" -f "$STACK/compose.yaml" "$@"; }

preconditions() {
  local r=() svc f k
  command -v docker >/dev/null || r+=("docker is missing")
  docker compose version >/dev/null 2>&1 || r+=("docker compose is missing")
  [ -f "$INFRA/compose.yaml" ] || r+=("$INFRA/compose.yaml is missing")
  for svc in postgres redis qdrant; do
    for f in tls.crt tls.key ca.crt; do
      [ -s "$GMSHIELD_CERTS/$svc/$f" ] || r+=("$GMSHIELD_CERTS/$svc/$f is missing (run deploy/certs.sh issue)")
    done
  done
  for k in POSTGRES_PASSWORD REDIS_PROBE_PASSWORD QDRANT_API_KEY; do
    [ -n "$(value "$STACK/.env" "$k")" ] || r+=("$k is missing in $STACK/.env (run deploy/data-credentials.sh)")
  done
  [ -s "$STACK/redis-users.acl" ] || r+=("$STACK/redis-users.acl is missing (run deploy/data-credentials.sh)")
  # cloudflared's token (launch step D2): Dalton's file, owner 65532 and mode 400, so only its size is looked at.
  # Without it Compose refuses the whole stack. A copy of compose.yaml without cloudflared (the trial) needs none.
  if grep -q '^  cloudflared:' "$INFRA/compose.yaml" 2>/dev/null && [ ! -s "$STACK/cloudflared.token" ]; then
    r+=("$STACK/cloudflared.token is missing or empty (launch step D2 in docs/LAUNCH-READINESS.md)")
  fi
  k=$(value "$CI_HOME/secrets/backend.env" GMSHIELD_DB_PASSWORD)
  if [ -z "$k" ]; then
    r+=("GMSHIELD_DB_PASSWORD is missing in $CI_HOME/secrets/backend.env (run deploy/data-credentials.sh)")
  elif [[ $k == *[!A-Za-z0-9]* ]]; then
    r+=("GMSHIELD_DB_PASSWORD in $CI_HOME/secrets/backend.env holds characters other than letters and digits")
  fi
  if grep -q '^ *external: true' "$INFRA/compose.yaml" 2>/dev/null; then
    docker volume inspect qdrant_data >/dev/null 2>&1 || r+=("the external volume qdrant_data does not exist")
  fi
  if [ "${#r[@]}" -gt 0 ]; then
    for k in "${r[@]}"; do echo "    refused: $k" >&2; done
    exit 1
  fi
}

copy_infra() {   # infra/ -> ~/stack, keeping .env, redis-users.acl and secrets/ (it never deletes anything)
  install -d -m 755 "$STACK" "$STACK/postgres" "$STACK/redis" "$STACK/qdrant"
  if [ -f "$STACK/compose.yaml" ] && [ ! -e "$STACK/compose.yaml.before-1-6" ] &&
     ! grep -q 'Story 1.6' "$STACK/compose.yaml"; then
    cp -p "$STACK/compose.yaml" "$STACK/compose.yaml.before-1-6"
    echo "    the previous compose.yaml is kept as compose.yaml.before-1-6"
  fi
  install -m 644 "$INFRA/compose.yaml" "$STACK/compose.yaml"
  install -m 755 "$INFRA/postgres/start.sh" "$STACK/postgres/start.sh"
  install -m 644 "$INFRA/postgres/pg_hba.conf" "$INFRA/postgres/pg_ident.conf" "$STACK/postgres/"
  install -m 755 "$INFRA/redis/start.sh" "$STACK/redis/start.sh"
  install -m 755 "$INFRA/qdrant/start.sh" "$STACK/qdrant/start.sh"
}

# The data stack's own secrets (security report F17 part C): <file in ~/stack/secrets>:<its name in .env>.
SECRET_FILES=(postgres_password:POSTGRES_PASSWORD redis_probe_password:REDIS_PROBE_PASSWORD qdrant_api_key:QDRANT_API_KEY)
# Each value of .env into its file, with one line feed: written beside it and moved over it only when it differs,
# so that an unchanged value keeps its file (a running container's mount keeps the file it was started with).
# The value goes through printf, a builtin of this shell: it is on no command line.
write_secrets() {
  local pair file key tmp
  install -d -m 700 "$STACK/secrets"
  chmod 700 "$STACK/secrets"
  find "$STACK/secrets" -maxdepth 1 -type f -name '.*' -delete   # what an interrupted run left beside them
  for pair in "${SECRET_FILES[@]}"; do
    file=$STACK/secrets/${pair%%:*}; key=${pair#*:}
    tmp=$(mktemp "$STACK/secrets/.${pair%%:*}.XXXXXX")
    printf '%s\n' "$(value "$STACK/.env" "$key")" > "$tmp"
    chmod 600 "$tmp"
    if cmp -s "$tmp" "$file"; then rm -f "$tmp"; else mv -f "$tmp" "$file"; fi
    chmod 600 "$file"
  done
}

# The backend's role and database, created when absent; the password is set from backend.env each time
# (sent on stdin, never on a command line). The superuser logs in on the container's socket only.
init_postgres() {
  local pw sql
  pw=$(value "$CI_HOME/secrets/backend.env" GMSHIELD_DB_PASSWORD)
  [[ -n $pw && $pw != *[!A-Za-z0-9]* ]] || die "GMSHIELD_DB_PASSWORD must be letters and digits only"
  # Nothing of this session reaches the server log, not even a failing statement with the password.
  sql=$(cat <<SQL
\\set ON_ERROR_STOP on
SET log_min_error_statement = panic;
SET log_statement = 'none';
SELECT 'CREATE ROLE gmshield_backend LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gmshield_backend') \\gexec
ALTER ROLE gmshield_backend WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$pw';
SELECT 'CREATE DATABASE gmshield OWNER gmshield_backend' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'gmshield') \\gexec
ALTER DATABASE gmshield OWNER TO gmshield_backend;
REVOKE ALL ON DATABASE gmshield FROM PUBLIC;
REVOKE ALL ON DATABASE rpg FROM PUBLIC;
SQL
)
  printf '%s\n' "$sql" | compose exec -T -u postgres postgres psql -X -q -U rpg -d rpg >/dev/null ||
    die "could not create the backend's role and database"
}

# What each service reads through a bind mount; a digest that differs from the stamp of the last
# successful `up` recreates that service (certs.sh issue --renew, a new redis-users.acl, a new start script, a
# rotated secret: `data-credentials.sh rotate redis-probe` or `qdrant-key`, which Compose no longer sees in .env).
STAMPED=(postgres redis qdrant)
inputs_digest() {
  local files=("$GMSHIELD_CERTS/$1/tls.crt" "$GMSHIELD_CERTS/$1/tls.key" "$GMSHIELD_CERTS/$1/ca.crt")
  case $1 in
    # Not postgres_password: the image's entrypoint uses it only to initialise an empty volume, so a new value would
    # change nothing in a running database, and creating Postgres again for it would only stop the site.
    postgres) files+=("$STACK/postgres/start.sh" "$STACK/postgres/pg_hba.conf" "$STACK/postgres/pg_ident.conf") ;;
    redis) files+=("$STACK/redis/start.sh" "$STACK/redis-users.acl" "$STACK/secrets/redis_probe_password") ;;
    qdrant) files+=("$STACK/qdrant/start.sh" "$STACK/secrets/qdrant_api_key") ;;
  esac
  cat "${files[@]}" 2>/dev/null | sha256sum | cut -d' ' -f1
}

wait_healthy() {
  local i bad
  for i in $(seq 1 $((WAIT / 3))); do
    bad=""
    for c in postgres redis qdrant; do
      [ "$(compose ps --format '{{.Health}}' "$c" 2>/dev/null)" = healthy ] || bad="$bad $c"
    done
    [ -z "$bad" ] && return 0
    sleep 3
  done
  echo "    not healthy after ${WAIT}s:$bad" >&2
  for c in $bad; do compose logs --tail 20 "$c" >&2 || true; done
  return 1
}

# The id of a service's container, empty when it has none (stopped ones count).
container_id() { compose ps -a -q "$1" 2>/dev/null | head -n 1 || true; }

# A replaced container may come back at another address, and an app that holds connections to the old one
# is slow to find the new one: on 2026-12-05 Redis came back at the address Qdrant had, and the backend
# retried the old one for ten minutes, its health check failing meanwhile. A service that had no container before this run (a first
# deploy) is not counted as replaced.
restart_apps() {   # restart_apps <container id before this run, one per STAMPED service, empty for none>
  local id svc app i=0 replaced=() fresh=() named=0
  for id in "$@"; do
    svc=${STAMPED[$i]}; i=$((i + 1))
    if [ -z "$id" ]; then fresh+=("$svc")
    elif [ "$(container_id "$svc")" != "$id" ]; then replaced+=("$svc"); fi
  done
  if [ "${#replaced[@]}" = 0 ]; then
    if [ "${#fresh[@]}" -gt 0 ]; then echo "    ${fresh[*]} had no container before this run (a first deploy)"; fi
    echo "    no container was replaced: nothing to restart"
    return 0
  fi
  echo "    replaced: ${replaced[*]}"
  for app in $RESTART; do
    named=1
    if [ "$(docker inspect -f '{{.State.Running}}' "$app" 2>/dev/null)" = true ]; then
      docker restart "$app" >/dev/null || die "could not restart $app: run docker restart $app"
      echo "    restarted $app, which may hold connections to the old ones; give it time to start before the check"
    else echo "    $app is not running: not restarted"; fi
  done
  [ "$named" = 1 ] || echo "    GMSHIELD_STACK_RESTART is empty: nothing restarted"
}

cmd_up() {
  echo "==> 1/6 Preconditions"; preconditions; echo "    ok"
  # The secret files first: a compose.yaml that names them is never in place without them.
  echo "==> 2/6 The secrets of .env to $STACK/secrets, and infra/ to $STACK"; write_secrets; copy_infra; echo "    done"
  echo "==> 3/6 Start or update the stack"
  local svc changed=() before=()
  for svc in "${STAMPED[@]}"; do before+=("$(container_id "$svc")"); done
  for svc in "${STAMPED[@]}"; do [ "$(inputs_digest "$svc")" = "$(cat "$STACK/.stamp-$svc" 2>/dev/null)" ] || changed+=("$svc"); done
  compose up -d --quiet-pull 2>&1 | sed 's/^/    /'
  # Compose does not see a changed certificate, account list, secret or start script behind a bind mount.
  if [ "${#changed[@]}" -gt 0 ]; then
    echo "    recreating, their certificates, accounts, secrets or start scripts changed: ${changed[*]}"
    compose up -d --no-deps --force-recreate "${changed[@]}" 2>&1 | sed 's/^/    /'
  fi
  echo "==> 4/6 Wait until postgres, redis and qdrant are healthy"
  wait_healthy || die "the data stack is not healthy"
  echo "    healthy"
  echo "==> 5/6 The backend's role and database"
  init_postgres; echo "    gmshield_backend owns gmshield"
  for svc in "${STAMPED[@]}"; do inputs_digest "$svc" > "$STACK/.stamp-$svc"; done
  if docker network inspect "$OLD_NETWORK" >/dev/null 2>&1 &&
     [ -z "$(docker ps -a -q --filter "network=$OLD_NETWORK")" ]; then   # stopped containers count too
    docker network rm "$OLD_NETWORK" >/dev/null && echo "    removed the empty network $OLD_NETWORK"
  fi
  echo "==> 6/6 Restart the apps that held connections to a replaced data service"
  restart_apps "${before[@]}"
  echo "DONE: check it with: bash tests/stack_check.sh"
}

cmd_status() {
  compose ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null || echo "the stack is not deployed"
  docker network ls --filter name=gmshield- --format '{{.Name}} internal={{.Internal}}'
}

case $CMD in
  up) cmd_up ;;
  status) cmd_status ;;
esac
