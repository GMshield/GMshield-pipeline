#!/usr/bin/env bash
# GMshield on roberto-server: one credential per client of the data services (AD-23, Story 1.6).
# Run as roberto, no sudo:
#   bash deploy/data-credentials.sh                  creates what is missing; replaces nothing
#   bash deploy/data-credentials.sh rotate <name>    replaces one credential (security report F5), see below
#   bash deploy/data-credentials.sh set <NAME>       puts a provider's new secret into its env file (F5 part B)
#   bash deploy/data-credentials.sh rotate vault-master-key, then finish vault-master-key
#                                                    replaces the vault's master key (security report F6 part B)
#
# Writes, creating only what is missing (a rerun changes nothing and says "already done"):
#   ~/stack/.env                       the stack's own secrets: POSTGRES_PASSWORD (superuser rpg, local
#                                      socket only), REDIS_PROBE_PASSWORD (health check, PING only),
#                                      QDRANT_API_KEY (Qdrant's one key)
#   ~/gmshield-ci/secrets/backend.env  Postgres role gmshield_backend (TLS, verify-full), Redis account backend,
#                                      the vault's master and index keys (Story 1.7, AD-19), the frontend's
#                                      service credential (Story 1.10), the worker's credential (Story 1.12),
#                                      and empty placeholders for the Google OAuth client id and secret
#                                      (Story 1.9) and the Gmail app password of the mail sender (Story 8.1),
#                                      which Dalton enters by hand and this script never overwrites
#   ~/gmshield-ci/secrets/worker.env   Redis account worker, the Qdrant key (Epic 2) and the same worker
#                                      credential as backend.env (Story 1.12: Authorization: Bearer on every
#                                      /internal/v1 call)
#   ~/gmshield-ci/secrets/frontend.env the backend's address on gmshield-app, and the same service credential
#                                      as backend.env (Story 1.10: Authorization: Bearer on every /api/v1 call)
# The backend's address in worker.env and frontend.env (L9 part A) follows what the deployed backend serves:
# https://gmshield-backend:8443, verified against the private authority, once the gmshield-backend container
# declares GMSHIELD_HTTPS_PORT=8443; until then http://gmshield-backend:8080. A rerun after that backend's release
# moves the old address to HTTPS; the frontend and the worker take it when their container is created again (their
# next release). An address edited by hand is kept.
#   ~/stack/redis-users.acl            Redis accounts with SHA-256 hashes of the passwords above
# Every secret is 32 random bytes (64 hex characters; the two vault keys in Base64, as the backend reads
# them), written once with mode 600, never printed. A value already present is kept, even if it differs
# from what this script would write: a plain run never changes a vault key, or what it protects is lost. The
# master key is replaced only by `rotate vault-master-key` and `finish vault-master-key` (below); the index key
# never is (README.md, "The vault's index key").
# Keep backend.env out of reach and intact; copy the vault keys off the server once (Story 10.6 part B:
# INFRASTRUCTURE.md, "Key copy"), or a backup cannot be read.
#
# rotate <name> (security report F5) writes a new random value for one credential into every file that holds it,
# and prints what to run next: until then the data service and the running containers keep the old value.
#   frontend-credential   GMSHIELD_FRONTEND_CREDENTIAL in backend.env and frontend.env
#   worker-credential     GMSHIELD_WORKER_CREDENTIAL in backend.env and worker.env
#   db-password           GMSHIELD_DB_PASSWORD in backend.env (the role gmshield_backend)
#   redis-backend         GMSHIELD_REDIS_PASSWORD in backend.env, and the account list
#   redis-worker          GMSHIELD_REDIS_PASSWORD in worker.env, and the account list
#   redis-probe           REDIS_PROBE_PASSWORD in ~/stack/.env, and the account list
#   qdrant-key            QDRANT_API_KEY in ~/stack/.env and GMSHIELD_QDRANT_API_KEY in worker.env
#   vault-master-key      GMSHIELD_VAULT_MASTER_KEY in backend.env: see below
# Nothing else is ever replaced: not the vault's index key (what it protects would be lost), not the superuser's
# password (it has no network login), not a value entered by hand. Each file is first written whole beside
# itself (<file>.rotating, mode 600), flushed to the disk, and only then renamed over the original, the files of
# one credential one right after the other: a file is never half written, and a run that stops before the first
# rename changes nothing. A run killed between two renames (a kill -9, a power cut) leaves files that differ; the
# same rotation run again writes a newer value into all of them. The value is never printed and never part of a
# command line: this shell alone writes it.
# set <NAME> (security report F5 part B) puts a new value of a secret that a provider issues into its env file:
#   GMSHIELD_AZURE_OPENAI_API_KEY   worker.env    the Azure OpenAI resource's key (Keys and Endpoint)
#   GMSHIELD_GOOGLE_CLIENT_SECRET   backend.env   the Google OAuth client's secret (Google Cloud console)
#   GMSHIELD_MAIL_APP_PASSWORD      backend.env   the Gmail app password of the mail sender (the Google account)
# The value is read from the terminal without echo (or from standard input when it is not a terminal), never from an
# argument or an environment variable; it is never printed. Its line is replaced (or added), the file written whole
# beside itself, flushed and renamed, as a rotation's. An empty value is refused and the file left as it was. Then
# the printed steps: `redeploy` of the app that reads it, the check, and only then the old value revoked at the
# provider (README.md, "Replacing secrets").
# rotate vault-master-key (security report F6 part B) writes a new random master key (32 bytes in Base64) into
# backend.env and moves the old one to GMSHIELD_VAULT_PREVIOUS_MASTER_KEY: the backend opens a data key under either,
# and every start wraps the old ones again under the new key (its line vault.master_rewrapped). It is refused while
# the previous key holds a value (an unfinished rotation), and unless the running gmshield-backend holds the file's
# master key (by digest) and has logged vault.master_rewrapped since it started (its release reads a previous key).
# A repeated line of either key is dropped. finish vault-master-key then removes the previous key, but
# only when the running gmshield-backend holds both keys of backend.env (compared by digest) and its log since that
# container started has vault.master_rewrapped with previousKey=true, left=0 and unreadable=0, and no
# vault.master_key_mismatch; otherwise it names the condition that failed and changes nothing. Both write backend.env
# as a rotation does, never print a key, never restart anything, and print the next steps (README.md, "The vault's
# master key"). The old key must stay in the password manager 30 days: older backups hold data keys under it.
# Never as root (its files would be closed to roberto), and never two runs at once: every run, plain, rotate, set or finish,
# holds a lock on the secrets folder and a second one stops with "another run is in progress".
set -euo pipefail
umask 077

CI_HOME=${GMSHIELD_HOME:-$HOME/gmshield-ci}
STACK=${GMSHIELD_STACK:-$HOME/stack}
SECRETS=$CI_HOME/secrets
STACK_ENV=$STACK/.env
ACL=$STACK/redis-users.acl
CA=/run/gmshield/certs/ca.crt
BACKEND_HTTP=http://gmshield-backend:8080
BACKEND_HTTPS_PORT=8443
BACKEND_HTTPS=https://gmshield-backend:$BACKEND_HTTPS_PORT
BACKEND_CONTAINER=gmshield-backend
STREAMS=(gmshield:work:interactive gmshield:work:ingestion)
RUNNER=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
B=$SECRETS/backend.env
W=$SECRETS/worker.env
F=$SECRETS/frontend.env
ROTATABLE=(frontend-credential worker-credential db-password redis-backend redis-worker redis-probe qdrant-key
  vault-master-key)
FINISHABLE=(vault-master-key)
MASTER=GMSHIELD_VAULT_MASTER_KEY
PREVIOUS=GMSHIELD_VAULT_PREVIOUS_MASTER_KEY
INDEX=GMSHIELD_VAULT_INDEX_KEY
SETTABLE=(GMSHIELD_AZURE_OPENAI_API_KEY GMSHIELD_GOOGLE_CLIENT_SECRET GMSHIELD_MAIL_APP_PASSWORD)

usage() {   # the argument itself is never repeated: it may be anything, a secret pasted by mistake included
  {
    echo "Usage: $0                  create what is missing (a rerun changes nothing)"
    echo "       $0 rotate <name>    replace one credential in every file that holds it"
    echo "       $0 set <NAME>       put a provider's new secret into its env file (the value is asked, not shown)"
    echo "       $0 finish <name>    end a rotation that keeps the old value meanwhile"
    echo "rotate names: ${ROTATABLE[*]}"
    echo "set names:    ${SETTABLE[*]}"
    echo "finish names: ${FINISHABLE[*]}"
  } >&2
  exit 2
}
ROTATE=""
SET=""
FINISH=""
case $# in
  0) ;;
  2)
    case $1 in
      rotate)
        for n in "${ROTATABLE[@]}"; do
          if [ "$n" = "$2" ]; then ROTATE=$n; fi
        done
        [ -n "$ROTATE" ] || { echo "Unknown credential name; nothing was changed." >&2; usage; }
        ;;
      set)
        for n in "${SETTABLE[@]}"; do
          if [ "$n" = "$2" ]; then SET=$n; fi
        done
        [ -n "$SET" ] || { echo "Unknown name for set; nothing was changed." >&2; usage; }
        ;;
      finish)
        for n in "${FINISHABLE[@]}"; do
          if [ "$n" = "$2" ]; then FINISH=$n; fi
        done
        [ -n "$FINISH" ] || { echo "Unknown name for finish; nothing was changed." >&2; usage; }
        ;;
      *)
        usage
        ;;
    esac
    ;;
  *) usage ;;
esac
die() { echo "FAILED: $*" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || die "run as roberto, not as root (no sudo): root's files would be closed to roberto; nothing was changed"
command -v openssl >/dev/null || die "openssl is missing"
command -v sha256sum >/dev/null || die "sha256sum is missing"
command -v flock >/dev/null || die "flock is missing"
# One run at a time: a rotation's staged files are another run's leftovers, and two rotations would interleave.
if { [ -n "$ROTATE" ] || [ -n "$SET" ] || [ -n "$FINISH" ]; } && [ ! -d "$SECRETS" ]; then
  die "there is no $SECRETS: run $0 without arguments first; nothing was changed"
fi
install -d -m 700 "$SECRETS"
exec 9< "$SECRETS"        # the lock is on the folder itself: no file is added to it
flock -n 9 || die "another run of this script is in progress; nothing was changed"

# value <file> <key>: the value of KEY=..., empty when absent. Never printed by the callers.
value() { [ -f "$1" ] && sed -n "s/^$2=//p" "$1" | tail -n 1 || true; }
has() { [ -n "$(value "$1" "$2")" ]; }
put() {   # put <file> <key> <value>: append KEY=value (the file stays mode 600)
  local f=$1
  install -d -m 700 "$(dirname "$f")"
  [ -e "$f" ] || install -m 600 /dev/null "$f"
  chmod 600 "$f"
  if [ -s "$f" ] && [ -n "$(tail -c1 "$f")" ]; then echo >> "$f"; fi
  printf '%s=%s\n' "$2" "$3" >> "$f"
}
secret() {   # secret <file> <key>: a new random value, once
  if has "$1" "$2"; then echo "    $2: already done"; else put "$1" "$2" "$(openssl rand -hex 32)"; echo "    $2: generated"; fi
}
key_b64() {  # key_b64 <file> <key>: a new random 32-byte key in Base64, once
  if has "$1" "$2"; then echo "    $2: already done"; else put "$1" "$2" "$(openssl rand -base64 32)"; echo "    $2: generated"; fi
}
setting() {  # setting <file> <key> <value>: a plain setting, once
  local cur; cur=$(value "$1" "$2")
  if [ -z "$cur" ]; then put "$1" "$2" "$3"; echo "    $2: written"
  elif [ "$cur" = "$3" ]; then echo "    $2: already done"
  else echo "    $2: kept (differs from the default $3)"; fi
}
placeholder() {  # placeholder <file> <key> [why]: a secret entered by hand; an empty KEY= once, a value never touched
  local why=${3:-the backend refuses to start without it}
  if has "$1" "$2"; then echo "    $2: already done (entered by hand)"
  elif [ -f "$1" ] && grep -q "^$2=" "$1"; then echo "    $2: still empty; enter it by hand ($why)"
  else put "$1" "$2" ""; echo "    $2: placeholder added; enter it by hand ($why)"; fi
}
copied() {   # copied <from file> <from key> <to file> <to key> <its rotation>: the same secret in two places
  local src dst; src=$(value "$1" "$2"); dst=$(value "$3" "$4")
  [ -n "$src" ] || die "$2 is missing in $1"
  if [ -z "$dst" ]; then put "$3" "$4" "$src"; echo "    $4: copied from $1"
  elif [ "$dst" = "$src" ]; then echo "    $4: already done"
  else die "$4 in $3 differs from $2 in $1; remove the wrong one and rerun, or, after an interrupted rotation, run it again: bash $0 rotate $5"; fi
}
# Whether the deployed backend serves HTTPS: its container was created with the port. The container's settings are
# only searched, never printed.
backend_serves_https() {
  command -v docker >/dev/null || return 1
  docker inspect "$BACKEND_CONTAINER" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null |
    grep -qx "GMSHIELD_HTTPS_PORT=$BACKEND_HTTPS_PORT"
}
backend_address() {   # backend_address <file>: GMSHIELD_BACKEND_URL as the deployed backend serves it
  local f=$1 key=GMSHIELD_BACKEND_URL cur tmp; cur=$(value "$1" "$key")
  if [ -z "$cur" ]; then put "$f" "$key" "$BACKEND_URL"; echo "    $key: written ($BACKEND_SCHEME)"
  elif [ "$cur" = "$BACKEND_URL" ]; then echo "    $key: already done ($BACKEND_SCHEME)"
  elif [ "$cur" = "$BACKEND_HTTP" ]; then
    tmp=$(mktemp "$f.XXXXXX"); chmod 600 "$tmp"
    sed "s|^$key=.*|$key=$BACKEND_URL|" "$f" > "$tmp"; mv "$tmp" "$f"
    echo "    $key: moved to HTTPS (used when the container is created again, at its next release)"
  elif [ "$cur" = "$BACKEND_HTTPS" ]; then
    echo "    $key: kept (HTTPS), but the deployed backend does not serve HTTPS: release a backend with GMSHIELD_HTTPS_PORT=$BACKEND_HTTPS_PORT before this container is created again"
  else echo "    $key: kept (edited by hand)"; fi
}
hash_value() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }   # printf is the shell's own: no command line
hash_of() { hash_value "$(value "$1" "$2")"; }
acl_text() {   # acl_text <backend hash> <worker hash> <probe hash>: the Redis account list
  local keys="" s
  for s in "${STREAMS[@]}"; do keys="$keys ~$s"; done
  printf '%s\n' \
    "user default off resetkeys resetchannels -@all" \
    "user backend on #$1 resetkeys ~gmshield:* resetchannels &gmshield:* +@all -@admin -@dangerous +info" \
    "user worker on #$2 resetkeys$keys resetchannels -@all +auth +hello +ping +xreadgroup +xack +xautoclaim +xclaim +xpending" \
    "user probe on #$3 resetkeys resetchannels -@all +ping"
}

# ---------------------------------------------------------------- rotate <name> (security report F5)
STAGED=()    # the staged copies of this run, and the files they replace
TARGETS=()
unstage() {
  if [ "${#STAGED[@]}" -gt 0 ]; then rm -f "${STAGED[@]}"; fi
}
leftovers() {   # staged copies a killed rotation left behind: they hold a value that was never put in place
  local f found=0
  for f in "$B" "$W" "$F" "$STACK_ENV" "$ACL"; do
    if [ -e "$f.rotating" ]; then rm -f "$f.rotating"; found=1; fi
  done
  if [ "$found" = 1 ]; then echo "    removed what an interrupted rotation had staged (never in use)"; fi
}
stage_to() {   # stage_to <file>: an empty staged copy of <file>, mode 600; its path in $STAGING
  STAGING=$1.rotating
  rm -f "$STAGING"
  install -m 600 /dev/null "$STAGING"
  STAGED+=("$STAGING"); TARGETS+=("$1")
}
stage_value() {   # stage_value <file> <key> <value>: the file with KEY=value in place of its KEY= line
  local line seen=0
  stage_to "$1"
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line == "$2="* ]]; then
      if [ "$seen" = 0 ]; then printf '%s=%s\n' "$2" "$3"; seen=1; fi   # a repeated line is dropped
    else
      printf '%s\n' "$line"
    fi
  done < "$1" > "$STAGING"
  [ "$seen" = 1 ] || die "$2 is missing in $1; nothing was changed"
}
put_in_place() {   # put_in_place <name>: every staged copy over its file, one right after the other
  local i placed=0
  for i in "${!STAGED[@]}"; do
    if ! mv -f "${STAGED[$i]}" "${TARGETS[$i]}"; then
      [ "$placed" -gt 0 ] || die "cannot replace ${TARGETS[$i]}; nothing was changed"
      die "cannot replace ${TARGETS[$i]}, and $placed file(s) hold the new value already: the files of $1 now differ. Once the cause is fixed, run the same rotation again: bash $0 rotate $1"
    fi
    placed=$((placed + 1))
  done
  STAGED=(); TARGETS=()
}
next_steps() {   # next_steps <name>: what makes the data service and the containers use the new value
  # The words for what is down are the README's ("Replacing secrets", the table): keep the two alike.
  local up="bash $RUNNER/deploy/stack.sh up" check="bash $RUNNER/tests/stack_check.sh" app="" first="" down=""
  local at_up="" n=1
  case $1 in
    frontend-credential) app=frontend; first=backend
      down="the site is down: the backend restarts, then refuses the frontend until it is created again" ;;
    worker-credential) app=worker; first=backend
      down="the site is down while the backend restarts; then questions and ingestion fail until the worker is back: the backend refuses its calls" ;;
    db-password) app=backend
      down="Postgres refuses every new connection of the running backend, so more and more requests fail; then the site is down while the backend is created again" ;;
    redis-backend) app=backend
      down="the site is down: up creates Redis again and restarts the backend, which Redis refuses until it is created again" ;;
    redis-worker) app=worker; at_up="The site is down while up restarts the backend (Redis is created again)."
      down="questions and ingestion wait until the worker is back: Redis refuses it" ;;
    qdrant-key) app=worker; at_up="The site is down while up restarts the backend (Qdrant is created again)."
      down="indexing and search fail until the worker is back: Qdrant refuses it" ;;
    redis-probe) at_up="The site is down while up restarts the backend (Redis is created again). No app holds this one: Redis's own health check does." ;;
    *) die "no such credential" ;;
  esac
  echo "NEXT, in this order and without a pause (README.md, \"Replacing secrets\"; for several rotations at once, its"
  echo "\"Several at once\": these steps are for this rotation alone):"
  echo "    0. touch $CI_HOME/PAUSED"
  echo "       Pause CI first, and wait until \`systemctl is-active gmshield-ci\` says inactive."
  if [ -n "$app" ]; then
    echo "       A pipeline run that starts between two steps makes a redeploy answer \"try again\" while the app is refused."
  else
    echo "       No pipeline run or release should start meanwhile."
  fi
  if [ -n "$first" ]; then echo "    1. (cd $RUNNER && python3 -m gmshield_ci redeploy $first)"
  else echo "    1. $up"; fi
  if [ -n "$at_up" ]; then echo "       $at_up"; fi
  if [ -n "$app" ]; then
    echo "       From here to step 3, $down."
    echo "    2. $check replaced"
    echo "       Optional, a few seconds: the value the $app still holds must be refused."
    echo "    3. (cd $RUNNER && python3 -m gmshield_ci redeploy $app)"
    n=4
  else
    n=2
  fi
  echo "    $n. $check"
  echo "    $((n + 1)). rm $CI_HOME/PAUSED"
  echo "    A step that fails can be run again. A rollback is no way back: a previous container holds the old value."
}
rotate() {   # rotate <name>
  local name=$1 new pairs=() redis="" i f k hb hw hp
  case $name in
    frontend-credential) pairs=("$B" GMSHIELD_FRONTEND_CREDENTIAL "$F" GMSHIELD_FRONTEND_CREDENTIAL) ;;
    worker-credential) pairs=("$B" GMSHIELD_WORKER_CREDENTIAL "$W" GMSHIELD_WORKER_CREDENTIAL) ;;
    db-password) pairs=("$B" GMSHIELD_DB_PASSWORD) ;;      # 64 hex characters: letters and digits, as stack.sh requires
    redis-backend) pairs=("$B" GMSHIELD_REDIS_PASSWORD); redis=backend ;;
    redis-worker) pairs=("$W" GMSHIELD_REDIS_PASSWORD); redis=worker ;;
    redis-probe) pairs=("$STACK_ENV" REDIS_PROBE_PASSWORD); redis=probe ;;
    qdrant-key) pairs=("$STACK_ENV" QDRANT_API_KEY "$W" GMSHIELD_QDRANT_API_KEY) ;;
    *) die "no such credential" ;;
  esac
  echo "==> Rotate $name"
  # Refused before anything changes: a rotation replaces a value, it never creates one.
  for ((i = 0; i < ${#pairs[@]}; i += 2)); do
    has "${pairs[$i]}" "${pairs[$((i + 1))]}" ||
      die "${pairs[$((i + 1))]} is missing in ${pairs[$i]}: run $0 without arguments first; nothing was changed"
  done
  if [ -n "$redis" ]; then
    has "$B" GMSHIELD_REDIS_PASSWORD && has "$W" GMSHIELD_REDIS_PASSWORD && has "$STACK_ENV" REDIS_PROBE_PASSWORD ||
      die "a Redis password is missing: run $0 without arguments first; nothing was changed"
  fi
  new=$(openssl rand -hex 32)
  [[ $new =~ ^[0-9a-f]{64}$ ]] || die "openssl gave no random value; nothing was changed"
  trap unstage EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  leftovers
  for ((i = 0; i < ${#pairs[@]}; i += 2)); do stage_value "${pairs[$i]}" "${pairs[$((i + 1))]}" "$new"; done
  if [ -n "$redis" ]; then
    hb=$(hash_of "$B" GMSHIELD_REDIS_PASSWORD); hw=$(hash_of "$W" GMSHIELD_REDIS_PASSWORD)
    hp=$(hash_of "$STACK_ENV" REDIS_PROBE_PASSWORD)
    case $redis in
      backend) hb=$(hash_value "$new") ;;
      worker) hw=$(hash_value "$new") ;;
      probe) hp=$(hash_value "$new") ;;
    esac
    stage_to "$ACL"
    acl_text "$hb" "$hw" "$hp" > "$STAGING"
  fi
  # Every copy is complete; on the disk too, so that a power cut right after a rename finds a whole file.
  sync "${STAGED[@]}" || die "cannot flush the staged files to the disk; nothing was changed"
  # From here to the last rename nothing may stop this run but a kill -9 or a power cut.
  trap '' INT TERM HUP
  put_in_place "$name"
  for ((i = 0; i < ${#pairs[@]}; i += 2)); do echo "    ${pairs[$((i + 1))]}: replaced in ${pairs[$i]}"; done
  if [ -n "$redis" ]; then echo "    account $redis: replaced in $ACL"; fi
  echo "DONE: nothing secret was printed. The running containers and the data service still hold the old value."
  next_steps "$name"
}

# ---------------------------------------------------------------- set <NAME> (security report F5 part B)
set_value() {   # set_value <NAME>: a provider's new value, asked, into its env file
  local name=$1 file app line seen=0 new="" old
  case $name in
    GMSHIELD_AZURE_OPENAI_API_KEY) file=$W; app=worker ;;
    GMSHIELD_GOOGLE_CLIENT_SECRET) file=$B; app=backend ;;
    GMSHIELD_MAIL_APP_PASSWORD) file=$B; app=backend ;;
    *) die "no such name" ;;
  esac
  [ -f "$file" ] || die "there is no $file: run $0 without arguments first; nothing was changed"
  echo "==> Set $name in $file"
  if [ -t 0 ]; then
    IFS= read -r -s -p "New value of $name (typed or pasted, not shown): " new || true
    echo >&2
  else
    IFS= read -r new || true
  fi
  if [[ $new =~ ^[[:space:]]*(.*[^[:space:]])[[:space:]]*$ ]]; then   # surrounding blanks dropped (a paste brings them)
    new=${BASH_REMATCH[1]}
  else
    new=""
  fi
  BASH_REMATCH=()
  [ -n "$new" ] || die "the value is empty; $file was not changed"
  old=$(value "$file" "$name")
  trap unstage EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  leftovers
  stage_to "$file"
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line == "$name="* ]]; then
      if [ "$seen" = 0 ]; then printf '%s=%s\n' "$name" "$new"; seen=1; fi   # a repeated line is dropped
    else
      printf '%s\n' "$line"
    fi
  done < "$file" > "$STAGING"
  if [ "$seen" = 0 ]; then printf '%s=%s\n' "$name" "$new" >> "$STAGING"; fi
  sync "${STAGED[@]}" || die "cannot flush the staged file to the disk; nothing was changed"
  trap '' INT TERM HUP
  put_in_place "$name"
  if [ "$old" = "$new" ]; then echo "    $name: the same value as before (nothing new to apply)"
  else echo "    $name: replaced in $file"; fi
  unset new old
  echo "DONE: nothing secret was printed. The running $app still holds the old value."
  echo "NEXT (README.md, \"Replacing secrets\"):"
  echo "    1. (cd $RUNNER && python3 -m gmshield_ci redeploy $app)"
  if [ "$app" = backend ]; then echo "       The site is down while the backend is created again (until its health check passes)."
  else echo "       Questions and ingestion wait while the worker is created again."; fi
  echo "       A failed health check brings the old container back; \"try again\" means a pipeline run holds the lock."
  echo "    2. Check that the new value works (the README's check for $name)."
  echo "    3. Only then revoke the old value at the provider."
}

# ---------------------------------------------------------------- the vault's master key (security report F6 part B)
master_key_files() {   # the files rotate and finish need, else refused before anything changes
  [ -f "$B" ] || die "there is no $B: run $0 without arguments first; nothing was changed"
  has "$B" "$MASTER" || die "$MASTER is missing in $B: run $0 without arguments first; nothing was changed"
}
stage_master() {   # stage_master <master> <previous>: backend.env with both lines replaced (a repeated line of either
  # key is dropped); an empty previous drops its line
  local line sm=0 sp=0
  stage_to "$B"
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line == "$MASTER="* ]]; then
      if [ "$sm" = 0 ]; then printf '%s=%s\n' "$MASTER" "$1"; sm=1; fi   # a repeated line is dropped
    elif [[ $line == "$PREVIOUS="* ]]; then
      if [ "$sp" = 0 ] && [ -n "$2" ]; then printf '%s=%s\n' "$PREVIOUS" "$2"; fi
      sp=1
    else
      printf '%s\n' "$line"
    fi
  done < "$B" > "$STAGING"
  [ "$sm" = 1 ] || die "$MASTER is missing in $B; nothing was changed"
  if [ "$sp" = 0 ] && [ -n "$2" ]; then printf '%s=%s\n' "$PREVIOUS" "$2" >> "$STAGING"; fi
}
write_master() {   # write_master <master> <previous>: staged, flushed, renamed, as a rotation's
  trap unstage EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  leftovers
  stage_master "$1" "$2"
  sync "${STAGED[@]}" || die "cannot flush the staged file to the disk; nothing was changed"
  trap '' INT TERM HUP
  put_in_place vault-master-key
}
# The running backend, as rotate and finish read it: never restarted, its keys compared by digest, never printed.
REDEPLOY_BACKEND="(cd $RUNNER && python3 -m gmshield_ci redeploy backend)"
backend_started() {   # sets STARTED (the container's start time) or dies: the backend must be running
  local state running
  command -v docker >/dev/null || die "docker is missing; nothing was changed"
  command -v python3 >/dev/null || die "python3 is missing; nothing was changed"
  state=$(docker inspect "$BACKEND_CONTAINER" --format '{{.State.Running}} {{.State.StartedAt}}' 2>/dev/null) ||
    die "$BACKEND_CONTAINER is not deployed: $REDEPLOY_BACKEND first; nothing was changed"
  read -r running STARTED <<< "$state"
  [ "$running" = true ] && [ -n "$STARTED" ] ||
    die "$BACKEND_CONTAINER is not running: $REDEPLOY_BACKEND first; nothing was changed"
}
# Security report F17 part B: a backend the pipeline created since then holds its secrets as files, in its own folder
# mounted at /run/gmshield/secrets; a key with a file there is read from it (one trailing line end removed, as the
# backend reads it), any other from the container's environment, as before.
backend_holds() {   # backend_holds <key>...: 0 when the container was created with the file's value of each key
  local held k folder v
  held=$(docker inspect "$BACKEND_CONTAINER" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null) ||
    die "cannot read the settings of $BACKEND_CONTAINER; nothing was changed"
  folder=$(docker inspect "$BACKEND_CONTAINER" --format \
    '{{range .Mounts}}{{if eq .Destination "/run/gmshield/secrets"}}{{.Source}}{{end}}{{end}}' 2>/dev/null) ||
    die "cannot read the mounts of $BACKEND_CONTAINER; nothing was changed"
  for k in "$@"; do
    if [ -n "$folder" ] && [ -f "$folder/$k" ]; then
      [ -r "$folder/$k" ] || die "cannot read $folder/$k; nothing was changed"
      v=$(< "$folder/$k"); v=${v%$'\r'}      # the shell's own read: the value is on no command line
    else
      v=$(printf '%s\n' "$held" | sed -n "s/^$k=//p" | tail -n 1)
    fi
    [ "$(hash_value "$v")" = "$(hash_of "$B" "$k")" ] || { HELD_MISSING=$k; return 1; }
  done
}
start_line() {   # sets KIND (line|none) LEFT UNREADABLE PREV MISMATCH FAILED from the log since $STARTED
  local verdict
  # Each redeploy creates a new container, so this is its current start; the lines are read as JSON, by "event".
  verdict=$(docker logs --since "$STARTED" "$BACKEND_CONTAINER" 2>&1 | python3 -c '
import json, sys
last, mismatch, failed = None, 0, 0
for raw in sys.stdin.buffer:
    raw = raw.strip()
    if not raw.startswith(b"{"):
        continue
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        continue
    event = rec.get("event") if isinstance(rec, dict) else None
    if event == "vault.master_rewrapped":
        last = rec
    elif event == "vault.master_key_mismatch":
        mismatch += 1
    elif event == "vault.master_rewrap_failed":
        failed += 1
def count(key):
    v = last.get(key)
    return v if type(v) is int else -1
if last is None:
    print("none -1 -1 false", mismatch, failed)
else:
    print("line", count("left"), count("unreadable"), "true" if last.get("previousKey") is True else "false",
          mismatch, failed)
') || die "cannot read the log of $BACKEND_CONTAINER; nothing was changed"
  read -r KIND LEFT UNREADABLE PREV MISMATCH FAILED <<< "$verdict"
}
rotate_master() {
  local old new
  echo "==> Rotate vault-master-key"
  master_key_files
  has "$B" "$PREVIOUS" &&
    die "a rotation is unfinished: $PREVIOUS in $B still holds the key replaced before. Finish it first: bash $0 finish vault-master-key; nothing was changed"
  # The running backend must read a previous key (F6 part A: it logs vault.master_rewrapped at every start) and hold
  # this file's master key: else, once redeployed, it could open no data key.
  backend_started
  backend_holds "$MASTER" ||
    die "$BACKEND_CONTAINER does not hold the $MASTER of $B: settle that first (README.md, \"The vault's master key\"); nothing was changed"
  start_line
  [ "$KIND" = line ] ||
    die "the log of $BACKEND_CONTAINER has no vault.master_rewrapped line since it started: its release cannot read a previous key (F6 part A, 2026-12-07), or its start is not complete; nothing was changed"
  old=$(value "$B" "$MASTER")
  new=$(openssl rand -base64 32)
  [[ $new =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "openssl gave no random key; nothing was changed"
  [ "$new" != "$old" ] && [ "$new" != "$(value "$B" "$INDEX")" ] || die "the new key equals a key in use; nothing was changed"
  write_master "$new" "$old"
  unset new old
  echo "    $MASTER: replaced in $B"
  echo "    $PREVIOUS: holds the key it replaced, until finish"
  echo "DONE: nothing secret was printed. The running backend still holds the old master key alone."
  echo "NEXT, the steps of README.md, \"The vault's master key\" (step 1, the CI pause, comes before this command:"
  echo "if $CI_HOME/PAUSED is not there yet, touch it now and wait until \`systemctl is-active gmshield-ci\` says inactive):"
  echo "    3. Store the new $MASTER in the password manager as a new entry, and keep the old key's entry"
  echo "       (INFRASTRUCTURE.md, \"Key copy\"). In your own SSH session, read it with"
  echo "       sed -n 's/^$MASTER=//p' $B"
  echo "       then clear the terminal. Do it before the next nightly backup (03:30 Sao Paulo time): from then on the"
  echo "       backups hold data keys under the new key, and no backup can be read without that copy."
  echo "    4. $REDEPLOY_BACKEND"
  echo "       The site is down while the backend is created again; its start wraps every data key under the new key."
  echo "    5. bash $RUNNER/deploy/data-credentials.sh finish vault-master-key"
  echo "       It removes the old key from $B only once the backend's start line says nothing is left under it,"
  echo "       and prints the last steps. Until then CI stays paused."
  echo "    A rollback brings back the previous container, which holds the old key alone: run step 4 again."
}
finish_master() {
  echo "==> Finish vault-master-key"
  master_key_files
  if ! has "$B" "$PREVIOUS"; then
    echo "    $PREVIOUS: already done (no rotation to finish)"
    return 0
  fi
  backend_started
  backend_holds "$MASTER" "$PREVIOUS" ||
    die "$BACKEND_CONTAINER does not hold the $HELD_MISSING of $B: it was not created again since the rotation. Run $REDEPLOY_BACKEND first; nothing was changed"
  start_line
  [ "$MISMATCH" = 0 ] ||
    die "the log of $BACKEND_CONTAINER has vault.master_key_mismatch: data keys open under neither key it holds. Keep both keys; README.md, \"The vault's master key\"; nothing was changed"
  if [ "$KIND" != line ]; then
    [ "$FAILED" = 0 ] ||
      die "the log of $BACKEND_CONTAINER has vault.master_rewrap_failed and no vault.master_rewrapped line: redeploy backend again; nothing was changed"
    die "the log of $BACKEND_CONTAINER has no vault.master_rewrapped line since it started: wait until its start is complete, then run finish again; nothing was changed"
  fi
  [ "$LEFT" != -1 ] && [ "$UNREADABLE" != -1 ] ||
    die "the vault.master_rewrapped line of $BACKEND_CONTAINER has counts that are not numbers: check the backend's version (F6 part A, 2026-12-07 or later); nothing was changed"
  [ "$PREV" = true ] ||
    die "the vault.master_rewrapped line of $BACKEND_CONTAINER says previousKey=false: it started without the previous key; redeploy backend first; nothing was changed"
  [ "$LEFT" = 0 ] ||
    die "the vault.master_rewrapped line of $BACKEND_CONTAINER says left=$LEFT: data keys are still under the old key; redeploy backend again; nothing was changed"
  [ "$UNREADABLE" = 0 ] ||
    die "the vault.master_rewrapped line of $BACKEND_CONTAINER says unreadable=$UNREADABLE; README.md, \"The vault's master key\"; nothing was changed"
  echo "    $BACKEND_CONTAINER holds both keys and its start left nothing under the old one (left=0, unreadable=0)"
  write_master "$(value "$B" "$MASTER")" ""
  echo "    $PREVIOUS: removed from $B"
  echo "DONE: nothing secret was printed. The running backend still holds the old key as its previous one."
  echo "NEXT, the steps of README.md, \"The vault's master key\":"
  echo "    6. $REDEPLOY_BACKEND"
  echo "       The site is down while the backend is created again. Then check its start line:"
  echo "       docker logs $BACKEND_CONTAINER 2>&1 | grep -F '\"vault.master_'"
  echo "       vault.master_rewrapped must say \"previousKey\":false, \"left\":0 and \"unreadable\":0, with no"
  echo "       vault.master_key_mismatch line. If it does not, put the old key back as $PREVIOUS (the README's step 6"
  echo "       says how, without showing it), redeploy, and run finish again once its checks pass."
  echo "    7. rm $CI_HOME/PAUSED"
  echo "    8. Keep the old key's entry in the password manager 30 days (until $(date -d '+30 days' +%F)), and delete it only"
  echo "       once no backup snapshot older than step 4 is left: those backups hold data keys under it, and restoring one"
  echo "       needs it as $PREVIOUS."
}
if [ "$ROTATE" = vault-master-key ]; then rotate_master; exit 0; fi
if [ -n "$FINISH" ]; then finish_master; exit 0; fi
if [ -n "$ROTATE" ]; then rotate "$ROTATE"; exit 0; fi
if [ -n "$SET" ]; then set_value "$SET"; exit 0; fi

if backend_serves_https; then BACKEND_URL=$BACKEND_HTTPS; BACKEND_SCHEME=HTTPS
else BACKEND_URL=$BACKEND_HTTP; BACKEND_SCHEME="HTTP: the deployed backend does not serve HTTPS yet"; fi
leftovers

echo "==> 1/5 The stack's own secrets ($STACK_ENV)"
secret "$STACK_ENV" POSTGRES_PASSWORD
secret "$STACK_ENV" REDIS_PROBE_PASSWORD
secret "$STACK_ENV" QDRANT_API_KEY

echo "==> 2/5 The backend ($B)"
setting "$B" GMSHIELD_DB_URL "jdbc:postgresql://postgres:5432/gmshield?sslmode=verify-full&sslrootcert=$CA"
setting "$B" GMSHIELD_DB_USER gmshield_backend
secret "$B" GMSHIELD_DB_PASSWORD
setting "$B" GMSHIELD_REDIS_HOST redis
setting "$B" GMSHIELD_REDIS_PORT 6379
setting "$B" GMSHIELD_REDIS_USERNAME backend
secret "$B" GMSHIELD_REDIS_PASSWORD
key_b64 "$B" GMSHIELD_VAULT_MASTER_KEY
key_b64 "$B" GMSHIELD_VAULT_INDEX_KEY
# Story 1.9: the Google OAuth client (redirect URI <GMSHIELD_PUBLIC_URL>/auth/google/callback, the public URL
# being set in the backend's .gmshield/pipeline.toml). Created by Dalton in the Google Cloud console.
placeholder "$B" GMSHIELD_GOOGLE_CLIENT_ID
placeholder "$B" GMSHIELD_GOOGLE_CLIENT_SECRET
# Story 8.1: the Gmail app password of resenhasecretarpg@gmail.com, the one sender of every account mail (sign-up
# confirmation, recovery, password and email changes), sent through smtp.gmail.com:587 with STARTTLS. Created by
# Dalton in that Google account (2-Step Verification, then App passwords). The backend needs it only once
# GMSHIELD_PASSWORD_SIGN_UP=true; with sign-up off an empty value is fine.
placeholder "$B" GMSHIELD_MAIL_APP_PASSWORD "needed before GMSHIELD_PASSWORD_SIGN_UP=true"
# Story 1.10: the frontend's service credential. The backend refuses every /api/v1 call without it; the same
# value goes into frontend.env below (copied dies when the two differ).
secret "$B" GMSHIELD_FRONTEND_CREDENTIAL
# Story 1.12: the worker's credential. The backend refuses every /internal/v1 call without it; the same value
# goes into worker.env below (copied dies when the two differ).
secret "$B" GMSHIELD_WORKER_CREDENTIAL

echo "==> 3/5 The worker ($W)"
backend_address "$W"
setting "$W" GMSHIELD_REDIS_HOST redis
setting "$W" GMSHIELD_REDIS_PORT 6379
setting "$W" GMSHIELD_REDIS_USERNAME worker
secret "$W" GMSHIELD_REDIS_PASSWORD
setting "$W" GMSHIELD_QDRANT_URL https://qdrant:6333
copied "$STACK_ENV" QDRANT_API_KEY "$W" GMSHIELD_QDRANT_API_KEY qdrant-key
copied "$B" GMSHIELD_WORKER_CREDENTIAL "$W" GMSHIELD_WORKER_CREDENTIAL worker-credential
# Story 2.10: the model provider's key, entered by hand. Azure OpenAI is the active provider: its key comes with the
# resource's v1 URL. The worker refuses to start without at least one provider's key, and an Azure key without its URL.
{ has "$W" GMSHIELD_AZURE_OPENAI_API_KEY && has "$W" GMSHIELD_AZURE_OPENAI_BASE_URL; } || echo "    note: GMSHIELD_AZURE_OPENAI_API_KEY and GMSHIELD_AZURE_OPENAI_BASE_URL (https://<resource>.openai.azure.com/openai/v1/) are not both set; add them by hand"

echo "==> 4/5 The frontend ($F)"
backend_address "$F"
copied "$B" GMSHIELD_FRONTEND_CREDENTIAL "$F" GMSHIELD_FRONTEND_CREDENTIAL frontend-credential

echo "==> 5/5 The Redis accounts ($ACL)"
acl=$(acl_text "$(hash_of "$B" GMSHIELD_REDIS_PASSWORD)" "$(hash_of "$W" GMSHIELD_REDIS_PASSWORD)" \
  "$(hash_of "$STACK_ENV" REDIS_PROBE_PASSWORD)")
if [ -f "$ACL" ] && [ "$(cat "$ACL")" = "$acl" ]; then echo "    already done"
else
  install -d -m 700 "$STACK"
  printf '%s\n' "$acl" > "$ACL.tmp"; chmod 600 "$ACL.tmp"; mv "$ACL.tmp" "$ACL"
  echo "    written (restart Redis to load it: bash deploy/stack.sh up)"
fi
chmod 700 "$SECRETS"
echo "DONE: nothing secret was printed"
