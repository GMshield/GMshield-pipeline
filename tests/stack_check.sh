#!/usr/bin/env bash
# Story 1.6: every row of the I/O matrix against the live data stack on roberto-server. Run as roberto:
#   bash tests/stack_check.sh             every row
#   bash tests/stack_check.sh replaced    only the rows of replaced credentials (security report F5), of the
#                                         apps' secrets folders (F17 part B) and of the data stack's secrets
#                                         (F17 part C), in seconds: the step between `stack.sh up` and
#                                         `redeploy` of a rotation
#   bash tests/stack_check.sh left        only the rows of secrets left behind (security report F10): the
#                                         authority's key and old copies of the env files, in a second
#   bash tests/stack_check.sh https       only the rows of the backend's HTTPS listener (L9), in seconds
# Each check prints PASS, FAIL or SKIP; the exit status is 1 when any check fails. Nothing secret is
# printed or put on a command line: passwords reach the check containers through the environment.
# Side effects: the backend's consumer group `workers` exists on both work streams afterwards (the backend
# creates it anyway). certs.sh issue reruns only when `certs.sh pending` says it has nothing to create or
# replace; otherwise the row fails with what is pending and nothing is issued (on 2026-12-05 this check
# itself issued the backend's leaf, which a merge had added). data-credentials.sh is still rerun for real:
# it generates a secret a merge added, and by its own design a rerun moves the backend's old address
# (http://gmshield-backend:8080) in frontend.env and worker.env to HTTPS.
# The rows of the apps' health run against the production stack only, never against a trial copy.
# The rows of security report F2 and F8 (what gmshield-outbound and gmshield-tunnel may send, SSH from the
# LAN only) run once `sudo bash deploy/secure-network.sh apply` has run on this machine; until then: SKIP.
# The rows of security report F3 and F9 (SSH with the key only, no crash dump) run once
# `sudo bash deploy/secure-host.sh apply` has run on this machine; until then: SKIP. They read what roberto
# can read; what needs root (sshd -T, the next boot's command line) is one SKIP that names the command, and
# the comparison with the drop-in sshd was reloaded with is another where /var/lib/gmshield is closed. Two
# of them crash a throwaway process on purpose, one on the server and one in a container, to see that no
# core file and no report is written.
# The rows of security report F10 fail while the authority's key (~/gmshield-ci/ca/ca.key) or a temporary copy of
# it is on the server, while an old copy (*.bak, *.old, *.orig, *.save, *~) is in ~/gmshield-ci/secrets or ~/stack,
# or when one of those folders cannot be read. With the key away every certificate row passes as before.
#
# tests/stack_trial.sh runs it against a throwaway copy of the stack with these overrides:
#   STACK_CHECK_PREFIX  container-name prefix (default none)    STACK_CHECK_NETS  network prefix (default gmshield-)
#   STACK_CHECK_BACKEND  where the rows of replaced credentials ask the backend (default: GMSHIELD_BACKEND_URL of
#                        the client's env file), for a backend reached under another address; the trial needs none
#                        (its stand-in is gmshield-backend on the trial's networks)
#   GMSHIELD_HOME, GMSHIELD_STACK  as in deploy/*.sh
set -uo pipefail
umask 077
ONLY=${1:-}
if [ $# -gt 1 ] || { [ -n "$ONLY" ] && [ "$ONLY" != replaced ] && [ "$ONLY" != left ] && [ "$ONLY" != https ]; }; then
  echo "Usage: $0 [replaced|left|https]" >&2; exit 2
fi

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(dirname "$HERE")
CI_HOME=${GMSHIELD_HOME:-$HOME/gmshield-ci}
STACK=${GMSHIELD_STACK:-$HOME/stack}
PFX=${STACK_CHECK_PREFIX:-}
NET=${STACK_CHECK_NETS:-gmshield-}
CERTS=$CI_HOME/certs
COMPOSE=$STACK/compose.yaml
OLLAMA=172.30.5.1:11434               # production addresses: the Ollama rows always use them
INTERNAL=(edge app data work model)

PASSES=0; FAILS=0; SKIPS=0
pass() { echo "PASS  $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }
skip() { echo "SKIP  $*"; SKIPS=$((SKIPS + 1)); }
note() { echo "NOTE  $*"; }           # worth knowing, judged by no row
expect() {   # expect <ok|refused> <description> <command...>: ok = exit 0, refused = non-zero exit
  local want=$1 what=$2; shift 2
  if "$@" >/dev/null 2>&1; then [ "$want" = ok ] && pass "$what" || fail "$what (it succeeded)"
  else [ "$want" = refused ] && pass "$what" || fail "$what (it was refused)"; fi
}
section() { echo; echo "== $*"; }
value() { [ -f "$1" ] && sed -n "s/^$2=//p" "$1" | tail -n 1 || true; }
image_of() { sed -n "s/^ *image: *\(.*$1.*@sha256:[0-9a-f]*\).*/\1/p" "$COMPOSE" | head -n 1; }

[ -f "$COMPOSE" ] || { echo "no $COMPOSE: deploy the stack first (bash deploy/stack.sh up)"; exit 1; }
PG_IMAGE=$(image_of postgres); REDIS_IMAGE=$(image_of redis)
CURL_IMAGE=$(sed -n 's/^zap *= *"\(.*\)".*/\1/p' "$REPO/tools.toml")
[ -n "$PG_IMAGE" ] && [ -n "$REDIS_IMAGE" ] && [ -n "$CURL_IMAGE" ] || { echo "cannot find the check images"; exit 1; }

export PGPASSWORD REDISCLI_AUTH QAPI
BACKEND_ENV=$CI_HOME/secrets/backend.env
WORKER_ENV=$CI_HOME/secrets/worker.env
CA=$CERTS/backend/ca.crt
TMP=$(mktemp -d)
PROBES=()                             # the probe containers of the F2 and F8 rows
cleanup() {
  rm -rf "$TMP"
  if [ "${#PROBES[@]}" -gt 0 ]; then docker rm -f "${PROBES[@]}" >/dev/null 2>&1; fi
}
trap cleanup EXIT
# An authority nobody trusts, for the "unverified certificate" rows.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout "$TMP/other.key" \
  -out "$TMP/other.crt" -days 2 -subj "/CN=another authority" >/dev/null 2>&1
chmod 644 "$TMP/other.crt"; chmod 755 "$TMP"

# psql <network> <ca file> <conninfo> <sql>, with $PGPASSWORD
psql_on() { docker run --rm --network "$NET$1" -e PGPASSWORD -v "$2:/ca.crt:ro" "$PG_IMAGE" \
              psql -X -q -t -A "$3 sslrootcert=/ca.crt connect_timeout=8" -c "$4"; }
# rcli <ca file> <redis-cli args...>, with $REDISCLI_AUTH; prints the reply
rcli() { local ca=$1; shift; docker run --rm --network "${NET}work" -e REDISCLI_AUTH -v "$ca:/ca.crt:ro" \
           "$REDIS_IMAGE" redis-cli --no-auth-warning -h redis "$@"; }
reply_has() { local want=$1; shift; "$@" 2>&1 | grep -q -- "$want"; }
# curl_on <network> <ca file> <url> [with-key|with-bearer]: HTTP status code. The key comes from $QAPI inside the
# container, and curl reads the header from its standard input (-H @-), written by the shell's own printf: the
# value is on no command line, not curl's either (the host's process list shows a container's processes).
curl_on() {
  local hdr=""
  case ${4:-} in
    with-key) hdr="printf 'api-key: %s\n' \"\$QAPI\" | " ;;
    with-bearer) hdr="printf 'Authorization: Bearer %s\n' \"\$QAPI\" | " ;;
  esac
  docker run --rm --network "$NET$1" -e QAPI -v "$2:/ca.crt:ro" --entrypoint sh "$CURL_IMAGE" \
    -c "${hdr}curl -sS -o /dev/null -w '%{http_code}' -m 8 --cacert /ca.crt ${hdr:+-H @-} '$3'" 2>/dev/null
}
PGI="host=postgres port=5432 dbname=gmshield user=gmshield_backend sslmode=verify-full"
B_DB=$(value "$BACKEND_ENV" GMSHIELD_DB_PASSWORD)
B_REDIS=$(value "$BACKEND_ENV" GMSHIELD_REDIS_PASSWORD)
W_REDIS=$(value "$WORKER_ENV" GMSHIELD_REDIS_PASSWORD)
Q_KEY=$(value "$STACK/.env" QDRANT_API_KEY)
SUPER=$(value "$STACK/.env" POSTGRES_PASSWORD)

finish() { echo; echo "$PASSES passed, $FAILS failed, $SKIPS skipped"; [ "$FAILS" = 0 ]; }

# The private authority's key is needed once a year, to renew the leaves: between renewals it lives in Dalton's
# password manager only (deploy/certs.sh authority-off, authority-on). Old copies of an env file keep a second copy
# of the vault keys and of replaced keys: compared with the live file, then deleted (docs/secrets.md, "Secrets left behind").
# Names only. Every certificate row passes with the key away: `certs.sh issue` reruns with ca.crt alone.
left_behind() {
  local found dir depth
  section "No secret left behind (security report F10)"
  # names <folder> <find tests...>: the names found, one line, space separated (never through xargs, which a quote
  # in a name would stop); exit 1 when the folder cannot be read whole.
  names() { local d=$1 out; shift; [ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ] || return 1
            out=$(find "$d" "$@" -printf '%P\n' 2>/dev/null) || return 1
            LC_ALL=C sort <<<"$out" | paste -sd ' '; }
  if [ ! -d "$CI_HOME/ca" ] || [ ! -r "$CI_HOME/ca" ] || [ ! -x "$CI_HOME/ca" ]; then
    fail "the authority's folder $CI_HOME/ca is missing or cannot be read"
  elif [ -e "$CI_HOME/ca/ca.key" ]; then
    fail "the authority's key is on the server ($CI_HOME/ca/ca.key): once its copy is stored, bash $REPO/deploy/certs.sh authority-off"
  elif [ -s "$CI_HOME/ca/ca.crt" ]; then pass "the authority's key is off the server (ca.crt stays)"
  else fail "there is no authority: $CI_HOME/ca/ca.crt is missing"; fi
  if ! found=$(names "$CI_HOME/ca" -name '.ca.key.*'); then
    fail "cannot read $CI_HOME/ca for copies of the authority's key"
  elif [ -n "$found" ]; then
    fail "a copy of the authority's key that certs.sh authority-on left behind is in $CI_HOME/ca: $found (delete it)"
  else pass "no copy of the authority's key beside it in $CI_HOME/ca"; fi
  # ~/gmshield-ci/secrets whole; ~/stack at its top only (its env file and account list: no data of a service).
  for dir in "$CI_HOME/secrets" "$STACK"; do
    depth=(); [ "$dir" = "$STACK" ] && depth=(-maxdepth 1)
    if ! found=$(names "$dir" "${depth[@]}" \( -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*.save' -o -name '*~' \)); then
      fail "cannot read $dir for old copies of its files"
    elif [ -n "$found" ]; then
      fail "old copies in $dir: $found (compare each with its live file, then delete it: docs/secrets.md, \"Secrets left behind\")"
    else pass "no old copy (*.bak, *.old, *.orig, *.save, *~) in $dir"; fi
  done
}
# The backend's HTTPS listener (L9): its rows, at the end of a whole run, or alone (`https`).
https_rows() {
  section "The backend serves HTTPS only (L9): verified from its two callers' networks"
  # Production's backend answers on 8443 only, with the leaf naming gmshield-backend (L9 part B); the frontend and the
  # worker call it there, verified against the authority's certificate in their own certificates folder.
  if [ "$(docker inspect -f '{{.State.Running}}' "${PFX}gmshield-backend" 2>/dev/null)" != true ]; then
    skip "${PFX}gmshield-backend is not running here: the backend's HTTPS rows"
    return 0
  fi
  local HEALTH=https://gmshield-backend:8443/actuator/health pair n client rc url c
  for pair in "app:frontend" "work:worker"; do
    n=${pair%%:*}; client=${pair##*:}
    # A missing file would make docker create a root-owned folder at its path: never mounted then.
    if [ ! -f "$CERTS/$client/ca.crt" ]; then fail "backend: HTTPS health from $NET$n: $CERTS/$client/ca.crt missing"
    elif [ "$(curl_on "$n" "$CERTS/$client/ca.crt" "$HEALTH")" = 200 ]; then
      pass "backend: HTTPS health with the $client's authority file, from $NET$n"
    else fail "backend: HTTPS health with the $client's authority file, from $NET$n"; fi
    [ "$(curl_on "$n" "$TMP/other.crt" "$HEALTH")" = 000 ] &&
      pass "backend: another authority is refused, from $NET$n" ||
      fail "backend: another authority was not refused, from $NET$n"
  done
  # TLS 1.3 only, and every filter: no credential, no /api/v1 or /internal/v1.
  rc=$(docker run --rm --network "${NET}app" -v "$CA:/ca.crt:ro" --entrypoint curl "$CURL_IMAGE" \
         -sS -o /dev/null -m 8 --cacert /ca.crt --tls-max 1.2 "$HEALTH" >/dev/null 2>&1; echo $?)
  case $rc in                           # 35: the handshake failed (curl's SSL connect error)
    35) pass "backend: TLS 1.2 is refused" ;;
    0) fail "backend: TLS 1.2 was accepted" ;;
    *) fail "backend: TLS 1.2 could not be checked (curl exit $rc)" ;;
  esac
  [ "$(curl_on app "$CA" https://gmshield-backend:8443/api/v1/version)" = 401 ] &&
    pass "backend: /api/v1 over HTTPS needs the frontend's credential" ||
    fail "backend: /api/v1 over HTTPS without a credential was not a 401"
  [ "$(curl_on work "$CA" https://gmshield-backend:8443/internal/v1/version)" = 401 ] &&
    pass "backend: /internal/v1 over HTTPS needs the worker's credential" ||
    fail "backend: /internal/v1 over HTTPS without a credential was not a 401"
  # Nothing on 8080 (L9 part B): the name resolves, the port refuses the connection (curl exit 7). A backend released
  # before L9 part B still answers there over plain HTTP.
  for n in app work; do
    rc=$(docker run --rm --network "$NET$n" --entrypoint curl "$CURL_IMAGE" \
           -sS -o /dev/null -m 8 http://gmshield-backend:8080/actuator/health >/dev/null 2>&1; echo $?)
    case $rc in
      7) pass "backend: nothing answers on gmshield-backend:8080, from $NET$n" ;;
      0|22|52|56) fail "backend: gmshield-backend:8080 still answers from $NET$n (expected until the backend release with L9 part B)" ;;
      *) fail "backend: gmshield-backend:8080 from $NET$n could not be checked (curl exit $rc)" ;;
    esac
  done
  for client in frontend worker; do
    url=$(value "$CI_HOME/secrets/$client.env" GMSHIELD_BACKEND_URL)
    [ "$url" = https://gmshield-backend:8443 ] && pass "$client.env: the backend's address is HTTPS" ||
      fail "$client.env: the backend's address is not HTTPS (rerun deploy/data-credentials.sh)"
    # What the running container was created with: a container made before the move still calls 8080, which the
    # backend's part B release closes. The value is only compared, never printed.
    c=${PFX}gmshield-$client
    if ! docker inspect "$c" >/dev/null 2>&1; then skip "$c is not deployed here: its backend address"
    elif [ "$(docker inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null |
              sed -n 's/^GMSHIELD_BACKEND_URL=//p' | tail -n 1)" = https://gmshield-backend:8443 ]; then
      pass "$c calls the backend over HTTPS"
    else fail "$c does not call https://gmshield-backend:8443: redeploy $client before the backend release"; fi
  done
}
if [ "$ONLY" = left ]; then left_behind; finish; exit $?; fi
if [ "$ONLY" = https ]; then https_rows; finish; exit $?; fi

section "Replaced credentials (security report F5): what each app's container holds, and what the files hold"
# A container keeps the env file it was created with. After `deploy/data-credentials.sh rotate <name>` an app's
# container holds the old value until `python3 -m gmshield_ci redeploy <app>`. While it does, the service must
# refuse that old value and accept the file's new one (two PASS rows), and the container is reported as still
# to be redeployed (a FAIL row, with the command). Values are read from `docker inspect` and from the files
# into this shell, and reach the probe containers through the environment: never printed, never a command line.
# Security report F17 part B: a container the pipeline created since then holds the secrets of its service's list
# as files, in its own folder mounted at /run/gmshield/secrets; a key with a file there is read from it (the shell's
# own read, one trailing line end removed as the apps do), any other from the container's environment.
FRONTEND_ENV=$CI_HOME/secrets/frontend.env
SECRETS_AT=/run/gmshield/secrets
secrets_folder() {   # secrets_folder <container>: the host folder mounted at $SECRETS_AT, or nothing
  docker inspect "$1" --format "{{range .Mounts}}{{if eq .Destination \"$SECRETS_AT\"}}{{.Source}}{{end}}{{end}}" 2>/dev/null
}
from_file() {   # from_file <file>: its value (never printed by this shell but into a pipe or a variable)
  local v; v=$(< "$1"); printf '%s\n' "${v%$'\r'}"
}
held() {   # held <container> <key>: the value the container was created with (searched, never printed)
  local folder; folder=$(secrets_folder "$1")
  if [ -n "$folder" ] && [ -f "$folder/$2" ]; then from_file "$folder/$2"; return; fi
  docker inspect "$1" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sed -n "s/^$2=//p" | tail -n 1
}
container_lines() {   # container_lines <container>: its environment's lines, and one NAME=value line per secret file
  local folder f
  docker inspect "$1" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null
  folder=$(secrets_folder "$1")
  [ -n "$folder" ] && [ -d "$folder" ] || return 0
  for f in "$folder"/*; do
    [ -f "$f" ] || continue
    printf '%s=%s\n' "${f##*/}" "$(from_file "$f")"
  done
}
# The secret lists of the three apps, one line each ("<app> NAME NAME..."), from gmshield_ci/config.py, read once.
# Without them the comparison below cannot tell an empty secret from a change, and the rows of F17 part B cannot
# run: one FAIL says so, before either.
if ! SECRET_LISTS=$(cd "$REPO" && python3 -c "
from gmshield_ci.config import SECRET_FILES
for app, names in SECRET_FILES.items(): print(app, *names)" 2>&1) || [ -z "$SECRET_LISTS" ]; then
  fail "cannot read the apps' secret lists from $REPO/gmshield_ci/config.py (python3 -c 'from gmshield_ci.config import SECRET_FILES')"
  SECRET_LISTS=""
fi
listed() { sed -n "s/^$1 //p" <<<"$SECRET_LISTS" | tr ' ' '\n'; }
ask_backend() {   # ask_backend <network> <client's env file> <path>, with $QAPI: 0 accepted, 1 refused, 2 no answer
  local url=${STACK_CHECK_BACKEND:-$(value "$2" GMSHIELD_BACKEND_URL)} code
  code=$(curl_on "$1" "$CA" "$url$3" with-bearer)
  case $code in
    200) return 0 ;;
    401) return 1 ;;
    *) return 2 ;;
  esac
}
# accepts <kind> <value>: 0 the service takes the value now, 1 it refuses that value, 2 it gave no such answer
# (down, unreachable): a service that is down is never counted as refusing.
accepts() {
  local out
  case $1 in
    postgres)
      PGPASSWORD=$2
      out=$(psql_on data "$CA" "$PGI" "select 1" 2>&1) && return 0
      case $out in *"password authentication failed"*) return 1 ;; esac
      return 2
      ;;
    redis-backend|redis-worker)
      REDISCLI_AUTH=$2
      if [ "$1" = redis-backend ]; then out=$(rcli "$CA" --tls --cacert /ca.crt --user backend PING 2>&1)
      else out=$(rcli "$CERTS/worker/ca.crt" --tls --cacert /ca.crt --user worker PING 2>&1); fi
      case $out in
        *PONG*) return 0 ;;
        *WRONGPASS*) return 1 ;;
      esac
      return 2
      ;;
    qdrant)
      QAPI=$2
      case $(curl_on work "$CERTS/worker/ca.crt" https://qdrant:6333/collections with-key) in
        200) return 0 ;;
        401) return 1 ;;
      esac
      return 2
      ;;
    frontend) QAPI=$2; ask_backend app "$FRONTEND_ENV" /api/v1/version ;;
    worker) QAPI=$2; ask_backend work "$WORKER_ENV" /internal/v1/version ;;
  esac
}
# replaced_row <app> <key> <env file> <kind> <who checks it> <what makes the checker take the file's value>
# kind "held": nothing checks the value over the network (the backend's own copy of a service credential).
replaced_row() {
  local app=$1 key=$2 file=$3 kind=$4 svc=$5 apply=$6 c=${PFX}gmshield-$1 old new rc
  local redeploy="(cd $REPO && python3 -m gmshield_ci redeploy $app)" name; name=$(basename "$file")
  if ! docker inspect "$c" >/dev/null 2>&1; then skip "$c is not deployed here: its $key"; return; fi
  old=$(held "$c" "$key"); new=$(value "$file" "$key")
  if [ -z "$new" ]; then fail "$key is missing in $name"; return; fi
  if [ -z "$old" ]; then skip "$c was created without $key"; return; fi
  if [ "$old" = "$new" ]; then
    if [ "$kind" = held ]; then pass "$c holds the $key of $name"; return; fi
    accepts "$kind" "$new"; rc=$?
    case $rc in
      0) pass "$svc accepts the $key that $c and $name hold" ;;
      1) fail "$svc refuses the $key that $c and $name hold: $apply" ;;
      *) fail "$svc cannot be asked about the $key that $c and $name hold (is it running?)" ;;
    esac
    return
  fi
  if [ "$kind" != held ]; then
    accepts "$kind" "$old"; rc=$?
    case $rc in
      1) pass "$svc refuses the replaced $key that $c still holds" ;;
      0) fail "$svc still accepts the replaced $key that $c holds: $apply" ;;
      *) fail "$svc cannot be asked about the replaced $key that $c holds (is it running?)" ;;
    esac
    accepts "$kind" "$new"; rc=$?
    case $rc in
      0) pass "$svc accepts the new $key of $name" ;;
      1) fail "$svc does not accept the new $key of $name yet: $apply" ;;
      *) fail "$svc cannot be asked about the new $key of $name (is it running?)" ;;
    esac
  fi
  fail "$c still holds a replaced $key: $redeploy"
}
UP="bash $REPO/deploy/stack.sh up"
BACKEND_FIRST="(cd $REPO && python3 -m gmshield_ci redeploy backend)"
replaced_row backend GMSHIELD_DB_PASSWORD "$BACKEND_ENV" postgres postgres "$UP"
replaced_row backend GMSHIELD_REDIS_PASSWORD "$BACKEND_ENV" redis-backend redis "$UP"
replaced_row worker GMSHIELD_REDIS_PASSWORD "$WORKER_ENV" redis-worker redis "$UP"
replaced_row worker GMSHIELD_QDRANT_API_KEY "$WORKER_ENV" qdrant qdrant "$UP"
replaced_row backend GMSHIELD_FRONTEND_CREDENTIAL "$BACKEND_ENV" held "" ""
replaced_row frontend GMSHIELD_FRONTEND_CREDENTIAL "$FRONTEND_ENV" frontend "the backend" "$BACKEND_FIRST"
replaced_row backend GMSHIELD_WORKER_CREDENTIAL "$BACKEND_ENV" held "" ""
replaced_row worker GMSHIELD_WORKER_CREDENTIAL "$WORKER_ENV" worker "the backend" "$BACKEND_FIRST"
# A redeploy (or a release) gives a container its whole env file as it is now, not one value: name every line of
# the file that the container was not created with (a value replaced or added since: the credential just rotated,
# an address waiting for a release, a hand edit), so that nothing rides along unnoticed. Only that is compared:
# not a key removed from the file, the certificates or the container's options. Names only; the lines are
# compared in pipes, sorted and compared in one locale. A container with a secrets folder (F17 part B) is compared
# with its files too; a secret of its list left empty in the file has no file, as the app reads it: not a change.
for app in backend worker frontend; do
  c=${PFX}gmshield-$app; f=$CI_HOME/secrets/$app.env
  docker inspect "$c" >/dev/null 2>&1 && [ -f "$f" ] || continue
  empties=""; [ -n "$(secrets_folder "$c")" ] && empties=$(listed "$app" | sed 's/$/=/')
  differ=$(LC_ALL=C comm -13 <(container_lines "$c" | LC_ALL=C sort) \
                    <(grep -E '^[A-Za-z_][A-Za-z0-9_]*=' "$f" | grep -vxF -f <(printf '%s' "$empties") | LC_ALL=C sort) |
             sed 's/=.*//' | xargs)
  if [ -n "$differ" ]; then note "creating $c again (a redeploy or a release) gives it, from $app.env, a value it was not created with: $differ"; fi
done

section "Secrets as files (security report F17 part B): each app's secrets in its own read-only folder, none in its environment"
# The pipeline gives every production container of an app a folder of its own at /run/gmshield/secrets, and keeps
# the secrets of the app's list out of its environment. A container created before (or a hand-made one) is named,
# with the redeploy that creates it again. Names only. Production's apps are no business of a trial copy.
if [ -n "$PFX" ] || [ "$NET" != gmshield- ]; then
  skip "the apps' secrets folders: this run checks a copy of the stack (containers '$PFX*', networks '$NET*'), not production"
elif [ -z "$SECRET_LISTS" ]; then
  :   # the FAIL row above (the lists could not be read) stands for these rows
else
  for app in backend worker frontend; do
    c=gmshield-$app; redeploy="(cd $REPO && python3 -m gmshield_ci redeploy $app)"
    if ! docker inspect "$c" >/dev/null 2>&1; then skip "$c is not deployed here: its secrets folder"; continue; fi
    inenv=$(docker inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sed 's/=.*//' |
              grep -xF -f <(listed "$app") | LC_ALL=C sort -u | xargs)
    if [ -z "$inenv" ]; then pass "$c holds no secret of its list in its environment"
    else fail "$c holds secrets in its environment ($inenv): $redeploy"; fi
    rw=$(docker inspect "$c" --format "{{range .Mounts}}{{if eq .Destination \"$SECRETS_AT\"}}{{.RW}}{{end}}{{end}}" 2>/dev/null)
    case $rw in
      false) pass "$c mounts its secrets folder read-only at $SECRETS_AT" ;;
      true) fail "$c mounts its secrets folder writable at $SECRETS_AT: $redeploy" ;;
      *) fail "$c has no secrets folder at $SECRETS_AT: $redeploy" ;;
    esac
  done
fi

section "The data stack's secrets as files (security report F17 part C): none in a data service's environment"
# Since F17 part C compose.yaml mounts the three values of ~/stack/.env as Compose secrets (/run/secrets/<name>), and no
# `environment:` holds one. For postgres, redis and qdrant: the container's environment (`docker inspect`) holds none
# of the three names, and no value of it holds one of the three values (compared in this shell, never printed); the
# server's own process holds none of the three names (/proc/<pid>/environ, read inside the container as the server's
# user, which is who may read it: names only leave the container). A container created by the compose.yaml before
# F17 part C fails, with the command that creates it again. For Postgres only the `docker inspect` row can catch such a
# container: the image's entrypoint takes every POSTGRES_ variable out before it starts the server, so the server
# row passes either way.
DATA_SECRET_NAMES="POSTGRES_PASSWORD REDISCLI_AUTH QDRANT__SERVICE__API_KEY"
PROBE=$(value "$STACK/.env" REDIS_PROBE_PASSWORD)
data_env_secrets() {   # data_env_secrets <container>: the names of its environment that are, or hold, a stack secret
  local line name v s
  docker inspect "$1" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null |
    while IFS= read -r line; do
      name=${line%%=*}; v=${line#*=}
      case " $DATA_SECRET_NAMES " in *" $name "*) echo "$name"; continue ;; esac
      for s in "$SUPER" "$PROBE" "$Q_KEY"; do
        case $v in *"$s"*) if [ -n "$s" ]; then echo "$name"; break; fi ;; esac
      done
    done | LC_ALL=C sort -u | xargs
}
# server_env_names <container> <the server's command name>: the names of that process's environment, one per line;
# exit 3 when no such process runs, 4 when its environment cannot be read. Run as the user and group of the
# container's first process (the server's: the start scripts change to them and every process after them runs as
# them). Both: the kernel shows a process's environment to a caller of the same user and group alone (Qdrant's user
# 10002 has no name in its image, so `-u 10002` alone would run as group 0 and be refused).
server_env_names() {
  local status uid gid
  status=$(docker exec -u 0 "$1" cat /proc/1/status 2>/dev/null)
  uid=$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' <<<"$status")
  gid=$(sed -n 's/^Gid:[[:space:]]*\([0-9]*\).*/\1/p' <<<"$status")
  [ -n "$uid" ] && [ -n "$gid" ] || return 4
  # shellcheck disable=SC2016  # expanded by the container's shell
  docker exec -u "$uid:$gid" "$1" sh -c '
    for p in /proc/[0-9]*; do
      [ "$(cat "$p/comm" 2>/dev/null)" = "$0" ] || continue
      tr "\0" "\n" < "$p/environ" > /dev/null 2>&1 || exit 4
      tr "\0" "\n" < "$p/environ" | sed "s/=.*//"
      exit 0
    done
    exit 3' "$2" 2>/dev/null
}
for pair in postgres:postgres redis:redis-server qdrant:qdrant; do
  svc=${pair%%:*}; server=${pair#*:}; c=$PFX$svc
  if ! docker inspect "$c" >/dev/null 2>&1; then fail "$c does not exist: $UP"; continue; fi
  found=$(data_env_secrets "$c")
  if [ -z "$found" ]; then pass "$c holds none of the data stack's secrets in its environment"
  else fail "$c holds the data stack's secrets in its environment ($found): $UP"; fi
  names=$(server_env_names "$c" "$server"); rc=$?
  case $rc in
    0) found=$(grep -xF -f <(tr ' ' '\n' <<<"$DATA_SECRET_NAMES") <<<"$names" | LC_ALL=C sort -u | xargs)
       if [ -z "$found" ]; then pass "$c: its server process ($server) holds none of the three names in its environment"
       else fail "$c: its server process ($server) holds $found in its environment: $UP"; fi ;;
    3) fail "$c: no process named $server runs in it (is it running?)" ;;
    *) fail "$c: cannot read the environment of its server process ($server)" ;;
  esac
done
if [ "$ONLY" = replaced ]; then finish; exit $?; fi

section "Right client: its own credential over verified TLS"
PGPASSWORD=$B_DB
out=$(psql_on data "$CA" "$PGI" "select current_user || ' ' || ssl || ' ' || version from pg_stat_ssl where pid = pg_backend_pid()" 2>&1)
case $out in "gmshield_backend t TLSv1.3"|"gmshield_backend true TLSv1.3") pass "postgres: gmshield_backend connects over TLS 1.3, verify-full" ;;
             *) fail "postgres: gmshield_backend over verify-full ($out)" ;; esac
REDISCLI_AUTH=$B_REDIS
reply_has OK rcli "$CA" --tls --cacert /ca.crt --user backend SET gmshield:stack-check ok &&
  pass "redis: backend writes gmshield:stack-check over verified TLS" || fail "redis: backend SET over TLS"
rcli "$CA" --tls --cacert /ca.crt --user backend DEL gmshield:stack-check >/dev/null 2>&1
for s in gmshield:work:interactive gmshield:work:ingestion; do      # the backend creates the group
  rcli "$CA" --tls --cacert /ca.crt --user backend XGROUP CREATE "$s" workers '$' MKSTREAM >/dev/null 2>&1
done
QAPI=$Q_KEY
[ "$(curl_on work "$CERTS/worker/ca.crt" https://qdrant:6333/collections with-key)" = 200 ] &&
  pass "qdrant: the worker's key over verified TLS" || fail "qdrant: the worker's key over verified TLS"
REDISCLI_AUTH=$W_REDIS
out=$(rcli "$CERTS/worker/ca.crt" --tls --cacert /ca.crt --user worker XREADGROUP GROUP workers stack-check COUNT 1 STREAMS gmshield:work:ingestion '>' 2>&1)
case $out in *ERR*|*NOPERM*|*NOAUTH*|*WRONGPASS*|*"Could not"*) fail "redis: worker XREADGROUP on gmshield:work:ingestion ($out)" ;;
             *) pass "redis: worker reads its group on gmshield:work:ingestion" ;; esac
out=$(rcli "$CERTS/worker/ca.crt" --tls --cacert /ca.crt --user worker XPENDING gmshield:work:interactive workers 2>&1)
case $out in *ERR*|*NOPERM*|*NOAUTH*|*WRONGPASS*|*NOGROUP*|*"Could not"*) fail "redis: worker XPENDING on gmshield:work:interactive ($out)" ;;
             *) pass "redis: worker XPENDING on gmshield:work:interactive" ;; esac
REDISCLI_AUTH=$B_REDIS
rcli "$CA" --tls --cacert /ca.crt --user backend XGROUP DELCONSUMER gmshield:work:ingestion workers stack-check >/dev/null 2>&1

section "Wrong credential: refused"
PGPASSWORD=wrong-$B_DB
expect refused "postgres: gmshield_backend with a wrong password" psql_on data "$CA" "$PGI" "select 1"
PGPASSWORD=
expect refused "postgres: gmshield_backend without a password" psql_on data "$CA" "$PGI" "select 1"
PGPASSWORD=$SUPER
expect refused "postgres: superuser rpg over TCP, even with its password" \
  psql_on data "$CA" "host=postgres port=5432 dbname=rpg user=rpg sslmode=verify-full" "select 1"
REDISCLI_AUTH=wrong-$B_REDIS
reply_has PONG rcli "$CA" --tls --cacert /ca.crt --user backend PING && fail "redis: backend with a wrong password answered" ||
  pass "redis: backend with a wrong password"
REDISCLI_AUTH=
reply_has PONG rcli "$CA" --tls --cacert /ca.crt PING && fail "redis: no account answered" ||
  pass "redis: no account (default user is off)"
REDISCLI_AUTH=$B_REDIS
reply_has PONG rcli "$CA" --tls --cacert /ca.crt --user default PING && fail "redis: the default user answered" ||
  pass "redis: the default user is off"
QAPI=""
[ "$(curl_on work "$CA" https://qdrant:6333/collections)" = 401 ] && pass "qdrant: no API key" || fail "qdrant: no API key"
QAPI=wrong-$Q_KEY
[ "$(curl_on work "$CA" https://qdrant:6333/collections with-key)" = 401 ] && pass "qdrant: a wrong API key" ||
  fail "qdrant: a wrong API key"

section "Unverified certificate or plain TCP: handshake fails"
PGPASSWORD=$B_DB
expect refused "postgres: a client trusting another authority" psql_on data "$TMP/other.crt" "$PGI" "select 1"
expect refused "postgres: plain TCP (sslmode=disable)" \
  psql_on data "$CA" "host=postgres port=5432 dbname=gmshield user=gmshield_backend sslmode=disable" "select 1"
PG_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${NET}data\").IPAddress}}" "${PFX}postgres" 2>/dev/null)
if [ -n "$PG_IP" ]; then
  expect refused "postgres: a host name the certificate does not name ($PG_IP)" \
    psql_on data "$CA" "host=$PG_IP port=5432 dbname=gmshield user=gmshield_backend sslmode=verify-full" "select 1"
else fail "postgres: cannot find its address on ${NET}data"; fi
# The server certificates name the service, not its address: a client verifying the host name
# refuses them by IP. curl does the TLS handshake (exit 60 = certificate rejected) before any protocol.
tls_by() {   # tls_by <container> <port>: curl's exit code connecting by IP with the right authority
  local ip; ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${NET}work\").IPAddress}}" "$PFX$1" 2>/dev/null)
  [ -n "$ip" ] || { echo none; return; }
  docker run --rm --network "${NET}work" -v "$CA:/ca.crt:ro" --entrypoint curl "$CURL_IMAGE" \
    -sS -o /dev/null -m 8 --cacert /ca.crt "https://$ip:$2/" >/dev/null 2>&1; echo $?
}
for c in "redis 6379" "qdrant 6333"; do
  rc=$(tls_by $c)
  [ "$rc" = 60 ] && pass "${c% *}: a host name the certificate does not name (its IP)" ||
    fail "${c% *}: connecting by IP was not refused by the certificate check (curl exit $rc)"
done
REDISCLI_AUTH=$B_REDIS
reply_has PONG rcli "$CA" --user backend PING && fail "redis: plain TCP answered" || pass "redis: plain TCP"
reply_has PONG rcli "$TMP/other.crt" --tls --cacert /ca.crt --user backend PING && fail "redis: another authority accepted" ||
  pass "redis: a client trusting another authority"
QAPI=$Q_KEY
[ "$(curl_on work "$TMP/other.crt" https://qdrant:6333/collections with-key)" = 000 ] &&
  pass "qdrant: a client trusting another authority" || fail "qdrant: a client trusting another authority"
code=$(curl_on work "$CA" http://qdrant:6333/collections with-key)
[ "$code" != 200 ] && pass "qdrant: plain HTTP ($code)" || fail "qdrant: plain HTTP answered 200"

section "Worker oversteps: NOPERM"
REDISCLI_AUTH=$W_REDIS
wcli() { rcli "$CERTS/worker/ca.crt" --tls --cacert /ca.crt --user worker "$@"; }
reply_has NOPERM wcli GET gmshield:work:ingestion && pass "redis: worker GET" || fail "redis: worker GET"
reply_has NOPERM wcli XADD gmshield:work:ingestion '*' job x && pass "redis: worker XADD" || fail "redis: worker XADD"
reply_has NOPERM wcli KEYS '*' && pass "redis: worker KEYS" || fail "redis: worker KEYS"
reply_has NOPERM wcli XREADGROUP GROUP workers stack-check COUNT 1 STREAMS gmshield:sessions '>' &&
  pass "redis: worker on another key" || fail "redis: worker on another key"
REDISCLI_AUTH=$(value "$STACK/.env" REDIS_PROBE_PASSWORD)
reply_has NOPERM rcli "$CA" --tls --cacert /ca.crt --user probe GET gmshield:x && pass "redis: probe can only PING" ||
  fail "redis: probe can only PING"

section "Ollama from elsewhere"
if docker network inspect gmshield-model >/dev/null 2>&1; then
  addrs=$(ss -Hltn "sport = :11434" 2>/dev/null | awk '{ print $4 }' | sort -u | xargs)
  [ "$addrs" = "$OLLAMA" ] && pass "ollama listens on $OLLAMA alone" || fail "ollama listens on: ${addrs:-nothing} (expected $OLLAMA alone)"
  env=$(systemctl show -p Environment ollama.service 2>/dev/null | tr ' ' '\n')
  [ "$(sed -n 's/^\(Environment=\)\{0,1\}OLLAMA_MAX_LOADED_MODELS=//p' <<<"$env" | tail -n 1)" = 1 ] &&
    pass "ollama: OLLAMA_MAX_LOADED_MODELS=1" || fail "ollama: OLLAMA_MAX_LOADED_MODELS is not 1"
  systemctl show -p After ollama.service 2>/dev/null | grep -q docker.service &&
    pass "ollama starts after Docker" || fail "ollama does not start after Docker"
  tags=$(docker run --rm --network gmshield-model --entrypoint curl "$CURL_IMAGE" -sS -m 8 "http://$OLLAMA/api/tags" 2>/dev/null)
  case $tags in *embeddinggemma*) pass "ollama: reachable from gmshield-model" ;; *) fail "ollama: not reachable from gmshield-model" ;; esac
  case $tags in *qwen3.5*) fail "ollama: qwen3.5:4b is still installed" ;; *embeddinggemma*) pass "ollama: only embeddinggemma:300m" ;;
               *) fail "ollama: model list unreadable" ;; esac
  for n in work data app edge outbound tunnel registry; do
    expect refused "ollama: refused from gmshield-$n" docker run --rm --network "gmshield-$n" --entrypoint curl "$CURL_IMAGE" \
      -sS -m 8 "http://$OLLAMA/api/version"
  done
  lan=$(ip -4 -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  if [ -n "$lan" ]; then expect refused "ollama: not on the LAN address $lan" curl -sS -m 5 "http://$lan:11434/api/version"
  else fail "ollama: cannot find the server's LAN address"; fi
else skip "ollama rows: the production network gmshield-model does not exist"; fi

section "Expiring certificate: check and deploy warn, exit 0"
H=$TMP/expiry
GMSHIELD_HOME=$H bash "$REPO/deploy/certs.sh" issue >/dev/null 2>&1
printf 'subjectAltName=DNS:redis\n' > "$TMP/ext"
openssl req -new -key "$H/certs/redis/tls.key" -subj /CN=redis -out "$TMP/csr" >/dev/null 2>&1 &&
  openssl x509 -req -in "$TMP/csr" -CA "$H/ca/ca.crt" -CAkey "$H/ca/ca.key" -set_serial 5 -days 20 \
    -extfile "$TMP/ext" -out "$H/certs/redis/tls.crt" >/dev/null 2>&1
out=$(GMSHIELD_HOME=$H bash "$REPO/deploy/certs.sh" check); rc=$?
[ "$rc" = 0 ] && grep -q "WARNING: .*redis/tls.crt expires" <<<"$out" && pass "certs.sh check warns about a leaf with 20 days left (exit 0)" ||
  fail "certs.sh check with a 20-day leaf (exit $rc)"
out=$(cd "$REPO" && python3 -c "
from types import SimpleNamespace as N; from pathlib import Path
from gmshield_ci import stages
print('\n'.join(stages.cert_warnings(N(home=Path('$H'), certs_dir=Path('$H/certs')))))" 2>&1)
grep -q "redis/tls.crt expires" <<<"$out" && pass "the deploy stage carries the same warning" || fail "the deploy stage warning ($out)"
out=$(GMSHIELD_HOME=$CI_HOME bash "$REPO/deploy/certs.sh" check 2>&1)
grep -q WARNING <<<"$out" && fail "the live certificates: $out" || pass "the live certificates: $out"

left_behind

section "Rerun scripts: kept, reported already done"
sums() { find "$CI_HOME/ca" "$CI_HOME/certs" "$CI_HOME/secrets" "$STACK/.env" "$STACK/redis-users.acl" -type f -print0 2>/dev/null |
         sort -z | xargs -0 sha256sum; }
before=$(sums)
# A check must not change the server: `pending` asks what `issue` asks and writes nothing.
if out=$(GMSHIELD_HOME=$CI_HOME bash "$REPO/deploy/certs.sh" pending 2>&1); then
  out=$(GMSHIELD_HOME=$CI_HOME bash "$REPO/deploy/certs.sh" issue 2>&1)
  grep -q issued <<<"$out" && fail "certs.sh issue issued something on a rerun" || pass "certs.sh issue: already done"
else
  fail "certs.sh issue has work to do, so it was not rerun here; run: bash deploy/certs.sh issue. Pending:"
  sed 's/^/        /' <<<"$out"
fi
out=$(GMSHIELD_HOME=$CI_HOME GMSHIELD_STACK=$STACK bash "$REPO/deploy/data-credentials.sh" 2>&1)
grep -qE "generated|written" <<<"$out" && fail "data-credentials.sh wrote something on a rerun" || pass "data-credentials.sh: already done"
[ "$before" = "$(sums)" ] && pass "no secret or certificate changed" || fail "a secret or certificate changed on a rerun"

section "No internet except on outbound and tunnel"
for n in "${INTERNAL[@]}"; do
  if [ "$(docker network inspect -f '{{.Internal}}' "$NET$n" 2>/dev/null)" != true ]; then
    fail "$NET$n is missing or not internal"; continue
  fi
  pass "$NET$n is internal"
  expect refused "no internet on $NET$n" docker run --rm --network "$NET$n" --entrypoint curl "$CURL_IMAGE" -sS -m 8 -o /dev/null https://example.com
done
expect ok "internet on ${NET}outbound" docker run --rm --network "${NET}outbound" --entrypoint curl "$CURL_IMAGE" -sS -m 15 -o /dev/null https://example.com
# The tunnel network is cloudflared's route to Cloudflare. Port 7844 is the one port that leaves it once
# deploy/secure-network.sh has run, so this row holds before and after.
[ "$(docker network inspect -f '{{.Internal}}' "${NET}tunnel" 2>/dev/null)" = false ] && pass "${NET}tunnel routes out" ||
  fail "${NET}tunnel is missing or internal"
expect ok "Cloudflare's tunnel port from ${NET}tunnel (region1.v2.argotunnel.com:7844)" docker run --rm --network "${NET}tunnel" \
  --entrypoint timeout "$CURL_IMAGE" 15 bash -c 'exec 3<>/dev/tcp/region1.v2.argotunnel.com/7844'

section "What the internet-facing networks may send, and SSH from the LAN only (security report F2, F8)"
# The rules name the production subnets, so these rows always probe the production networks, as the
# Ollama rows do. A container on gmshield-outbound stands for the backend and the worker; a container on
# gmshield-tunnel and gmshield-edge stands for cloudflared.
EGRESS_UNIT=gmshield-egress.service
tcp() {   # tcp <probe container> <host> <port>: a TCP connection opens within 6 seconds
  docker exec "$1" timeout 6 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$2" "$3"
}
# router_row <probe container> <description> <port>: the router refused from the container. A router that
# does not answer on that port from the host either would pass the row with or without the filter.
router_row() {
  if timeout 6 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$router" "$3" 2>/dev/null; then
    expect refused "$2 ($router:$3)" tcp "$1" "$router" "$3"
  else skip "$2 ($router:$3): the router does not answer on that port from this server either, the row would prove nothing"; fi
}
if [ ! -f "/etc/systemd/system/$EGRESS_UNIT" ]; then
  skip "outbound filter and SSH rows: deploy/secure-network.sh apply has not run on this machine (no $EGRESS_UNIT)"
elif ! docker network inspect gmshield-outbound gmshield-tunnel gmshield-edge >/dev/null 2>&1; then
  fail "the production networks gmshield-outbound, gmshield-tunnel and gmshield-edge are not all there"
else
  state=$(systemctl is-active "$EGRESS_UNIT" 2>/dev/null)
  [ "$state" = active ] && pass "$EGRESS_UNIT loaded the rules (active)" ||
    fail "$EGRESS_UNIT is ${state:-unknown}: the rules were not loaded (sudo bash deploy/secure-network.sh status)"
  [ "$(systemctl is-enabled "$EGRESS_UNIT" 2>/dev/null)" = enabled ] && pass "$EGRESS_UNIT is enabled: it runs at every boot" ||
    fail "$EGRESS_UNIT is not enabled"
  systemctl show -p Before "$EGRESS_UNIT" 2>/dev/null | grep -qw docker.service && pass "$EGRESS_UNIT runs before Docker" ||
    fail "$EGRESS_UNIT does not run before Docker"
  P_OUT=stack-check-outbound-$$; P_TUN=stack-check-tunnel-$$
  PROBES=("$P_OUT" "$P_TUN")
  # --rm: a run that is killed leaves no stopped probe behind (a probe ends by itself after 15 minutes).
  docker run -d --rm --name "$P_OUT" --label gmshield.scratch=1 --network gmshield-outbound --cap-drop ALL \
    --entrypoint sleep "$CURL_IMAGE" 900 >/dev/null 2>&1
  docker create --rm --name "$P_TUN" --label gmshield.scratch=1 --network gmshield-tunnel --cap-drop ALL \
    --entrypoint sleep "$CURL_IMAGE" 900 >/dev/null 2>&1 &&
    docker network connect gmshield-edge "$P_TUN" >/dev/null 2>&1 && docker start "$P_TUN" >/dev/null 2>&1
  router=$(ip -4 route show default 2>/dev/null | awk '{ print $3; exit }')
  lan=$(ip -4 -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  [ -n "$router" ] && [ -n "$lan" ] || fail "cannot find the router's address and the server's LAN address"

  # gmshield-outbound: TCP 443 and 587 to public addresses, and DNS. Nothing else, and nothing private.
  expect ok "outbound: names resolve (DNS)" docker exec "$P_OUT" getent hosts example.com
  expect ok "outbound: a public address on 443 (example.com)" tcp "$P_OUT" example.com 443
  expect ok "outbound: a public address on 587 (smtp.gmail.com)" tcp "$P_OUT" smtp.gmail.com 587
  expect refused "outbound: another port (example.com:80)" tcp "$P_OUT" example.com 80
  expect refused "outbound: Cloudflare's tunnel port is the tunnel network's alone" tcp "$P_OUT" region1.v2.argotunnel.com 7844
  router_row "$P_OUT" "outbound: a LAN address, the router's web page" 80
  router_row "$P_OUT" "outbound: a LAN address on an allowed port" 443
  expect refused "outbound: this server's SSH at the network's gateway (172.30.6.1:22)" tcp "$P_OUT" 172.30.6.1 22
  expect refused "outbound: this server's SSH at its LAN address ($lan:22)" tcp "$P_OUT" "$lan" 22

  # gmshield-tunnel with gmshield-edge: the frontend and Cloudflare's port 7844, and DNS. Nothing else.
  expect ok "tunnel: names resolve (DNS)" docker exec "$P_TUN" getent hosts region1.v2.argotunnel.com
  expect ok "tunnel: Cloudflare's port (region1.v2.argotunnel.com:7844)" tcp "$P_TUN" region1.v2.argotunnel.com 7844
  if docker inspect gmshield-frontend >/dev/null 2>&1; then
    expect ok "tunnel: the frontend answers on gmshield-edge (gmshield-frontend:3000)" tcp "$P_TUN" gmshield-frontend 3000
  else skip "tunnel: the frontend is not deployed here"; fi
  expect refused "tunnel: a public address on 443 (example.com): only Cloudflare's port leaves" tcp "$P_TUN" example.com 443
  router_row "$P_TUN" "tunnel: a LAN address, the router's web page" 80
  router_row "$P_TUN" "tunnel: a LAN address on another port" 443
  expect refused "tunnel: this server's SSH at the tunnel gateway (172.30.8.1:22)" tcp "$P_TUN" 172.30.8.1 22
  expect refused "tunnel: this server's SSH at the edge gateway (172.30.1.1:22)" tcp "$P_TUN" 172.30.1.1 22
  expect refused "tunnel: this server's SSH at its LAN address ($lan:22)" tcp "$P_TUN" "$lan" 22
  # Running only: a stopped backend has no address, and a connection to nothing is refused with or without rules.
  if [ "$(docker inspect -f '{{.State.Running}}' gmshield-backend 2>/dev/null)" = true ]; then
    expect refused "tunnel: the backend by name (it is on neither network)" tcp "$P_TUN" gmshield-backend 8443
    for a in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' gmshield-backend); do
      for port in 8080 8443; do
        expect refused "tunnel: the backend at ${a#*=}:$port (${a%%=*})" tcp "$P_TUN" "${a#*=}" "$port"
      done
    done
  else skip "tunnel: the backend is not running here"; fi
  docker rm -f "${PROBES[@]}" >/dev/null 2>&1; PROBES=()
fi

section "Capabilities, users and process limits (security report F7)"
# What a start script may hold as root before the server runs as its own user (infra/compose.yaml).
START_ONLY=" CHOWN DAC_READ_SEARCH SETGID SETUID "
# NET_ADMIN (bit 12), NET_RAW (13) and SYS_ADMIN (21): what nothing started in a data container may ever hold.
FORBIDDEN=$(( (1 << 12) | (1 << 13) | (1 << 21) ))
hostconfig() { docker inspect -f "$2" "$1" 2>/dev/null | sed 's/CAP_//g' | xargs; }
field() { sed -n "s/^$1:[[:space:]]*\([^[:space:]]*\).*/\1/p" | head -n 1; }   # one field of /proc/<pid>/status
for svc in postgres redis qdrant registry; do
  c=$PFX$svc
  [ "$(hostconfig "$c" '{{range .HostConfig.CapDrop}}{{.}} {{end}}')" = ALL ] && pass "$c drops every capability" ||
    fail "$c does not drop every capability"
  added=$(hostconfig "$c" '{{range .HostConfig.CapAdd}}{{.}} {{end}}'); extra=""
  for cap in $added; do case $START_ONLY in *" $cap "*) ;; *) extra="$extra $cap" ;; esac; done
  if [ "$svc" = registry ]; then
    [ -z "$added" ] && pass "$c gets no capability back" || fail "$c gets back: $added"
  elif [ -n "$added" ] && [ -z "$extra" ]; then pass "$c gets back only what its start script needs: $added"
  else fail "$c capabilities added: ${added:-none} (allowed:$START_ONLY)"; fi
  # A process started in the container now, as root: the most anything in it can hold.
  bnd=$(docker exec -u 0 "$c" cat /proc/self/status 2>/dev/null | field CapBnd)
  if [ -z "$bnd" ]; then fail "$c: cannot read the capabilities of a process in it"
  elif [ $(( 0x$bnd & FORBIDDEN )) = 0 ]; then pass "$c: no raw sockets, no network or system administration (bounding set $bnd)"
  else fail "$c: bounding set $bnd holds NET_RAW, NET_ADMIN or SYS_ADMIN"; fi
  limit=$(hostconfig "$c" '{{.HostConfig.PidsLimit}}')
  case $limit in ''|*[!0-9]*|0) fail "$c has no process limit (${limit:-none})" ;; *) pass "$c holds at most $limit processes" ;; esac
done
for svc in postgres redis qdrant; do
  c=$PFX$svc
  status=$(docker exec -u 0 "$c" cat /proc/1/status 2>/dev/null)
  uid=$(field Uid <<<"$status"); eff=$(field CapEff <<<"$status")
  if [ -n "$uid" ] && [ "$uid" != 0 ] && [ -n "$eff" ] && [ $(( 0x$eff )) = 0 ]; then
    pass "$c: the server runs as user $uid with no capability"
  else fail "$c: the server runs as user ${uid:-?} with capabilities ${eff:-?}"; fi
done
for c in gmshield-backend gmshield-frontend gmshield-worker; do
  docker inspect "$c" >/dev/null 2>&1 || continue
  limit=$(hostconfig "$c" '{{.HostConfig.PidsLimit}}')
  case $limit in
    ''|*[!0-9]*|0) skip "$c has no process limit: it was deployed before the pipeline set one; its next release gets it" ;;
    *) pass "$c holds at most $limit processes" ;;
  esac
done

section "SSH with the key only, and no crash dump (security report F3, F9)"
# What deploy/secure-host.sh did, read as roberto.
HOST_USER=roberto
SSH_DROPIN=/etc/ssh/sshd_config.d/00-gmshield.conf
SSH_LOADED=/var/lib/gmshield/secure-host/ssh-dropin.loaded     # the drop-in sshd was last reloaded with
CORE_FILE=/etc/sysctl.d/99-gmshield-no-core-dumps.conf
BOOT_FILE=/etc/default/grub.d/zz-gmshield-no-crashkernel.cfg
# kdump's udev rule (50-kdump-tools.rules) runs kdump-config at every boot, which leaves an empty kdump_lock.
dumps() { find /var/crash -mindepth 1 -maxdepth 1 ! -name kexec_cmd ! \( -name kdump_lock -empty \) -printf '%f\n' 2>/dev/null | sort | xargs; }
if [ ! -e "$SSH_DROPIN" ] && [ ! -e "$CORE_FILE" ] && [ ! -e "$BOOT_FILE" ]; then
  skip "SSH and crash-dump rows: deploy/secure-host.sh apply has not run on this machine (none of its three files is there)"
else
  # sshd keeps the first value it reads: the main file must include the drop-ins before any setting of its
  # own, the drop-in must be the first file of the folder, and it must hold what the script wrote.
  first=$(grep -vE '^[[:space:]]*(#|$)' /etc/ssh/sshd_config 2>/dev/null | head -n 1 |
          sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/[[:space:]]+/ /g')
  case ${first,,} in
    "include /etc/ssh/sshd_config.d/*.conf"|"include sshd_config.d/*.conf")
      pass "/etc/ssh/sshd_config includes the drop-ins before any setting of its own" ;;
    *) fail "/etc/ssh/sshd_config: its first setting is '${first:-none}', not the Include of sshd_config.d/*.conf" ;;
  esac
  first=$(find /etc/ssh/sshd_config.d -maxdepth 1 -name '*.conf' 2>/dev/null | LC_ALL=C sort | head -n 1)
  [ "$first" = "$SSH_DROPIN" ] && pass "$SSH_DROPIN is the first drop-in of its folder" ||
    fail "the first drop-in of /etc/ssh/sshd_config.d is ${first:-none}, not $SSH_DROPIN"
  want=$(printf '%s\n' "PasswordAuthentication no" "KbdInteractiveAuthentication no" "PermitRootLogin no" "X11Forwarding no" \
           "AllowUsers $HOST_USER" "MaxAuthTries 3")
  have=$(grep -vE '^[[:space:]]*(#|$)' "$SSH_DROPIN" 2>/dev/null)
  [ "$have" = "$want" ] && pass "$SSH_DROPIN holds its six settings and nothing else" ||
    fail "$SSH_DROPIN holds: $(paste -sd ';' <<<"${have:-nothing}") (expected: $(paste -sd ';' <<<"$want"))"
  if [ -r "$SSH_LOADED" ]; then
    cmp -s "$SSH_DROPIN" "$SSH_LOADED" && pass "$SSH_DROPIN is the file sshd was last reloaded with" ||
      fail "$SSH_DROPIN differs from $SSH_LOADED: sshd was not reloaded with it"
  elif [ -r "${SSH_LOADED%/*}" ]; then fail "$SSH_LOADED is missing: sshd was not reloaded with $SSH_DROPIN"
  else skip "whether sshd was reloaded with $SSH_DROPIN: $SSH_LOADED cannot be read as $(id -un) (sudo bash deploy/secure-host.sh status)"; fi
  # Asked the way a client asks: sshd names the sign-in methods it offers. No key is sent, no password tried.
  out=$(ssh -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o StrictHostKeyChecking=no \
          -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=8 -o LogLevel=ERROR \
          "$HOST_USER@127.0.0.1" true 2>&1 </dev/null)
  rc=$?
  offered=$(sed -n 's/.*Permission denied (\(.*\))\..*/\1/p' <<<"$out" | head -n 1)
  said=$(tr -d '\r' <<<"$out" | paste -sd ' ')
  if [ "$rc" = 0 ]; then fail "sshd let in a client that sent no key and tried no password"
  elif [ "$offered" = publickey ]; then pass "sshd offers the key as the only way to sign in (publickey)"
  elif [ -n "$offered" ]; then fail "sshd offers: $offered (expected publickey alone)"
  elif grep -q '^ssh: connect to host ' <<<"$out"; then skip "sshd's sign-in methods: no connection to 127.0.0.1:22 ($said)"
  else fail "sshd's sign-in methods: it answered, but not with the methods it offers ($said)"; fi
  skip "sshd's effective values (sshd -T) and the next boot's command line (/boot/grub/grub.cfg) need root: sudo bash deploy/secure-host.sh status"
  g=$(id -nG "$HOST_USER" 2>/dev/null)
  case " $g " in
    "  ") fail "cannot read the groups of $HOST_USER" ;;
    *" lxd "*) fail "$HOST_USER is still in the lxd group" ;;
    *) pass "$HOST_USER is not in the lxd group" ;;
  esac
  if [ -n "$g" ]; then
    lost=""
    for need in docker sudo; do case " $g " in *" $need "*) ;; *) lost="$lost $need" ;; esac; done
    [ -z "$lost" ] && pass "$HOST_USER keeps docker and sudo" || fail "$HOST_USER lost:$lost (groups: $g)"
  fi

  # The kernel's own dump: nothing loaded now, nothing started or reserved at the next boot.
  # "Loaded" and "off" mean here what they mean in deploy/secure-host.sh (crash_loaded, unit_off).
  if [ ! -e /sys/kernel/kexec_crash_loaded ]; then pass "no crash kernel is loaded (this kernel has no /sys/kernel/kexec_crash_loaded)"
  elif [ "$(cat /sys/kernel/kexec_crash_loaded 2>/dev/null)" = 1 ]; then fail "a crash kernel is loaded (/sys/kernel/kexec_crash_loaded)"
  else pass "no crash kernel is loaded"; fi
  for u in kdump-tools.service apport.service; do
    enabled=$(systemctl is-enabled "$u" 2>/dev/null); active=$(systemctl is-active "$u" 2>/dev/null)
    case "$enabled, $active" in
      "disabled, inactive"|"disabled, failed"|"masked, inactive"|"masked, failed"|"masked-runtime, inactive"|"masked-runtime, failed"|"not-found, inactive"|"not-found, failed")
        pass "$u is off ($enabled, $active)" ;;
      *) fail "$u is ${enabled:-unknown}, ${active:-unknown} (expected neither started at boot nor running)" ;;
    esac
  done
  [ -e "$BOOT_FILE" ] && pass "$BOOT_FILE takes crashkernel= out of the next boot's command line" ||
    fail "$BOOT_FILE is missing: the next boot reserves memory for a crash kernel again"
  if grep -q "crashkernel=" /proc/cmdline; then
    skip "this boot's command line still has crashkernel=: the reserved memory returns at the next reboot"
  else pass "this boot's command line has no crashkernel=: no memory is reserved for a crash kernel"; fi

  # A process's dump: one kernel setting for the whole machine, the containers included.
  pattern=$(sysctl -n kernel.core_pattern 2>/dev/null)
  [ "$pattern" = "|/bin/false" ] && pass "the kernel discards every core dump (kernel.core_pattern=$pattern)" ||
    fail "kernel.core_pattern is '$pattern' (expected |/bin/false)"
  [ "$(sysctl -n fs.suid_dumpable 2>/dev/null)" = 0 ] && pass "a setuid program dumps nothing (fs.suid_dumpable=0)" ||
    fail "fs.suid_dumpable is not 0"
  [ -e "$CORE_FILE" ] && pass "$CORE_FILE sets both again at every boot" || fail "$CORE_FILE is missing"
  # The proof: a process that crashes with no core-file limit leaves no core file and no report.
  before=$(dumps)
  mkdir "$TMP/crash"
  if ( cd "$TMP/crash" && ulimit -c unlimited ) 2>/dev/null; then
    # A shell of its own, so that the notice of the crash goes nowhere.
    bash -c 'cd "$1" && ulimit -c unlimited && bash -c "kill -SEGV \$\$"; true' crash "$TMP/crash" >/dev/null 2>&1
    left=$(ls -A "$TMP/crash" | xargs)
    [ -z "$left" ] && pass "a process that crashes on the server leaves no core file" ||
      fail "a process that crashed on the server left: $left"
  else skip "a crash on the server: this shell may not lift its core-file limit, the row would prove nothing"; fi
  left=$(docker run --rm --label gmshield.scratch=1 --network none --ulimit core=-1 --entrypoint bash "$CURL_IMAGE" -c \
           'd=$(mktemp -d) && cd "$d" && { bash -c "kill -SEGV \$\$"; echo "left:$(ls -A | xargs)"; }' 2>/dev/null | tail -n 1)
  case $left in
    left:) pass "a process that crashes in a container leaves no core file there" ;;
    left:*) fail "a process that crashed in a container left: ${left#left:}" ;;
    *) fail "cannot run the crash probe in a container" ;;
  esac
  after=$(dumps)
  [ "$after" = "$before" ] && pass "the two crashes wrote no report to /var/crash" ||
    fail "/var/crash changed after the two crashes: $after"
  [ -z "$after" ] && pass "no dump in /var/crash" ||
    fail "in /var/crash: $after (a dump holds memory; delete what you do not need: sudo rm)"
fi

section "Images, ports and membership"
bad=$(grep -E '^ *image:' "$COMPOSE" | grep -vE 'image: *[^ :@]+:[^ @]+@sha256:[0-9a-f]{64} *$' || true)
[ -z "$bad" ] && pass "every image is pinned version@sha256" || fail "unpinned: $bad"
for c in postgres redis qdrant; do
  [ -z "$(docker port "$PFX$c" 2>/dev/null)" ] && pass "$PFX$c publishes no host port" || fail "$PFX$c publishes a host port"
done
nets() { docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$1" 2>/dev/null | xargs; }
[ "$(nets "${PFX}postgres")" = "${NET}data" ] && pass "postgres is on ${NET}data alone" || fail "postgres networks: $(nets "${PFX}postgres")"
[ "$(nets "${PFX}redis")" = "${NET}work" ] && pass "redis is on ${NET}work alone" || fail "redis networks: $(nets "${PFX}redis")"
[ "$(nets "${PFX}qdrant")" = "${NET}work" ] && pass "qdrant is on ${NET}work alone" || fail "qdrant networks: $(nets "${PFX}qdrant")"
for c in gmshield-backend gmshield-frontend gmshield-worker; do
  if docker inspect "$c" >/dev/null 2>&1; then
    [ -z "$(docker port "$c" 2>/dev/null)" ] && pass "$c publishes no host port" || fail "$c publishes a host port"
  fi
done
# The tunnel network is cloudflared's alone (F2): anything else on it would share its route out. A probe of
# this check (stack-check-tunnel-<number>, this run's or another's) is not counted.
others=$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "${NET}tunnel" 2>/dev/null | tr ' ' '\n' |
         grep -vxE -e "${PFX}cloudflared" -e "stack-check-tunnel-[0-9]+" -e "" | xargs)
[ -z "$others" ] && pass "${NET}tunnel holds no container but cloudflared" || fail "${NET}tunnel also holds: $others"
# cloudflared itself (launch step D3): on gmshield-edge and gmshield-tunnel and nothing else (AD-2, F2), as the image's
# user, read-only, with no capability. A trial copy has no cloudflared (no token).
if [ -n "$PFX" ] || [ "$NET" != gmshield- ]; then
  skip "cloudflared: this run checks a copy of the stack, which has no tunnel"
elif ! docker inspect cloudflared >/dev/null 2>&1; then
  fail "cloudflared: no such container (launch step D3: bash deploy/stack.sh up)"
else
  got=$(docker inspect -f '{{.State.Running}} {{range $n, $_ := .NetworkSettings.Networks}}{{$n}},{{end}} user={{.Config.User}} ro={{.HostConfig.ReadonlyRootfs}} drop={{.HostConfig.CapDrop}} add={{.HostConfig.CapAdd}}' cloudflared)
  want="true gmshield-edge,gmshield-tunnel, user=65532:65532 ro=true drop=[ALL] add=[]"
  [ "$got" = "$want" ] && pass "cloudflared runs on gmshield-edge and gmshield-tunnel only, as 65532, read-only, no capability" ||
    fail "cloudflared: expected '$want', got '$got'"
fi

section "The apps answer their health check, from inside their networks"
# Every row above can pass while an app is down: on 2026-12-05 `stack.sh up` replaced Redis's container, the
# backend kept the address the old one had, and its health timed out. The names, networks and addresses are
# the monitor's (gmshield_ci/monitor.py, HEALTH). Production's apps are no business of a trial copy.
if [ -n "$PFX" ] || [ "$NET" != gmshield- ]; then
  skip "the apps' health: this run checks a copy of the stack (containers '$PFX*', networks '$NET*'), not production"
else
  rows=$(cd "$REPO" && python3 -c "
from gmshield_ci.monitor import HEALTH
for row in HEALTH: print(*row)" 2>/dev/null)
  [ -n "$rows" ] || fail "cannot read the apps' health addresses from gmshield_ci/monitor.py"
  while read -r name network url ca; do      # ca: the certificates folder whose ca.crt verifies an HTTPS app
    [ -n "$name" ] || continue
    if [ "$ca" = None ]; then verify=(--entrypoint curl "$CURL_IMAGE")
    else verify=(-v "$CERTS/$ca/ca.crt:/ca.crt:ro" --entrypoint curl "$CURL_IMAGE" --cacert /ca.crt); fi
    if ! docker inspect "$name" >/dev/null 2>&1; then skip "$name: its health ($name is not deployed here)"
    elif [ "$ca" != None ] && [ ! -f "$CERTS/$ca/ca.crt" ]; then fail "$name: its health: $CERTS/$ca/ca.crt missing"
    elif docker run --rm --network "$network" "${verify[@]}" -fsS -m 10 -o /dev/null "$url" >/dev/null 2>&1; then
      pass "$name answers its health check from $network ($url)"
    else fail "$name does not answer its health check from $network ($url)"; fi
  done <<<"$rows"
fi

https_rows
finish
