#!/usr/bin/env bash
# Story 1.6: try the secured data stack on roberto-server without touching the live one. Run as roberto:
#   bash tests/stack_trial.sh [backend image]
# It issues a throwaway authority and throwaway credentials in a temporary folder, deploys a renamed copy
# of infra/compose.yaml (project gmshield-trial, containers trial-*, networks gmtrial-* on 172.29.0.0/16,
# no external volume, registry on 127.0.0.1:15999) with deploy/stack.sh, runs tests/stack_check.sh
# against it, and with a backend image also starts that image the way the pipeline deploys it and waits
# for its health over HTTPS (L9 part B: and nothing on 8080). It then runs tests/qdrant_owner_trial.sh (a
# volume of its own). Everything it created is removed at the end, including the trial's own volumes.
# Security report F5: it then replaces every credential of deploy/data-credentials.sh, as "Replacing secrets"
# (docs/secrets.md) does on the server (three alone, each with its own `stack.sh up`, then all of them at once), and shows
# each old value refused and each new one accepted. Three stand-ins take
# the apps' part (trial-gmshield-backend, -worker, -frontend): like an app's container, each keeps the env file it
# was created with until it is created again, which is what `python3 -m gmshield_ci redeploy` does to an app.
# The rules of deploy/secure-network.sh name the production subnets, so they never apply to the trial's
# networks: here those rows of stack_check.sh SKIP, or probe the production networks when the rules are in place.
# Production's apps are no part of a trial: the rows of their health SKIP, and stack.sh restarts none of them.
# Security report F10: the throwaway authority's key is taken off (certs.sh authority-off) before the first check,
# so every check of the trial runs with ca.crt alone, as on roberto-server once Dalton has taken the key off.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(dirname "$HERE")
BACKEND_IMAGE=${1:-}
T=$(mktemp -d "${TMPDIR:-/tmp}/gmshield-trial.XXXXXX")
export GMSHIELD_HOME=$T/ci GMSHIELD_STACK=$T/stack GMSHIELD_INFRA=$T/infra
export STACK_CHECK_PREFIX=trial- STACK_CHECK_NETS=gmtrial-
# Empty: deploy/stack.sh restarts no app. Its default names production's backend, which is no part of a trial.
export GMSHIELD_STACK_RESTART=
compose() { docker compose --project-directory "$GMSHIELD_STACK" -f "$GMSHIELD_STACK/compose.yaml" "$@"; }
HOLDERS=(trial-gmshield-backend trial-gmshield-worker trial-gmshield-frontend)
cleanup() {
  set +e
  docker rm -f trial-backend "${HOLDERS[@]}" >/dev/null 2>&1
  [ -f "$GMSHIELD_STACK/compose.yaml" ] && compose down -v --remove-orphans >/dev/null 2>&1
  rm -rf "$T"
}
trap cleanup EXIT

cp -r "$REPO/infra" "$T/infra"
sed -i -e 's/^name: rpg$/name: gmshield-trial/' \
       -e 's/container_name: \(.*\)/container_name: trial-\1/' \
       -e 's/name: gmshield-/name: gmtrial-/' \
       -e 's/172\.30\./172.29./g' \
       -e 's/external: true.*/external: false/' \
       -e 's/127\.0\.0\.1:5000:5000/127.0.0.1:15999:5000/' "$T/infra/compose.yaml"
# No cloudflared in a trial (launch step D3): it has no token, and must not reach Cloudflare. Its service and its
# secret go; the helper then creates gmtrial-edge and gmtrial-tunnel, which the trial's stack_check.sh probes.
awk '/^  cloudflared(_token)?:/ {skip=1; next} skip && /^(  )?[a-z]/ {skip=0} !skip' "$T/infra/compose.yaml" > "$T/compose.tmp"
mv "$T/compose.tmp" "$T/infra/compose.yaml"
sed -i 's/^    networks: \[app, model, outbound\]$/    networks: [app, model, outbound, edge, tunnel]/' "$T/infra/compose.yaml"
if grep -qE '^  cloudflared' "$T/infra/compose.yaml" || ! grep -q '^    networks: \[app, model, outbound, edge, tunnel\]$' "$T/infra/compose.yaml"; then
  echo "the trial copy still has cloudflared, or its helper does not create edge and tunnel; stopping" >&2; exit 1
fi
if grep -qE 'external: true|name: gmshield-|172\.30\.|^name: rpg' "$T/infra/compose.yaml"; then
  echo "the trial copy still names a live resource; stopping" >&2; exit 1
fi
# Every network, renamed: the trial's stack_check.sh probes gmtrial-tunnel as it probes the others.
for n in edge app data work model outbound tunnel registry; do
  grep -q "^    name: gmtrial-$n\$" "$T/infra/compose.yaml" || { echo "the trial copy has no network gmtrial-$n; stopping" >&2; exit 1; }
done

S=$GMSHIELD_HOME/secrets
ZAP=$(sed -n 's/^zap *= *"\(.*\)".*/\1/p' "$REPO/tools.toml")
REDIS=$(sed -n 's/^ *image: *\(redis:.*@sha256:[0-9a-f]*\).*/\1/p' "$T/infra/compose.yaml" | head -n 1)
value() { sed -n "s/^$2=//p" "$1" | tail -n 1; }
row() { if [ "$1" = 0 ]; then echo "PASS  $2"; else echo "FAIL  $2"; rc=1; fi; }
# Stand-ins for the three apps (security report F5, below). Created again, each takes its env file as it is now,
# as an app's container does at a redeploy. The backend's answers for the two service credentials of its own env
# file (tests/fixtures/stack/credential_stand_in.py); the other two only hold their env file. The backend's stand-in
# is gmshield-backend on the trial's own networks (an alias: the name its leaf and the env files' address hold) and
# serves HTTPS only, on 8443, with the trial's leaf, as production's backend does since L9 part B.
holder() {   # holder <app>: create that app's stand-in again
  local name=trial-gmshield-$1
  docker rm -f "$name" >/dev/null 2>&1 || true
  case $1 in
    backend)
      docker create --name "$name" --label gmshield.scratch=1 --network gmtrial-app --network-alias gmshield-backend \
        --env-file "$S/backend.env" --cap-drop ALL --no-healthcheck \
        -v "$HERE/fixtures/stack/credential_stand_in.py:/stand_in.py:ro" \
        -v "$GMSHIELD_HOME/certs/backend:/run/gmshield/certs:ro" --entrypoint python3 "$ZAP" /stand_in.py >/dev/null
      docker network connect --alias gmshield-backend gmtrial-work "$name"
      docker start "$name" >/dev/null
      for _ in $(seq 1 20); do      # until it listens
        docker exec "$name" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8443' 2>/dev/null && break
        sleep 0.5
      done
      ;;
    *)
      docker run -d --name "$name" --label gmshield.scratch=1 --network none --env-file "$S/$1.env" \
        --cap-drop ALL --entrypoint sleep "$REDIS" 3600 >/dev/null
      ;;
  esac
}

bash "$REPO/deploy/certs.sh" issue >/dev/null
# Security report F10: the authority's key off the server, as on roberto-server after `certs.sh authority-off`
# (the trial pastes the key file itself). Every row below runs with ca.crt alone, `certs.sh issue` rerun included.
# A throwaway key only: GMSHIELD_CERTS_PASTE_FROM_STDIN lets authority-off read it from a file (never on the server).
if ! GMSHIELD_CERTS_PASTE_FROM_STDIN=1 bash "$REPO/deploy/certs.sh" authority-off < "$GMSHIELD_HOME/ca/ca.key" >/dev/null ||
   [ -e "$GMSHIELD_HOME/ca/ca.key" ]; then
  echo "certs.sh authority-off did not take the trial's key off; stopping" >&2; exit 1
fi
bash "$REPO/deploy/data-credentials.sh" >/dev/null
bash "$REPO/deploy/stack.sh" up
rc=0
for app in backend worker frontend; do holder "$app"; done
bash "$HERE/stack_check.sh" || rc=1
# Security report F7: Qdrant's files change owner at the first start of the new setup. On a volume of its
# own: nothing is lost on the way there, nor on the way back to the previous setup.
echo; echo "== Qdrant on a volume the previous setup wrote, and back (tests/qdrant_owner_trial.sh)"
bash "$HERE/qdrant_owner_trial.sh" || rc=1

echo; echo "== Replacing each credential: the old value refused, the new one accepted (security report F5)"
set +e      # every step below reports its own row; none stops the trial
shown=""    # everything the commands of this section print, searched at the end for any value, old or new
last=""     # what the last command run this way printed
run() {     # run <command...>: print what it prints, and keep it
  local out r
  out=$("$@" 2>&1); r=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  shown+=$out; last=$out
  return "$r"
}
# replaced_step <what was replaced> <values refused and accepted> [<values a stand-in still holds> [<other failures>]]:
# `stack_check.sh replaced` must show that many replaced values refused by their service and the files' new ones
# accepted, that many stand-ins' values still to redeploy (default: as many), and that many failures besides
# (default: none; the service credentials before the backend is created again are the exception, below).
replaced_step() {
  local out refused accepted stale other started=$SECONDS want_stale=${3:-$2} want_other=${4:-0}
  out=$(bash "$HERE/stack_check.sh" replaced 2>&1 || true)
  sed 's/^/    /' <<<"$out"
  echo "    (stack_check.sh replaced took $((SECONDS - started)) s)"
  shown+=$out
  refused=$(grep -c '^PASS  .* refuses the replaced ' <<<"$out" || true)
  accepted=$(grep -c '^PASS  .* accepts the new ' <<<"$out" || true)
  stale=$(grep -c '^FAIL  .* still holds a replaced ' <<<"$out" || true)
  other=$(grep '^FAIL  ' <<<"$out" | grep -vc ' still holds a replaced ' || true)
  [ "$refused" = "$2" ]; row $? "$1: $refused replaced value(s) refused by their service (expected $2)"
  [ "$accepted" = "$2" ]; row $? "$1: $accepted new value(s) accepted (expected $2)"
  [ "$stale" = "$want_stale" ] && [ "$other" = "$want_other" ]
  row $? "$1: $stale value(s) a stand-in still holds, each with its redeploy command, and $other failure(s) besides (expected $want_stale and $want_other)"
}
FILES=("$S/backend.env" "$S/worker.env" "$S/frontend.env" "$GMSHIELD_STACK/.env")
secrets_of() { sed -n 's/^[A-Z_]*\(PASSWORD\|CREDENTIAL\|API_KEY\)=//p' "${FILES[@]}"; }   # into this shell only
old_probe=$(value "$GMSHIELD_STACK/.env" REDIS_PROBE_PASSWORD)
olds=$(secrets_of)
before=$(sha256sum "${FILES[@]}" "$GMSHIELD_STACK/redis-users.acl")

# One rotation alone, as the table of docs/secrets.md gives it: `stack.sh up` must apply it by itself, not only as part of
# the seven below. redis-worker changes nothing but redis-users.acl (Compose sees no change: the stamp of the last
# `up` makes it create Redis again); db-password changes nothing but the role's password (no container replaced);
# qdrant-key changes ~/stack/.env, which no `environment:` reads since security report F17 part C: the stamp sees
# the secret file `up` writes from it, and Qdrant alone is created again.
single() {   # single <name> <the app that holds it> <what `up` must print last on a line> <the containers it creates again>
  local out again
  run bash "$REPO/deploy/data-credentials.sh" rotate "$1"; row $? "rotate $1 alone"
  # Before `up` the service still takes the value the stand-in holds, and the check must say so.
  out=$(bash "$HERE/stack_check.sh" replaced 2>&1 || true); shown+=$out
  grep -q "^FAIL  .* still accepts the replaced .* that trial-gmshield-$2 holds: bash .*/deploy/stack.sh up\$" <<<"$out"
  row $? "$1 alone, before stack.sh up: the check reports that the service still accepts the replaced value"
  [ "$(grep -c '^PASS  .* refuses the replaced ' <<<"$out" || true)" = 0 ]
  row $? "$1 alone, before stack.sh up: no row says refused"
  started=$SECONDS
  run bash "$REPO/deploy/stack.sh" up; row $? "stack.sh up after $1 alone ($((SECONDS - started)) s)"
  grep -q "$3\$" <<<"$last"; row $? "stack.sh up after $1 alone: $3"
  again=$(grep -oE 'trial-(postgres|redis|qdrant) +Recreated' <<<"$last" | awk '{ print $1 }' | sort -u | xargs)
  [ "$again" = "$4" ]; row $? "stack.sh up after $1 alone created again: ${again:-none} (expected ${4:-none})"
  replaced_step "$1 alone, after stack.sh up" 1
  holder "$2"
}
single redis-worker worker "secrets or start scripts changed: redis" trial-redis
single db-password backend "no container was replaced: nothing to restart" ""
single qdrant-key worker "secrets or start scripts changed: qdrant" trial-qdrant
mids=$(secrets_of)

# All seven at once, in the order of "Several at once" (docs/secrets.md): every rotation, one `stack.sh up`, then the
# backend, the worker and the frontend created again.
for name in db-password redis-backend redis-worker redis-probe qdrant-key frontend-credential worker-credential; do
  run bash "$REPO/deploy/data-credentials.sh" rotate "$name"; row $? "rotate $name"
done
started=$SECONDS
run bash "$REPO/deploy/stack.sh" up; row $? "stack.sh up after the seven rotations ($((SECONDS - started)) s, Redis and Qdrant created again)"
# redis-probe changes both ~/stack/.env and the account list; since security report F17 part C Compose reads nothing
# of .env for Redis, and the stamp (account list and secret file) creates it again once.
n_redis=$(grep -c 'redis  *Recreated' <<<"$last" || true); n_qdrant=$(grep -c 'qdrant  *Recreated' <<<"$last" || true)
[ "$n_redis" = 1 ] && [ "$n_qdrant" = 1 ]
row $? "in that up, Redis was created again $n_redis time(s) and Qdrant $n_qdrant (expected once each)"
# The four data values are refused and the new ones accepted. The two service credentials are not yet: the
# backend's stand-in still holds them (2 more to redeploy) and so still takes the callers' old ones (4 failures
# besides: "still accepts the replaced" and "does not accept the new" for each caller).
replaced_step "all seven, after stack.sh up" 4 8 4
# The probe account has no app: Redis's own health check holds it, and `up` waited for that check with the new
# value. The old one, kept in this shell for this one row:
probe_ping() {
  docker run --rm --network gmtrial-work -e REDISCLI_AUTH -v "$GMSHIELD_HOME/certs/worker/ca.crt:/ca.crt:ro" "$REDIS" \
    redis-cli --no-auth-warning -h redis --tls --cacert /ca.crt --user probe PING 2>&1 | grep -q PONG
}
export REDISCLI_AUTH=$old_probe
! probe_ping; row $? "redis: the probe's replaced password is refused"
REDISCLI_AUTH=$(value "$GMSHIELD_STACK/.env" REDIS_PROBE_PASSWORD)
probe_ping; row $? "redis: the probe's new password is accepted"
unset REDISCLI_AUTH
holder backend
# The backend holds every new value now. Left: the worker's Redis password, Qdrant key and credential, and the
# frontend's credential, each refused where it is checked and its new value accepted.
replaced_step "all seven, after the backend is created again" 4
holder worker
replaced_step "all seven, after the worker is created again" 1
holder frontend

echo; echo "== The whole check again, with every credential replaced and every stand-in created again"
run bash "$HERE/stack_check.sh" || rc=1
# Kept: the superuser's password (it has no network login). Everything else these files hold was replaced.
news=$(secrets_of); same=0; leaked=0
for v in $news; do
  case " $(echo $olds) " in *" $v "*) same=$((same + 1)) ;; esac
done
[ "$same" = 1 ] && [ "$before" != "$(sha256sum "${FILES[@]}" "$GMSHIELD_STACK/redis-users.acl")" ]
row $? "every credential but the superuser's password has a new value ($same kept)"
for v in $olds $mids $news; do
  case $shown in *"$v"*) leaked=1 ;; esac
done
row "$leaked" "nothing the rotations, stack.sh up and the checks printed holds a value, old or new"
docker rm -f "${HOLDERS[@]}" >/dev/null 2>&1 || true
set -e

if [ -n "$BACKEND_IMAGE" ]; then
  echo; echo "== The backend image $BACKEND_IMAGE, deployed as the pipeline does"
  # GMSHIELD_HTTPS_PORT comes from the backend's contract in production; without it the backend refuses to start
  # (L9 part B). The alias is the name of its leaf, on the trial's network only.
  docker create --name trial-backend --network gmtrial-app --network-alias gmshield-backend \
    --env-file "$GMSHIELD_HOME/secrets/backend.env" -e GMSHIELD_HTTPS_PORT=8443 \
    --read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
    -v "$GMSHIELD_HOME/certs/backend:/run/gmshield/certs:ro" "$BACKEND_IMAGE" >/dev/null
  for n in gmtrial-data gmtrial-work gmtrial-outbound; do docker network connect "$n" trial-backend; done
  docker start trial-backend >/dev/null
  zap=$(sed -n 's/^zap *= *"\(.*\)".*/\1/p' "$REPO/tools.toml")
  if [ ! -f "$GMSHIELD_HOME/certs/frontend/ca.crt" ]; then
    echo "FAIL  the backend's health: $GMSHIELD_HOME/certs/frontend/ca.crt missing"; rc=1
  elif docker run --rm --network gmtrial-app -v "$GMSHIELD_HOME/certs/frontend/ca.crt:/ca.crt:ro" --entrypoint sh "$zap" -c \
       'for i in $(seq 1 60); do curl -fsS -m 5 --cacert /ca.crt https://gmshield-backend:8443/actuator/health && exit 0; sleep 3; done; exit 1'; then
    echo; echo "PASS  the backend is healthy: Postgres (verify-full) and Redis (TLS, account backend)"
  else
    echo "FAIL  the backend is not healthy; its log:"; docker logs --tail 40 trial-backend 2>&1; rc=1
  fi
  [ -z "$(docker port trial-backend)" ] && echo "PASS  the backend publishes no host port" || { echo "FAIL  host port"; rc=1; }
  # L9 part B: outside test mode nothing listens on 8080 (curl exit 7: the connection is refused).
  r=0; docker run --rm --network gmtrial-app --entrypoint curl "$zap" -sS -o /dev/null -m 8 \
         http://gmshield-backend:8080/actuator/health >/dev/null 2>&1 || r=$?
  [ "$r" = 7 ] && echo "PASS  the backend serves nothing on 8080" || { echo "FAIL  8080 (curl exit $r)"; rc=1; }
fi
exit "$rc"
