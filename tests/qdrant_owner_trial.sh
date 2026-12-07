#!/usr/bin/env bash
# Security report F7: Qdrant's files change owner the first time infra/qdrant/start.sh runs on a volume
# that root wrote. This trial proves, on a throwaway volume, that nothing is lost on the way there or
# back. Run as roberto (or on a workstation with Docker): bash tests/qdrant_owner_trial.sh
#   1. the previous setup (the image's own entrypoint, as root) writes a collection of five points
#   2. the new setup (start script, the capabilities and process limit of infra/compose.yaml) serves
#      the same five, owns every file as the server's user, and adds a sixth
#   3. the previous setup again (a rollback) serves six and adds a seventh
#   4. the new setup again serves seven
#   5. the new setup writes a snapshot, refuses forks past its process limit and still serves afterwards
# Everything it creates is named trial-qdrant-owner and removed at the end; it touches nothing live.
# tests/stack_trial.sh runs it after its own checks.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(dirname "$HERE")
COMPOSE=$REPO/infra/compose.yaml
NAME=trial-qdrant-owner
USER_ID=$(sed -n 's/^user=//p' "$REPO/infra/qdrant/start.sh")
IMAGE=$(sed -n 's/^ *image: *\(qdrant[^ ]*@sha256:[0-9a-f]*\).*/\1/p' "$COMPOSE" | head -n 1)
# The qdrant service's own lines of compose.yaml, so that this trial runs what the stack runs.
block=$(sed -n '/^  qdrant:/,/^  registry:/p' "$COMPOSE")
CAPS=$(sed -n 's/^ *cap_add: *\[\(.*\)\].*/\1/p' <<<"$block" | tr -d ' ')
PIDS=$(sed -n 's/^ *pids_limit: *\([0-9]*\).*/\1/p' <<<"$block")
[ -n "$USER_ID" ] && [ -n "$IMAGE" ] && [ -n "$CAPS" ] && [ -n "$PIDS" ] || { echo "cannot read infra/compose.yaml or infra/qdrant/start.sh"; exit 1; }

T=$(mktemp -d "${TMPDIR:-/tmp}/gmshield-qdrant-owner.XXXXXX")
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1; docker volume rm "$NAME" >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }

# A throwaway authority, a leaf it signs and an API key; the key is mode 600, as on the server. Both
# certificates carry the extensions deploy/certs.sh gives them (make_ca, make_leaf). One self-signed
# certificate used to be both: curl 8.20 with OpenSSL 4 (roberto-server) refuses that (verify result 50,
# while `openssl verify` accepts it), and the trial stopped at step 1.
EC=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc)
printf '%s\n' "subjectAltName=DNS:qdrant" "basicConstraints=critical,CA:FALSE" \
  "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth" \
  "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" > "$T/leaf.ext"
openssl req -x509 "${EC[@]}" -keyout "$T/ca.key" -out "$T/ca.crt" -days 2 -subj "/CN=trial authority" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1 &&
  openssl req "${EC[@]}" -keyout "$T/tls.key" -out "$T/tls.csr" -subj /CN=qdrant >/dev/null 2>&1 &&
  openssl x509 -req -in "$T/tls.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
    -days 2 -extfile "$T/leaf.ext" -out "$T/tls.crt" >/dev/null 2>&1 || { echo "openssl failed"; exit 1; }
rm -f "$T/ca.key" "$T/tls.csr" "$T/leaf.ext"       # the folder is mounted into the container
chmod 600 "$T/tls.key"; chmod 644 "$T/tls.crt" "$T/ca.crt"; chmod 755 "$T"
KEY=$(openssl rand -hex 16)
printf 'api-key: %s\nContent-Type: application/json\n' "$KEY" > "$T/headers"; chmod 600 "$T/headers"
# The new setup reads the key as compose.yaml gives it (security report F17 part C): a file of this user, mode 600,
# mounted at /run/secrets/qdrant_api_key. The previous one takes it as a variable, from this shell's environment.
mkdir -m 700 "$T/secrets"; printf '%s\n' "$KEY" > "$T/secrets/qdrant_api_key"; chmod 600 "$T/secrets/qdrant_api_key"
export QDRANT__SERVICE__API_KEY=$KEY
docker rm -f "$NAME" >/dev/null 2>&1; docker volume rm "$NAME" >/dev/null 2>&1
docker volume create "$NAME" >/dev/null || { echo "cannot create the volume"; exit 1; }

common=(-d --name "$NAME" --security-opt no-new-privileges -v "$NAME:/qdrant/storage" -v "$T:/certs:ro"
        -e QDRANT__SERVICE__ENABLE_TLS=true -e QDRANT__TLS__CERT=/certs/tls.crt
        -e QDRANT__TLS__CA_CERT=/certs/ca.crt -e QDRANT__TELEMETRY_DISABLED=true)
previous() {   # the service as compose.yaml ran it before F7
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run "${common[@]}" -e QDRANT__SERVICE__API_KEY -e QDRANT__TLS__KEY=/certs/tls.key "$IMAGE" >/dev/null
}
new() {        # the service as compose.yaml runs it now
  local caps=() cap
  for cap in ${CAPS//,/ }; do caps+=(--cap-add "$cap"); done
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run "${common[@]}" --cap-drop ALL "${caps[@]}" --pids-limit "$PIDS" --tmpfs /run/gmshield-qdrant:size=1m \
    -v "$REPO/infra/qdrant/start.sh:/gmshield/start.sh:ro" -v "$T/secrets/qdrant_api_key:/run/secrets/qdrant_api_key:ro" \
    --entrypoint /bin/sh \
    -e QDRANT__TLS__KEY=/run/gmshield-qdrant/tls.key -e QDRANT_INIT_FILE_PATH=/run/gmshield-qdrant/.qdrant-initialized \
    "$IMAGE" /gmshield/start.sh >/dev/null
}
api() {        # api <method> <path> [json]: over verified TLS, by the certificate's name
  local ip; ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME" 2>/dev/null)
  curl -sS -m 10 --cacert "$T/ca.crt" --resolve "qdrant:6333:$ip" -H "@$T/headers" -X "$1" "https://qdrant:6333$2" ${3:+-d "$3"}
}
ready() {
  local i
  for i in $(seq 1 30); do api GET /collections >/dev/null 2>&1 && return 0; sleep 1; done
  echo "    not serving; its log:"; docker logs --tail 8 "$NAME" 2>&1 | sed 's/^/    /'; return 1
}
count() { api POST /collections/f7/points/count '{"exact":true}' 2>/dev/null | sed -n 's/.*"count":\([0-9]*\).*/\1/p'; }
add() { api PUT '/collections/f7/points?wait=true' "{\"points\":[{\"id\":$1,\"vector\":[0.1,0.2,0.3,$1.0]}]}" 2>/dev/null | grep -q '"status":"ok"'; }
owners() { docker exec -u 0 "$NAME" find /qdrant/storage -printf '%U\n' 2>/dev/null | sort -u | xargs; }
server_uid() { docker exec -u 0 "$NAME" sh -c 'for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = qdrant ] && sed -n "s/^Uid:[[:space:]]*\([0-9]*\).*/\1/p" $p/status; done' 2>/dev/null | sort -u | xargs; }
expect_count() { local got; got=$(count); [ "$got" = "$1" ] && pass "$2: $1 points" || fail "$2: ${got:-no answer} points, expected $1"; }

echo "== 1. The previous setup writes a collection as root"
previous; ready || { fail "the previous setup does not start"; exit 1; }
api PUT /collections/f7 '{"vectors":{"size":4,"distance":"Cosine"}}' >/dev/null 2>&1
for i in 1 2 3 4 5; do add "$i" || fail "point $i was not written"; done
expect_count 5 "previous setup"
[ "$(server_uid)" = 0 ] && [ "$(owners)" = 0 ] && pass "the server and every file are root's" || fail "server $(server_uid), files $(owners): expected 0"

echo "== 2. The new setup on that volume"
new
if ready; then
  expect_count 5 "new setup"
  [ "$(server_uid)" = "$USER_ID" ] && pass "the server runs as user $USER_ID" || fail "the server runs as user $(server_uid)"
  [ "$(owners)" = "$USER_ID" ] && pass "every file is user $USER_ID's" || fail "file owners: $(owners)"
  [ -z "$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$NAME" | grep '^QDRANT__SERVICE__API_KEY=')" ] &&
    pass "the key is no variable of the container" || fail "the container holds QDRANT__SERVICE__API_KEY"
  [ "$(curl -sS -m 10 -o /dev/null -w '%{http_code}' --cacert "$T/ca.crt" \
         --resolve "qdrant:6333:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")" \
         https://qdrant:6333/collections 2>/dev/null)" = 401 ] &&
    pass "without the key, the new setup answers 401" || fail "without the key, the new setup does not answer 401"
  add 6 && expect_count 6 "new setup after a write" || fail "the new setup cannot write"
  docker logs "$NAME" 2>&1 | grep -qiE 'denied|not permitted' && fail "its log has a permission error" || pass "no permission error in its log"
else fail "the new setup does not start on a volume root wrote"; fi

echo "== 3. The previous setup again (rollback)"
previous
if ready; then
  expect_count 6 "previous setup"
  add 7 && expect_count 7 "previous setup after a write" || fail "the previous setup cannot write after the new one"
else fail "the previous setup does not start on a volume the new one wrote"; fi

echo "== 4. The new setup again"
new
if ready; then
  expect_count 7 "new setup"
  [ "$(owners)" = "$USER_ID" ] && pass "every file is user $USER_ID's again" || fail "file owners: $(owners)"
else fail "the new setup does not start after a rollback"; fi

echo "== 5. The new setup writes a snapshot, and stays within its process limit"
if ready; then
  api POST '/collections/f7/snapshots?wait=true' 2>/dev/null | grep -q '"status":"ok"' &&
    pass "a snapshot of the collection is written" || fail "a snapshot cannot be written"
  # More processes than the limit allows, for three seconds: the forks past it fail inside this container.
  out=$(docker exec -u 0 "$NAME" sh -c "for i in \$(seq 1 $((PIDS + 50))); do sleep 3 & done; wait" 2>&1)
  grep -qiE 'cannot fork|resource temporarily unavailable' <<<"$out" &&
    pass "past $PIDS processes a fork fails inside the container" || fail "no fork failed past the limit of $PIDS"
  sleep 4
  group=$(sed -n 's/^0:://p' "/proc/$(docker inspect -f '{{.State.Pid}}' "$NAME")/cgroup" 2>/dev/null)
  now=$(cat "/sys/fs/cgroup$group/pids.current" 2>/dev/null)
  [ -n "$now" ] && [ "$now" -lt $((PIDS / 2)) ] && pass "afterwards it holds $now processes: none is left behind" ||
    fail "afterwards it holds ${now:-an unknown number of} processes"
  expect_count 7 "after the limit was reached"
else fail "the new setup is not serving"; fi

echo
[ "$FAILS" = 0 ] && echo "qdrant owner trial: passed" || echo "qdrant owner trial: $FAILS failed"
[ "$FAILS" = 0 ]
