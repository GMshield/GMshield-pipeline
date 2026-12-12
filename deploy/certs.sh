#!/usr/bin/env bash
# GMshield on roberto-server: the private certificate authority of the data services (AD-23, Story 1.6).
# Run as roberto, no sudo.
#
#   bash deploy/certs.sh issue            creates whatever is missing: the authority, then each leaf
#   bash deploy/certs.sh issue --renew    replaces every leaf (new key and certificate); the authority stays
#   bash deploy/certs.sh check            warns about any certificate that expires within 30 days (exit 0)
#   bash deploy/certs.sh pending          changes nothing: one line for each thing `issue` would create or
#                                         replace (exit 1), or that nothing is pending (exit 0). It asks what
#                                         `issue` asks; the modes `issue` also sets are not looked at
#   bash deploy/certs.sh authority-off    takes the authority's key off the server (security report F10): reads
#                                         back, without echo, the copy Dalton stored in his password manager, and
#                                         deletes ca/ca.key only when that copy is the same key; otherwise exit 1
#                                         and the key stays. Only from a terminal: `authority-off < ca/ca.key` would
#                                         prove nothing about the stored copy (GMSHIELD_CERTS_PASTE_FROM_STDIN=1 lets
#                                         the tests and tests/stack_trial.sh feed it standard input)
#   bash deploy/certs.sh authority-on     puts the key back from a paste (without echo) for a renewal or a new
#                                         leaf, only when its public key is ca.crt's; written mode 600
#   bash deploy/certs.sh authority-new [--yes]
#                                         replaces the authority (security report F5 part C: a leaked key, or the
#                                         authority close to expiry): a new authority and a new leaf for every
#                                         service, built and verified in a staging folder, then swapped in at once
#                                         (every leaf and ca.crt copy first, ca/ last). No period where both are
#                                         trusted, no copy of the old key kept; the old key is never needed (it may
#                                         be off the server). Asks for the word `replace` from a terminal; without
#                                         one it needs --yes. A swap that was interrupted is finished by running it
#                                         again (`issue` refuses and `pending` says so meanwhile). Restarts nothing:
#                                         it prints the commands that load the new set
#
# The key away: ca.crt is there and ca.key is not. `check`, `pending` and an `issue` with nothing to sign work as
# before; an `issue` that must sign (`--renew`, a missing or foreign leaf) stops before writing anything and names
# `authority-on`. A missing key never makes `issue` create a new authority while ca.crt exists. A pasted key is
# compared by digest in pipes (never printed, logged or put on a command line).
#
# Layout (GMSHIELD_HOME, default ~/gmshield-ci):
#   ca/ca.key, ca/ca.crt                  the authority (folder 700, key 600); mounted into no container
#   certs/<service>/tls.crt, tls.key      the leaf of postgres, redis and qdrant (365 days, key 600)
#   certs/backend/tls.crt, tls.key        the backend's leaf, named gmshield-backend, for its HTTPS listener
#                                         (L9 part A; 365 days). Its key is mode 644: the backend runs as
#                                         uid 10001 with no capability and reads the file as it is mounted,
#                                         where the data services copy theirs as root first. On the host the
#                                         folder certs/ is 700, so only roberto and root reach it.
#   certs/<service>/ca.crt                the authority's certificate, in every service's folder,
#                                         including the clients' (backend, worker, frontend); the worker and
#                                         the frontend get no leaf
# Each folder is mounted read-only into its own container only. Nothing secret is ever printed.
set -euo pipefail
umask 077

CI_HOME=${GMSHIELD_HOME:-$HOME/gmshield-ci}
CA_DIR=$CI_HOME/ca
CERTS=$CI_HOME/certs
CA_DAYS=3650
LEAF_DAYS=365
WARN_DAYS=30
SERVERS=(postgres redis qdrant)      # a leaf each; host names: the service, localhost, 127.0.0.1
APPS=(backend)                       # a leaf each, named gmshield-<app> (the container), key readable by its user
CLIENTS=(worker frontend)            # the authority's certificate only
STAGE=$CI_HOME/.authority-new        # authority-new builds the new set here (same filesystem: the swap is renames)
RUNNER=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

usage() { echo "Usage: $0 {issue [--renew]|check|pending|authority-off|authority-on|authority-new [--yes]}" >&2; exit 2; }
CMD=${1:-}; RENEW=0; YES=0
case $CMD in
  issue) [ $# -le 2 ] || usage; [ "${2:-}" = "" ] || [ "${2:-}" = --renew ] || usage; [ "${2:-}" = --renew ] && RENEW=1 ;;
  authority-new) [ $# -le 2 ] || usage; [ "${2:-}" = "" ] || [ "${2:-}" = --yes ] || usage; [ "${2:-}" = --yes ] && YES=1 ;;
  check|pending|authority-off|authority-on) [ $# -eq 1 ] || usage ;;
  *) usage ;;
esac

die() { echo "FAILED: $*" >&2; exit 1; }
EC=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc)

# What `issue` asks before it writes anything. `pending` asks the same and writes nothing.
ca_ok() { [ -s "$CA_DIR/ca.key" ] && [ -s "$CA_DIR/ca.crt" ]; }
# The key away (authority-off): a readable certificate and no key file at all. An unreadable ca.crt, or an empty
# key file, is still half an authority.
ca_away() { [ ! -e "$CA_DIR/ca.key" ] && [ -s "$CA_DIR/ca.crt" ] && openssl x509 -in "$CA_DIR/ca.crt" -noout 2>/dev/null; }
ca_half() { [ -e "$CA_DIR/ca.key" ] || [ -e "$CA_DIR/ca.crt" ]; }
ON="bash $0 authority-on"
NEW="bash $0 authority-new"
# A replacement staged in full (authority-new) and not yet swapped in completely.
staged() { [ -f "$STAGE/ready" ]; }
make_ca() {
  install -d -m 700 "$CA_DIR"
  openssl req -x509 "${EC[@]}" -keyout "$CA_DIR/ca.key.tmp" -out "$CA_DIR/ca.crt.tmp" -days "$CA_DAYS" \
    -subj "/CN=GMshield private authority" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" 2>/dev/null || die "openssl could not create the authority"
  chmod 600 "$CA_DIR/ca.key.tmp"; chmod 644 "$CA_DIR/ca.crt.tmp"
  mv "$CA_DIR/ca.key.tmp" "$CA_DIR/ca.key"; mv "$CA_DIR/ca.crt.tmp" "$CA_DIR/ca.crt"
}

# A leaf is valid when its key matches it and it chains to the current authority.
leaf_ok() {
  local d=$CERTS/$1
  [ -s "$d/tls.crt" ] && [ -s "$d/tls.key" ] || return 1
  openssl verify -CAfile "$CA_DIR/ca.crt" "$d/tls.crt" >/dev/null 2>&1 || return 1
  [ "$(openssl x509 -in "$d/tls.crt" -noout -pubkey 2>/dev/null)" = "$(openssl pkey -in "$d/tls.key" -pubout 2>/dev/null)" ]
}
make_leaf() {   # make_leaf <folder> <subjectAltName> <common name> <key mode>
  local svc=$1 d=$CERTS/$1 san=$2 cn=$3 mode=$4 tmp
  tmp=$(mktemp -d "$CERTS/.issue-$svc.XXXXXX")
  printf '%s\n' "subjectAltName=$san" "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth" \
    "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" > "$tmp/leaf.ext"
  openssl req "${EC[@]}" -keyout "$tmp/tls.key" -out "$tmp/tls.csr" -subj "/CN=$cn" 2>/dev/null &&
    openssl x509 -req -in "$tmp/tls.csr" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
      -days "$LEAF_DAYS" -extfile "$tmp/leaf.ext" -out "$tmp/tls.crt" 2>/dev/null ||
    { rm -rf "$tmp"; die "openssl could not issue the $svc certificate"; }
  chmod "$mode" "$tmp/tls.key"; chmod 644 "$tmp/tls.crt"
  mv "$tmp/tls.key" "$d/tls.key"; mv "$tmp/tls.crt" "$d/tls.crt"
  rm -rf "$tmp"
}
# A leaf must also carry the name its clients ask for (an older leaf of the folder under another name is replaced).
named() { openssl x509 -in "$CERTS/$1/tls.crt" -noout -checkhost "$2" 2>/dev/null | grep -q "does match"; }
app_leaf_ok() { leaf_ok "$1" && named "$1" "gmshield-$1"; }
ca_copied() { cmp -s "$CA_DIR/ca.crt" "$CERTS/$1/ca.crt"; }
# The folder, readable by the container user of a client (the files decide what is secret).
service_dir() { install -d -m 700 "$CERTS"; install -d -m 755 "$CERTS/$1"; }
copy_ca() {   # prints whether the folder's ca.crt changed
  local d=$CERTS/$1
  if ca_copied "$1"; then return 1; fi
  install -m 644 "$CA_DIR/ca.crt" "$d/ca.crt.tmp"; mv "$d/ca.crt.tmp" "$d/ca.crt"
}

# What must be signed: a renewal, or a leaf that is missing, foreign or under another name. One name per line.
to_sign() {
  local svc
  for svc in "${SERVERS[@]}"; do if [ "$RENEW" = 1 ] || ! leaf_ok "$svc"; then echo "$svc"; fi; done
  for svc in "${APPS[@]}"; do if [ "$RENEW" = 1 ] || ! app_leaf_ok "$svc"; then echo "$svc"; fi; done
}

cmd_issue() {
  local svc n=0 total=$((1 + ${#SERVERS[@]} + ${#APPS[@]} + ${#CLIENTS[@]})) sign
  command -v openssl >/dev/null || die "openssl is missing"
  staged && die "a replacement of the authority is unfinished (leaves from two authorities may be in place): finish it with $NEW"
  if ca_away; then              # before anything is written: never half a renewal, never a new authority
    sign=$(to_sign | xargs)
    [ -z "$sign" ] || die "the authority's key is off the server, and these leaves need it: $sign. Put it back first: $ON (then issue again, then authority-off)"
  fi
  n=$((n + 1)); echo "==> $n/$total The authority ($CA_DIR, $CA_DAYS days)"
  if ca_ok; then echo "    already done"
  elif ca_away; then echo "    already done (its key is off the server: $ON puts it back for a renewal)"
  elif ca_half; then die "$CA_DIR holds half an authority; move it aside and rerun"
  else make_ca; echo "    created"; fi
  chmod 700 "$CA_DIR"
  for svc in "${SERVERS[@]}"; do
    n=$((n + 1)); echo "==> $n/$total The $svc certificate ($CERTS/$svc, $LEAF_DAYS days)"
    service_dir "$svc"
    if [ "$RENEW" = 0 ] && leaf_ok "$svc"; then echo "    already done"
    else make_leaf "$svc" "DNS:$svc,DNS:localhost,IP:127.0.0.1" "$svc" 600
      echo "    issued, valid until $(openssl x509 -in "$CERTS/$svc/tls.crt" -noout -enddate | cut -d= -f2)"; fi
    if copy_ca "$svc"; then echo "    ca.crt updated"; fi
  done
  for svc in "${APPS[@]}"; do
    n=$((n + 1)); echo "==> $n/$total The $svc certificate ($CERTS/$svc, $LEAF_DAYS days, named gmshield-$svc)"
    service_dir "$svc"
    if [ "$RENEW" = 0 ] && app_leaf_ok "$svc"; then echo "    already done"
    else make_leaf "$svc" "DNS:gmshield-$svc" "gmshield-$svc" 644
      echo "    issued, valid until $(openssl x509 -in "$CERTS/$svc/tls.crt" -noout -enddate | cut -d= -f2)"; fi
    chmod 644 "$CERTS/$svc/tls.key"      # the container's user (not roberto) reads it
    if copy_ca "$svc"; then echo "    ca.crt updated"; fi
  done
  for svc in "${CLIENTS[@]}"; do
    n=$((n + 1)); echo "==> $n/$total The $svc folder (ca.crt only)"
    service_dir "$svc"
    if copy_ca "$svc"; then echo "    ca.crt written"; else echo "    already done"; fi
  done
  [ "$RENEW" = 0 ] || echo "Restart the data services so they load the new leaves: bash deploy/stack.sh up; and the backend, which reads its own at start: docker restart gmshield-backend"
}

# What `issue` would create or replace, in its order, one line each.
would() { echo "would $*"; PENDING=$((PENDING + 1)); }
cmd_pending() {
  local svc
  PENDING=0
  command -v openssl >/dev/null || die "openssl is missing"
  if staged; then would "finish the replacement of the authority staged in $STAGE: $NEW (issue refuses until then)"; fi
  if ca_ok || ca_away; then :
  elif ca_half; then die "$CA_DIR holds half an authority: issue would stop there; move it aside"
  else would "create the authority: $CA_DIR/ca.key and ca.crt"; fi
  for svc in "${SERVERS[@]}"; do
    leaf_ok "$svc" || would "issue the $svc certificate: $CERTS/$svc/tls.crt and tls.key"
    ca_copied "$svc" || would "write $CERTS/$svc/ca.crt"
  done
  for svc in "${APPS[@]}"; do
    app_leaf_ok "$svc" || would "issue the $svc certificate: $CERTS/$svc/tls.crt and tls.key"
    ca_copied "$svc" || would "write $CERTS/$svc/ca.crt"
  done
  for svc in "${CLIENTS[@]}"; do
    ca_copied "$svc" || would "write $CERTS/$svc/ca.crt"
  done
  if [ "$PENDING" = 0 ]; then echo "nothing is pending: issue would change nothing"; return 0; fi
  if ca_away && [ -n "$(to_sign)" ]; then echo "note: the authority's key is off the server: $ON before issue"; fi
  return 1
}

# ---- the authority's key off the server and back (security report F10)
# read_key: the key Dalton pastes, from standard input, without echo on a terminal, into $PASTED. Lines up to the
# PEM end line (or the end of the input); nothing of it is ever printed.
read_key() {
  local line count=0
  PASTED=""
  echo "Paste the authority's key as you stored it (nothing is shown), then press Enter. If nothing happens, the END line is missing: press Ctrl-D." >&2
  while IFS= read -r -s line || [ -n "$line" ]; do
    PASTED+="${line%$'\r'}"$'\n'; count=$((count + 1))
    case $line in
      *"-----END "*"PRIVATE KEY-----"*) break ;;
    esac
    [ "$count" -lt 200 ] || break
  done
  if [ -t 0 ]; then
    # What was pasted after the END line would otherwise run in the shell afterwards: read it away, unseen.
    count=0
    while [ "$count" -lt 1000 ] && IFS= read -r -s -t 0.3 line; do count=$((count + 1)); done
    line=""
    echo >&2
  fi
  return 0
}
# key_digest: the SHA-256 of the hexadecimal text of the private key's DER form, the key read from standard input
# (the same key in another PEM layout, or with CRLF line ends, gives the same digest); pub_digest: the same for its
# public key. A key that openssl cannot read (not a key, a line missing, a passphrase) gives no DER: the digest is
# then empty, never that of nothing.
der_digest() { local der; der=$(openssl "$@" -outform DER 2>/dev/null | od -An -v -tx1 | tr -d ' \n') || true
               [ -z "$der" ] || printf '%s' "$der" | openssl dgst -sha256 -r 2>/dev/null | cut -d' ' -f1; }
key_digest() { der_digest pkey -passin pass:; }
pub_digest() { der_digest pkey -passin pass: -pubout; }
crt_pub_digest() { openssl x509 -in "$CA_DIR/ca.crt" -noout -pubkey 2>/dev/null | der_digest pkey -pubin; }

cmd_authority_off() {
  local stored pasted
  command -v openssl >/dev/null || die "openssl is missing"
  if ca_away; then echo "already done: the authority's key is off the server ($CA_DIR/ca.key is gone)"; return 0; fi
  ca_ok || die "$CA_DIR holds no complete authority: nothing to take off"
  if [ ! -t 0 ] && [ "${GMSHIELD_CERTS_PASTE_FROM_STDIN:-}" != 1 ]; then
    die "authority-off reads the stored copy from a terminal only: run it in a terminal and paste the copy from the password manager (a file on standard input would prove nothing about that copy)"
  fi
  stored=$(key_digest < "$CA_DIR/ca.key")
  [ -n "$stored" ] && [ "$(pub_digest < "$CA_DIR/ca.key")" = "$(crt_pub_digest)" ] ||
    die "$CA_DIR/ca.key is not the key of ca.crt; nothing was changed"
  read_key
  pasted=$(printf '%s' "$PASTED" | key_digest); PASTED=""
  if [ -z "$pasted" ] || [ "$pasted" != "$stored" ]; then
    die "the pasted key is not the one in $CA_DIR/ca.key (or not a whole key): the key stays on the server. Store the whole file, from its BEGIN line to its END line, and run authority-off again"
  fi
  rm -f "$CA_DIR/ca.key"
  echo "the pasted copy is the same key: $CA_DIR/ca.key removed; ca.crt stays"
  echo "A renewal (issue --renew, each year before the leaves expire; the monitor warns 30 days ahead) or a new leaf needs it back first: $ON, then issue, then authority-off again"
}

cmd_authority_on() {
  local want got tmp
  command -v openssl >/dev/null || die "openssl is missing"
  [ -s "$CA_DIR/ca.crt" ] && openssl x509 -in "$CA_DIR/ca.crt" -noout 2>/dev/null ||
    die "$CA_DIR/ca.crt is missing or unreadable: there is no authority to put a key back into"
  want=$(crt_pub_digest)
  [ -n "$want" ] || die "cannot read the public key of $CA_DIR/ca.crt"
  if [ -e "$CA_DIR/ca.key" ]; then
    [ "$(pub_digest < "$CA_DIR/ca.key")" = "$want" ] || die "$CA_DIR/ca.key is there and is not the key of ca.crt; nothing was changed"
    echo "already done: $CA_DIR/ca.key is there and is the key of ca.crt"; return 0
  fi
  read_key
  got=$(printf '%s' "$PASTED" | pub_digest)
  if [ -z "$got" ] || [ "$got" != "$want" ]; then
    PASTED=""
    die "the pasted key is not the key of $CA_DIR/ca.crt (or not a whole key): nothing was written"
  fi
  tmp=$(mktemp "$CA_DIR/.ca.key.XXXXXX")
  KEY_TMP=$tmp
  trap 'rm -f "$KEY_TMP"' EXIT    # an interrupted run leaves no copy of the key beside ca.key
  chmod 600 "$tmp"
  if ! printf '%s' "$PASTED" | openssl pkey -passin pass: -out "$tmp" 2>/dev/null ||
     [ "$(pub_digest < "$tmp")" != "$want" ]; then
    PASTED=""; rm -f "$tmp"; die "openssl could not write the key; nothing was written"
  fi
  PASTED=""
  mv "$tmp" "$CA_DIR/ca.key"
  chmod 700 "$CA_DIR"
  echo "the key is the one of ca.crt: $CA_DIR/ca.key written (mode 600)"
  echo "When the renewal is done: bash $0 authority-off"
}

cmd_check() {
  local f end warned=0 count=0
  if ! command -v openssl >/dev/null; then echo "WARNING: openssl is missing; certificates not checked"; return 0; fi
  for f in "$CA_DIR/ca.crt" "$CERTS"/*/tls.crt; do
    [ -f "$f" ] || continue
    count=$((count + 1))
    end=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2) || end=""
    if [ -z "$end" ]; then echo "WARNING: $f is not a readable certificate"; warned=1; continue; fi
    if ! openssl x509 -in "$f" -noout -checkend $((WARN_DAYS * 86400)) >/dev/null 2>&1; then
      if [ "$f" = "$CA_DIR/ca.crt" ]; then
        echo "WARNING: the authority $f expires on $end (within $WARN_DAYS days): a new authority is needed: bash ~/gmshield-ci/runner/deploy/certs.sh authority-new (docs/certificates.md, \"The private authority\")"
      else
        echo "WARNING: $f expires on $end (within $WARN_DAYS days): run deploy/certs.sh issue --renew, then deploy/stack.sh up"
      fi
      warned=1
    fi
    # A leaf of another authority (an old one after authority-new, a swap that was interrupted) is no valid leaf.
    if [ "$f" != "$CA_DIR/ca.crt" ] && [ -s "$CA_DIR/ca.crt" ] &&
       ! openssl verify -no_check_time -CAfile "$CA_DIR/ca.crt" "$f" >/dev/null 2>&1; then
      echo "WARNING: $f is not signed by the authority $CA_DIR/ca.crt: run deploy/certs.sh pending"; warned=1
    fi
  done
  for f in "$CERTS"/*/ca.crt; do
    [ -f "$f" ] && [ -s "$CA_DIR/ca.crt" ] || continue
    if ! cmp -s "$CA_DIR/ca.crt" "$f"; then
      echo "WARNING: $f is not the authority's certificate $CA_DIR/ca.crt: run deploy/certs.sh pending"; warned=1
    fi
  done
  if [ "$count" = 0 ]; then echo "WARNING: no certificates under $CI_HOME (run deploy/certs.sh issue)"; return 0; fi
  [ "$warned" = 1 ] || echo "ok: $count certificates valid for more than $WARN_DAYS days, every leaf and copy from $CA_DIR/ca.crt"
  return 0
}

# ---- a new authority (security report F5 part C)
# confirm <what>: the word `replace` from a terminal, or --yes. Anything else: exit 1, nothing changed.
confirm() {
  local word=""
  [ "$YES" = 1 ] && return 0
  [ -t 0 ] || die "authority-new asks for confirmation from a terminal; without one, run it with --yes. Nothing was changed"
  echo "$1" >&2
  echo "Every app is refused by the data services and by the backend until each has loaded the new set (the commands follow)." >&2
  printf 'Type replace to go on: ' >&2
  IFS= read -r word || true
  [ "$word" = replace ] || die "not confirmed: nothing was changed"
}

# stage_all: the new authority and every leaf and ca.crt copy in $STAGE, each verified, then the marker `ready`.
# It reuses the functions of `issue` by pointing CA_DIR and CERTS at the staging folder.
stage_all() {
  local svc old_ca=$CA_DIR old_certs=$CERTS old_pub new_pub
  rm -rf "$STAGE"
  install -d -m 700 "$STAGE"
  trap 'rm -rf "$STAGE"' EXIT     # a failure or an interrupt before `ready` leaves no staging folder
  CA_DIR=$STAGE/ca; CERTS=$STAGE/certs
  make_ca
  for svc in "${SERVERS[@]}"; do
    service_dir "$svc"; make_leaf "$svc" "DNS:$svc,DNS:localhost,IP:127.0.0.1" "$svc" 600; copy_ca "$svc" || true
    leaf_ok "$svc" || die "the new $svc certificate does not verify against the new authority"
  done
  for svc in "${APPS[@]}"; do
    service_dir "$svc"; make_leaf "$svc" "DNS:gmshield-$svc" "gmshield-$svc" 644; copy_ca "$svc" || true
    app_leaf_ok "$svc" || die "the new $svc certificate does not verify against the new authority"
  done
  for svc in "${CLIENTS[@]}"; do service_dir "$svc"; copy_ca "$svc" || true; done
  for svc in "${SERVERS[@]}" "${APPS[@]}" "${CLIENTS[@]}"; do
    ca_copied "$svc" || die "the new ca.crt of $svc is not the new authority's"
  done
  old_pub=$(openssl x509 -in "$old_ca/ca.crt" -noout -pubkey 2>/dev/null) || old_pub=""
  new_pub=$(openssl x509 -in "$CA_DIR/ca.crt" -noout -pubkey 2>/dev/null) || new_pub=""
  [ -n "$new_pub" ] && [ "$new_pub" != "$old_pub" ] || die "the new authority's public key could not be read or is the old one"
  CA_DIR=$old_ca; CERTS=$old_certs
  sync                            # the staged files are on the disk before `ready` says they are complete
  : > "$STAGE/ready"
  trap - EXIT
}

# swap_in: every staged leaf and ca.crt copy into its folder, then ca/ last. Renames only; whatever is still in
# $STAGE is what is left to move, so a rerun after an interruption goes on from there.
swap_in() {
  local svc f
  trap '' INT HUP TERM            # once started, the swap runs to its end
  for svc in "${SERVERS[@]}" "${APPS[@]}" "${CLIENTS[@]}"; do
    service_dir "$svc"
    for f in tls.key tls.crt ca.crt; do
      if [ -e "$STAGE/certs/$svc/$f" ]; then mv -f "$STAGE/certs/$svc/$f" "$CERTS/$svc/$f"; fi
    done
  done
  install -d -m 700 "$CA_DIR"; chmod 700 "$CA_DIR"
  rm -f "$CA_DIR"/.ca.key.*        # a copy of the old key that authority-on may have left
  for f in ca.key ca.crt; do
    if [ -e "$STAGE/ca/$f" ]; then mv -f "$STAGE/ca/$f" "$CA_DIR/$f"; fi
  done
  sync                            # the renames are on the disk before the staging folder goes
  rm -rf "$STAGE"
  trap - INT HUP TERM
}

cmd_authority_new() {
  local svc
  command -v openssl >/dev/null || die "openssl is missing"
  if staged; then
    confirm "An interrupted replacement of the authority is staged in $STAGE: this finishes it with that set."
  else
    if ca_ok || ca_away; then :
    elif ca_half; then die "$CA_DIR holds half an authority; move it aside first. Nothing was changed"
    else die "there is no authority to replace under $CI_HOME: create one with bash $0 issue"; fi
    confirm "This replaces the private authority ($CA_DIR) and every leaf under $CERTS at once; the old key and leaves are deleted."
    echo "==> 1/3 A new authority and every leaf, in $STAGE"
    stage_all
    echo "    built and verified: the authority, ${#SERVERS[@]} service leaves, ${#APPS[@]} app leaf, $(( ${#SERVERS[@]} + ${#APPS[@]} + ${#CLIENTS[@]} )) ca.crt copies"
  fi
  echo "==> 2/3 The swap: every leaf and ca.crt copy, then $CA_DIR"
  swap_in
  echo "    done; the old authority's key and leaves are gone"
  echo "==> 3/3 The check"
  for svc in "${SERVERS[@]}"; do leaf_ok "$svc" && ca_copied "$svc" || die "$CERTS/$svc does not chain to the new authority: run $NEW again"; done
  for svc in "${APPS[@]}"; do app_leaf_ok "$svc" && ca_copied "$svc" || die "$CERTS/$svc does not chain to the new authority: run $NEW again"; done
  for svc in "${CLIENTS[@]}"; do ca_copied "$svc" || die "$CERTS/$svc/ca.crt is not the new authority's: run $NEW again"; done
  echo "    every leaf and ca.crt copy is from the new authority, valid until $(openssl x509 -in "$CA_DIR/ca.crt" -noout -enddate | cut -d= -f2)"
  echo "NEXT, steps 3 to 8 of docs/certificates.md, \"The private authority\", one after another, at once. From step 3 until"
  echo "each app's redeploy, that app is refused (the data services and the backend present the new leaves):"
  echo "    3. bash $RUNNER/deploy/stack.sh up"
  echo "    4. (cd $RUNNER && python3 -m gmshield_ci redeploy backend), then redeploy worker, then redeploy frontend"
  echo "    5. bash $RUNNER/tests/stack_check.sh and bash $RUNNER/deploy/certs.sh check"
  echo "    6. Store the new $CA_DIR/ca.key in the password manager as a new entry, then: bash $RUNNER/deploy/certs.sh authority-off"
  echo "    7. Delete the old authority's entry from the password manager"
  echo "    8. rm $CI_HOME/PAUSED (if you paused CI at step 1)"
}

case $CMD in
  issue) cmd_issue ;;
  check) cmd_check ;;
  pending) cmd_pending ;;
  authority-off) cmd_authority_off ;;
  authority-on) cmd_authority_on ;;
  authority-new) cmd_authority_new ;;
esac
