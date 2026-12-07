#!/usr/bin/env bash
# Security report F18: approve the head of a repository's main for roberto-server. Run on Dalton's own machine,
# never on the server:
#   bash deploy/approve.sh <repository> [--key <private key file>]
# <repository> is GMshield-backend, backend, frontend, worker, pipeline... The key is the SSH key whose public line
# is in ~/gmshield-ci/allowed_signers on the server; without --key it is git's user.signingkey. A key file that ends
# in .pub is accepted too (ssh-keygen then uses the ssh-agent when it holds the key); its private file must sit beside
# it, so that its passphrase can be checked.
#
# It fetches origin's main into its own bare copy (~/.cache/gmshield-approve, never a working checkout), prints the
# head's sha, subject and author, asks for a typed "yes", then makes the annotated tag approved/<full sha> signed
# with the key (gpg.format=ssh) and pushes that tag alone. The runner's next poll then runs that commit of main.
# The key is never read or printed by this script: ssh-keygen and git use it. A key without a passphrase is refused.
#
# For the tests: GMSHIELD_APPROVE_ORIGIN (default https://github.com/GMshield, the repository's URL is
# <origin>/<repository>.git) and GMSHIELD_APPROVE_DIR (default ~/.cache/gmshield-approve).
set -euo pipefail
umask 077

usage() { echo "Usage: $0 <repository: backend, frontend, worker, pipeline or GMshield-...> [--key <private key file>]" >&2; exit 2; }
die() { echo "FAILED: $*" >&2; exit 1; }

ARG=""; KEY=""
while [ $# -gt 0 ]; do
  case $1 in
    --key) [ $# -ge 2 ] || usage; KEY=$2; shift 2 ;;
    --key=*) KEY=${1#--key=}; shift ;;
    -*) usage ;;
    *) [ -z "$ARG" ] || usage; ARG=$1; shift ;;
  esac
done
[ -n "$ARG" ] || usage
name=${ARG#GMshield-}; name=${name#gmshield-}
[[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || usage
REPO=GMshield-$name
URL=${GMSHIELD_APPROVE_ORIGIN:-https://github.com/GMshield}/$REPO.git
COPY=${GMSHIELD_APPROVE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/gmshield-approve}/$REPO.git
command -v git >/dev/null || die "git is missing"
command -v ssh-keygen >/dev/null || die "ssh-keygen is missing"

# The key: a file, with a passphrase.
[ -n "$KEY" ] || KEY=$(git config --get user.signingkey || true)
[ -n "$KEY" ] || die "no signing key: pass --key <private key file>, or set git's user.signingkey (README, \"Approving main\")"
case $KEY in
  key::*) die "user.signingkey holds a key's text, not a file: pass --key <private key file>" ;;
  "~/"*) KEY=$HOME/${KEY#\~/} ;;
esac
# Made absolute: git signs from the copy's folder, not from this one. A test, not a one-line case, which Semgrep
# cannot parse (PartialParsing).
[ "${KEY#/}" != "$KEY" ] || KEY=$PWD/$KEY
PRIVATE=${KEY%.pub}
[ -f "$PRIVATE" ] || die "no private key file $PRIVATE (its passphrase must be checked)"
# An empty passphrase that opens the key means it has none. Nothing ssh-keygen prints is shown.
if ssh-keygen -y -P "" -f "$PRIVATE" </dev/null >/dev/null 2>&1; then
  die "$PRIVATE has no passphrase: anyone who copies the file could approve. Give it one: ssh-keygen -p -f $PRIVATE"
fi
err=$(ssh-keygen -y -P "" -f "$PRIVATE" </dev/null 2>&1 >/dev/null || true)
case $err in
  *"incorrect passphrase"*) ;;
  *) die "$PRIVATE is not a private key ssh-keygen can read" ;;
esac

# The head of origin's main, in this script's own copy.
if [ ! -f "$COPY/HEAD" ]; then
  mkdir -p "$(dirname "$COPY")"
  git init -q --bare "$COPY"
fi
git -C "$COPY" fetch -q --no-tags "$URL" "+refs/heads/main:refs/heads/main" \
  "+refs/tags/approved/*:refs/tags/approved/*" || die "cannot fetch main from $URL"
SHA=$(git -C "$COPY" rev-parse --verify "refs/heads/main^{commit}")
TAG=approved/$SHA

# What this approval adds: the commits since the newest earlier approval in the head's history. Tags come from
# GitHub, which this control does not trust: only a tag named for its target and signed by this same key counts.
BASE=""
if [ -f "$PRIVATE.pub" ]; then
  SIGNERS=$(mktemp)
  trap 'rm -f "$SIGNERS"' EXIT
  printf 'me namespaces="git" %s\n' "$(cat "$PRIVATE.pub")" > "$SIGNERS"
  best=""
  for t in $(git -C "$COPY" tag -l 'approved/*' --merged "$SHA"); do
    [ "$t" != "$TAG" ] || continue
    target=$(git -C "$COPY" rev-parse --verify -q "refs/tags/$t^{commit}") || continue
    [ "$t" = "approved/$target" ] || continue
    git -C "$COPY" -c gpg.ssh.allowedSignersFile="$SIGNERS" -c gpg.openpgp.program=false -c gpg.program=false \
      -c gpg.x509.program=false verify-tag "$t" >/dev/null 2>&1 || continue
    n=$(git -C "$COPY" rev-list --count "$target..$SHA")
    if [ -z "$best" ] || [ "$n" -lt "$best" ]; then best=$n; BASE=$target; fi
  done
fi

echo "Repository: $REPO ($URL)"
echo "main:       $SHA"
git -C "$COPY" log -1 --format='Subject:    %s%nAuthor:     %an <%ae>, %ad%nCommitter:  %cn <%ce>' "$SHA"
echo
if [ -n "$BASE" ]; then
  echo "== The commits since the last approved one, ${BASE:0:12} (read them: this is what runs with production's secrets):"
  git --no-pager -C "$COPY" log --stat "$BASE..$SHA"
else
  echo "== No earlier approval signed by this key in main's history: the last 20 commits (read them):"
  git --no-pager -C "$COPY" log --stat -20 "$SHA"
fi
echo
printf 'Approve this commit to run on roberto-server, with production'"'"'s secrets? Type yes: '
answer=""
read -r answer || true
[ "$answer" = yes ] || { echo "Not approved: no tag was made."; exit 1; }

git -C "$COPY" -c gpg.format=ssh -c user.signingkey="$KEY" \
  tag -f -s -m "Approved for roberto-server: $REPO $SHA" "$TAG" "$SHA" >/dev/null || die "the tag could not be signed"
[ "$(git -C "$COPY" cat-file -t "refs/tags/$TAG")" = tag ] || die "$TAG is not an annotated tag"
[ "$(git -C "$COPY" rev-parse "refs/tags/$TAG^{commit}")" = "$SHA" ] || die "$TAG does not point at $SHA"
git -C "$COPY" push -q "$URL" "+refs/tags/$TAG:refs/tags/$TAG" || die "cannot push $TAG to $URL"
echo "Pushed $TAG. The runner's next poll runs this commit of main (its summary shows the approval stage)."
