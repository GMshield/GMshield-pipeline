#!/bin/sh
# Runs as root before the image's own entrypoint, which it starts as the user below (security report F7:
# the server no longer runs as root). Root here holds four capabilities only (compose.yaml): enough to read
# the key, to hand the folders over and to change user; the server itself holds none.
# - The read-only certificate folder belongs to roberto on the host and its key is mode 600: the key is
#   copied into a tmpfs, readable by the server's user alone.
# - The volume was written by root until this script: whatever is not the user's yet becomes the user's.
#   The previous compose.yaml (root) still reads and writes those files, so going back needs no step.
# Mode first, owner last: once a file is someone else's, root may no longer change its mode (no FOWNER).
# The user is a number of its own: no other container of the stack or app runs as it (the apps are 10001).
# chown -h: a link in the volume is handed over itself, never what it points to.
# The API key (security report F17 part C) is a Compose secret, /run/secrets/qdrant_api_key (roberto's, mode 600). It
# goes into a configuration file in the tmpfs, readable by the server's user alone, that the server reads on top of
# its own (--config-path); it is never a variable, of this script or of the server. The file is written by cat, not
# by the shell from a variable. The key is refused unless it is one line of letters, digits, '-' and '_' (what
# deploy/data-credentials.sh writes: hexadecimal), and it is written single-quoted: an empty value, `null`, `true` or
# digits alone would otherwise be read as YAML null (no authentication at all), a boolean or a number.
# Qdrant fails open: a --config-path file it cannot read is logged and skipped, and the server starts without an API
# key. So the start is refused unless the server's user can read the file.
set -eu
user=10002
dir=/run/gmshield-qdrant
key=/run/secrets/qdrant_api_key
chmod 700 "$dir"
cp /certs/tls.key "$dir/tls.key"
chmod 600 "$dir/tls.key"
# key-file-begin (tests/test_compose.py runs these lines alone)
if ! { [ -f "$key" ] && [ "$(wc -l < "$key")" -le 1 ] && grep -qx '[A-Za-z0-9_-]\{1,\}' "$key"; }; then
  echo "refused: $key must be one line of letters, digits, - and _" >&2
  exit 1
fi
umask 077
{ printf "service:\n  api_key: '"; tr -d '\n' < "$key"; printf "'\n"; } > "$dir/secret.yaml"
chmod 600 "$dir/secret.yaml"
# key-file-end
chown "$user:$user" "$dir/tls.key" "$dir/secret.yaml" "$dir"
mkdir -p /qdrant/snapshots
find /qdrant/storage /qdrant/snapshots \! -user "$user" -exec chown -h "$user:$user" '{}' +
if ! setpriv --reuid "$user" --regid "$user" --clear-groups test -r "$dir/secret.yaml"; then
  echo "refused: user $user cannot read $dir/secret.yaml; Qdrant would start without an API key" >&2
  exit 1
fi
exec setpriv --reuid "$user" --regid "$user" --clear-groups ./entrypoint.sh --config-path "$dir/secret.yaml"
