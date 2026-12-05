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
set -eu
user=10002
dir=/run/gmshield-qdrant
chmod 700 "$dir"
cp /certs/tls.key "$dir/tls.key"
chmod 600 "$dir/tls.key"
chown "$user:$user" "$dir/tls.key" "$dir"
mkdir -p /qdrant/snapshots
find /qdrant/storage /qdrant/snapshots \! -user "$user" -exec chown -h "$user:$user" '{}' +
exec setpriv --reuid "$user" --regid "$user" --clear-groups ./entrypoint.sh
