#!/bin/sh
# Runs as root before the image's own entrypoint (which then drops to the redis user).
# The read-only folders belong to roberto on the host and hold mode-600 files: the key and the
# account list are copied into a tmpfs, owned by redis, readable by redis alone.
# Root here holds four capabilities only (compose.yaml, security report F7): read the key, hand files over,
# change user. Mode first, owner last: once a file is someone else's, root may no longer change its mode.
set -eu
dir=/run/gmshield-redis
chmod 700 "$dir"
cp /certs/tls.key "$dir/tls.key"
cp /gmshield/users.acl "$dir/users.acl"
chmod 600 "$dir/tls.key" "$dir/users.acl"
chown redis "$dir/tls.key" "$dir/users.acl" "$dir"
# TLS only (--port 0); clients authenticate with their account, not with a certificate.
exec docker-entrypoint.sh redis-server \
  --port 0 \
  --tls-port 6379 \
  --tls-cert-file /certs/tls.crt \
  --tls-key-file "$dir/tls.key" \
  --tls-ca-cert-file /certs/ca.crt \
  --tls-auth-clients no \
  --tls-protocols TLSv1.3 \
  --aclfile "$dir/users.acl" \
  --appendonly yes \
  --maxmemory 200mb \
  --maxmemory-policy noeviction
