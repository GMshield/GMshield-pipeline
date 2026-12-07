#!/bin/sh
# Runs as root before the image's own entrypoint (which then drops to the postgres user).
# PostgreSQL refuses a key it does not own, or one others can read: the read-only certificate
# folder belongs to roberto on the host, so its key is copied into a tmpfs, owned by postgres, 600.
# Root here holds four capabilities only (compose.yaml, security report F7): read the key, hand files over,
# change user. Mode first, owner last: once a file is someone else's, root may no longer change its mode.
# The superuser's password (security report F17 part C) is a Compose secret, /run/secrets/postgres_password (roberto's,
# mode 600): its copy goes to the image's entrypoint as POSTGRES_PASSWORD_FILE, never as a variable of this
# container. The entrypoint reads it only to initialise an empty volume, and takes every POSTGRES_ variable out of
# the server's environment before it starts the server.
set -eu
dir=/run/gmshield-postgres
put() {   # put <mode> <source> <name>: a copy in the tmpfs, owned by postgres
  cp "$2" "$dir/$3"
  chmod "$1" "$dir/$3"
  chown postgres:postgres "$dir/$3"
}
chmod 700 "$dir"
put 600 /certs/tls.key tls.key
put 644 /certs/tls.crt tls.crt
put 644 /certs/ca.crt ca.crt
put 600 /gmshield/pg_hba.conf pg_hba.conf
put 600 /gmshield/pg_ident.conf pg_ident.conf
put 600 /run/secrets/postgres_password postgres_password
chown postgres:postgres "$dir"
export POSTGRES_PASSWORD_FILE="$dir/postgres_password"
exec docker-entrypoint.sh postgres \
  -c listen_addresses='*' \
  -c ssl=on \
  -c ssl_cert_file="$dir/tls.crt" \
  -c ssl_key_file="$dir/tls.key" \
  -c ssl_ca_file="$dir/ca.crt" \
  -c ssl_min_protocol_version=TLSv1.3 \
  -c password_encryption=scram-sha-256 \
  -c hba_file="$dir/pg_hba.conf" \
  -c ident_file="$dir/pg_ident.conf" \
  -c shared_buffers=128MB \
  -c max_connections=50
