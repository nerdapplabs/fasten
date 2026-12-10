#!/bin/sh
# Turns a fresh Postgres into one that accepts only TLS, for tests/store_tls.rs.
#
#   pg_tls_setup.sh <host> <out-dir>
#
# Connects as PGUSER/PGPASSWORD (a superuser) to PGDATABASE on <host>, writes
# a self-signed certificate for <host> into the server's data directory,
# replaces pg_hba.conf with hostssl lines only, turns ssl on and reloads.
# <out-dir>/roots.pem, the system roots plus that certificate, is for
# SSL_CERT_FILE. Needs openssl and psql.
set -eu
host=$1
out=$2
mkdir -p "$out"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" \
    -addext "subjectAltName=DNS:$host" -addext "basicConstraints=critical,CA:TRUE" \
    -keyout "$out/server.key" -out "$out/server.crt" 2>/dev/null
cat /etc/ssl/certs/ca-certificates.crt "$out/server.crt" > "$out/roots.pem" 2>/dev/null ||
    cp "$out/server.crt" "$out/roots.pem"

# A CI service container cannot be handed files, so they go in through COPY
# TO PROGRAM; its umask keeps the key private, as the server requires.
lines() { sed "s/'/''/g; s/^/('/; s/\$/'),/" "$1" | sed '$ s/,$//'; }
psql -v ON_ERROR_STOP=1 -q -h "$host" >/dev/null <<EOF
CREATE TEMP TABLE crt(l text);
CREATE TEMP TABLE pkey(l text);
CREATE TEMP TABLE hba(l text);
INSERT INTO crt VALUES $(lines "$out/server.crt");
INSERT INTO pkey VALUES $(lines "$out/server.key");
INSERT INTO hba VALUES ('local all all trust'), ('hostssl all all all scram-sha-256');
COPY crt TO PROGRAM 'rm -f server.crt && umask 077 && cat > server.crt';
COPY pkey TO PROGRAM 'rm -f server.key && umask 077 && cat > server.key';
DO \$\$ BEGIN
  EXECUTE format('COPY hba TO PROGRAM %L', 'cat > ' || quote_literal(current_setting('hba_file')));
END \$\$;
ALTER SYSTEM SET ssl = on;
ALTER SYSTEM SET ssl_cert_file = 'server.crt';
ALTER SYSTEM SET ssl_key_file = 'server.key';
SELECT pg_reload_conf();
EOF

i=0
until PGSSLMODE=require psql -q -h "$host" -tAc 'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()' 2>/dev/null | grep -qx t; do
    i=$((i + 1))
    [ "$i" -lt 30 ] || { echo "pg_tls_setup: $host does not take TLS connections" >&2; exit 1; }
    sleep 1
done
if PGSSLMODE=disable psql -q -h "$host" -c 'SELECT 1' >/dev/null 2>&1; then
    echo "pg_tls_setup: $host still takes plaintext connections" >&2
    exit 1
fi
