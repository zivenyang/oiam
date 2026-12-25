#!/bin/sh
# Same test entry as integration.sh, with a new loopback-only host cluster.
# Specify PG_BINDIR when several server versions are installed.
set -eu
umask 077
pg=${PG_BINDIR:-$(pg_config --bindir)}
[ -x "$pg/postgres" ] || { echo 'Set PG_BINDIR to a PostgreSQL server bin directory' >&2; exit 1; }
[ ! -L .local ] || exit 1
mkdir -p .local
work=$(mktemp -d .local/test-pg.XXXXXXXX)
cleanup() {
    if [ -f "$work/db/postmaster.pid" ]; then
        "$pg/pg_ctl" -D "$work/db" -m fast -w stop >/dev/null || return 1
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
unset OIAM_M5 OIAM_DATABASE_URL OIAM_TEST_DATABASE_URL OIAM_DELEGATION_ORIGIN \
    OIAM_INTERNAL_LISTEN_ADDR OIAM_INTERNAL_CA_FILE OIAM_INTERNAL_CERT_FILE OIAM_INTERNAL_KEY_FILE \
    OIAM_AI_CLOUD_ORIGIN OIAM_AI_CLOUD_INTERNAL_ORIGIN OIAM_YAJI_INTERNAL_ORIGIN
unset PGHOST PGHOSTADDR PGPORT PGDATABASE PGUSER PGPASSWORD PGPASSFILE PGAPPNAME PGCONNECT_TIMEOUT \
    PGSSLMODE PGSSLKEY PGSSLCERT PGSSLSNI PGSSLROOTCERT PGSSLPASSWORD PGSSLNEGOTIATION \
    PGTARGETSESSIONATTRS PGSERVICE PGSERVICEFILE PGOPTIONS PGMINPROTOCOLVERSION \
    PGMAXPROTOCOLVERSION PGCHANNELBINDING PGREQUIREAUTH PGDATA
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
openssl rand -hex 32 >"$work/password"
"$pg/initdb" -D "$work/db" --no-locale -E UTF8 -U oiam -A scram-sha-256 --pwfile="$work/password" >/dev/null
"$pg/pg_ctl" -D "$work/db" -l "$work/server.log" -o "-h 127.0.0.1 -p $port -c unix_socket_directories='' -c log_min_error_statement=panic" -w start >/dev/null
PGPASSWORD=$(cat "$work/password") "$pg/createdb" -h 127.0.0.1 -p "$port" -U oiam oiam_test
OIAM_TEST_DATABASE_URL="postgres://oiam:$(cat "$work/password")@127.0.0.1:$port/oiam_test?sslmode=disable"
export OIAM_TEST_DATABASE_URL
"$pg/postgres" --version
if [ "$#" -eq 0 ]; then set -- ./...; fi
go test -mod=readonly -count=1 -race "$@"
