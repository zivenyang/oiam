#!/bin/sh
# Disposable oiam for manual three-service development. Never reuse a database,
# signing key, CA, app secret or service certificate from another environment.
set -eu
umask 077
export LC_ALL=C

fail() {
    echo "$1" >&2
    exit 1
}

if [ "$#" -ne 1 ] || [ "${#1}" -ne 36 ] || [ "$1" = 00000000-0000-0000-0000-000000000000 ] ||
    ! printf '%s\n' "$1" | grep -Eq '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'; then
    fail "Usage: ./scripts/m2-dev.sh PILOT_UUID (lowercase nonzero UUID)"
fi

web=${OIAM_M2_PORT:-18090}
internal=${OIAM_M2_INTERNAL_PORT:-18443}
cloud=${OIAM_M2_CLOUD_PORT:-18080}
cloud_internal=${OIAM_M2_CLOUD_INTERNAL_PORT:-18444}
rp=${OIAM_M2_YAJI_PORT:-18081}
rp_internal=${OIAM_M2_YAJI_INTERNAL_PORT:-18445}
ports=
for port in "$web" "$internal" "$cloud" "$cloud_internal" "$rp" "$rp_internal"; do
    case "$port" in
        *[!0-9]*|0*|??????*|443) fail "Use distinct numeric ports without leading zeros, excluding 443" ;;
    esac
    [ "$port" -le 65535 ] || fail "Invalid port"
    case " $ports " in
        *" $port "*) fail "Duplicate development port" ;;
    esac
    ports="$ports $port"
done
[ -x ./bin/oiamd ] && [ -x ./bin/oiam-admin ] || fail "Run make build first"
case "${DOCKER_HOST:-}" in
    ''|unix://*) ;;
    *) fail "Use a local Docker socket for M2 development" ;;
esac
case "$(docker context inspect --format '{{(index .Endpoints "docker").Host}}')" in
    unix://*) ;;
    *) fail "Use a local Docker socket for M2 development" ;;
esac

# Do not inherit libpq service files, credentials, connection or database options.
unset OIAM_DELEGATION_ORIGIN PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD PGPASSFILE PGAPPNAME PGCONNECT_TIMEOUT \
    PGSSLMODE PGSSLKEY PGSSLCERT PGSSLSNI PGSSLROOTCERT PGSSLPASSWORD PGSSLNEGOTIATION \
    PGTARGETSESSIONATTRS PGSERVICE PGSERVICEFILE PGOPTIONS PGMINPROTOCOLVERSION \
    PGMAXPROTOCOLVERSION PGCHANNELBINDING PGREQUIREAUTH OIAM_DATABASE_URL OIAM_TEST_DATABASE_URL OIAM_CLIENT_SECRET_FILE
[ ! -L .local ] || fail "Expected a private local development directory"
mkdir -p .local
work=$(mktemp -d .local/m2.XXXXXXXX)
container=
child=
cleanup() {
    trap - EXIT HUP INT TERM
    if [ -n "$child" ]; then
        kill -TERM "$child" 2>/dev/null || :
        wait "$child" 2>/dev/null || :
    fi
    if [ -n "$container" ]; then
        docker rm -fv "$container" >/dev/null || echo "Failed to remove temporary database" >&2
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

certs="$(pwd -P)/$work/certs"
./scripts/m2-certs.sh "$certs"
POSTGRES_PASSWORD=$(openssl rand -hex 32)
export POSTGRES_PASSWORD
container=$(docker run -d -p 127.0.0.1::5432 \
    -e POSTGRES_USER=oiam -e POSTGRES_DB=oiam_test -e POSTGRES_PASSWORD \
    postgres:16-alpine)
address=$(docker port "$container" 5432/tcp)
case "$address" in
    127.0.0.1:*) ;;
    *) fail "Unexpected database binding" ;;
esac
case "${address#127.0.0.1:}" in
    ''|*[!0-9]*) fail "Unexpected database port" ;;
esac
export OIAM_DATABASE_URL="postgres://oiam:$POSTGRES_PASSWORD@$address/oiam_test?sslmode=disable"
unset POSTGRES_PASSWORD

attempt=0
until docker exec "$container" pg_isready -q -h 127.0.0.1 -U oiam -d oiam_test; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 45 ] || fail "Temporary database not ready"
    sleep 1
done

export OIAM_LISTEN_ADDR="127.0.0.1:$web"
export OIAM_INTERNAL_LISTEN_ADDR="127.0.0.1:$internal"
export OIAM_ISSUER="https://oiam.localhost:$web"
export OIAM_AI_CLOUD_ORIGIN="https://ai-cloud-auth.localhost:$cloud"
export OIAM_AI_CLOUD_INTERNAL_ORIGIN="https://127.0.0.1:$cloud_internal"
export OIAM_YAJI_INTERNAL_ORIGIN="https://127.0.0.1:$rp_internal"
export OIAM_TLS_CERT_FILE="$certs/oiam-public.pem"
export OIAM_TLS_KEY_FILE="$certs/oiam-public-key.pem"
export OIAM_INTERNAL_CA_FILE="$certs/ca.pem"
export OIAM_INTERNAL_CERT_FILE="$certs/oiam.pem"
export OIAM_INTERNAL_KEY_FILE="$certs/oiam-key.pem"
export OIAM_MASTER_KEY_FILE="$certs/master-key"
callback="https://yaji.localhost:$rp/api/auth/oidc/callback"
if [ "${OIAM_M3_DEV:-0}" = 1 ]; then
    export OIAM_DELEGATION_ORIGIN="https://yaji.localhost:$rp"
    echo "M3 read delegation enabled for $OIAM_DELEGATION_ORIGIN (requires RP v2 capabilities)"
fi

./bin/oiam-admin migrate
OIAM_CLIENT_SECRET_FILE="$certs/client-secret" ./bin/oiam-admin register yaji yaji-web "$callback"
./bin/oiam-admin grant yaji "$1"

cat <<INFO
Temporary certificate directory $certs
Public trust public-ca.pem, internal trust ca.pem
Per service NAME use NAME-public.pem and NAME-public-key.pem for HTTPS, NAME.pem and NAME-key.pem for mTLS
oiam   issuer $OIAM_ISSUER   internal https://$OIAM_INTERNAL_LISTEN_ADDR
ai-cloud-auth   $OIAM_AI_CLOUD_ORIGIN   internal $OIAM_AI_CLOUD_INTERNAL_ORIGIN
yaji   client yaji-web   secret file client-secret   callback $callback   internal $OIAM_YAJI_INTERNAL_ORIGIN
Stop with Ctrl+C to remove this database and these credentials.
INFO
# Keep the wrapper in the foreground so termination also cleans up the child.
./bin/oiamd &
child=$!
wait "$child"
child=
