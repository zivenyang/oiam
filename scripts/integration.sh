#!/bin/sh
# No connection to the developer database. Docker allocates a loopback port
# and an anonymous volume that belongs only to this invocation.
set -eu

container=
cleanup() {
    if [ -n "$container" ]; then
        docker rm -fv "$container" >/dev/null
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

POSTGRES_PASSWORD=$(openssl rand -hex 32)
export POSTGRES_PASSWORD
container=$(docker run -d -p 127.0.0.1::5432 \
    -e POSTGRES_USER=oiam -e POSTGRES_DB=oiam_test -e POSTGRES_PASSWORD \
    postgres:16-alpine)
address=$(docker port "$container" 5432/tcp)
case "$address" in
    127.0.0.1:*) ;;
    *) echo "Unexpected test database binding" >&2; exit 1 ;;
esac

# The temporary initialization server only accepts Unix socket connections.
attempt=0
until docker exec "$container" pg_isready -q -h 127.0.0.1 -U oiam -d oiam_test; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 45 ]; then
        echo "Test database did not become ready" >&2
        exit 1
    fi
    sleep 1
done

export OIAM_TEST_DATABASE_URL="postgres://oiam:$POSTGRES_PASSWORD@$address/oiam_test?sslmode=disable"
unset POSTGRES_PASSWORD OIAM_DATABASE_URL
unset OIAM_M5 OIAM_DELEGATION_ORIGIN OIAM_INTERNAL_LISTEN_ADDR OIAM_INTERNAL_CA_FILE OIAM_INTERNAL_CERT_FILE OIAM_INTERNAL_KEY_FILE \
    OIAM_AI_CLOUD_ORIGIN OIAM_AI_CLOUD_INTERNAL_ORIGIN OIAM_YAJI_INTERNAL_ORIGIN
if [ "$#" -eq 0 ]; then set -- ./...; fi
go test -mod=readonly -count=1 -race "$@"
