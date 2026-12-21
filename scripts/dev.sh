#!/bin/sh
# Shared configuration for make dev and make admin. Pin all resources to the
# local stack, even if the calling shell contains another database URL.
set -eu
umask 077
export OIAM_LISTEN_ADDR="${OIAM_LISTEN_ADDR:-127.0.0.1:18090}"
case "${OIAM_LISTEN_ADDR%:*}" in
    127.0.0.1|localhost|'[::1]') ;;
    *) echo "Development requires a loopback listener" >&2; exit 1 ;;
esac
export OIAM_ISSUER="https://$OIAM_LISTEN_ADDR"
export OIAM_MASTER_KEY_FILE=.local/master-key

password=$(cat .local/pg-password)
export OIAM_DATABASE_URL="postgres://oiam:$password@127.0.0.1:${OIAM_DEV_PG_PORT:-15439}/oiam?sslmode=disable"
tmp=$(mktemp -d .local/init.XXXXXXXX)
cleanup() {
    for path in "$tmp/master-key" "$tmp/key.pem" "$tmp/cert.pem" "$tmp/openssl.log"; do
        if [ -f "$path" ]; then
            rm "$path"
        fi
    done
    rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ ! -e "$OIAM_MASTER_KEY_FILE" ]; then
    openssl rand -hex 32 > "$tmp/master-key"
    ln "$tmp/master-key" "$OIAM_MASTER_KEY_FILE"
fi

if [ "${1##*/}" = oiamd ]; then
    export OIAM_TLS_CERT_FILE=.local/dev-cert.pem
    export OIAM_TLS_KEY_FILE=.local/dev-key.pem
    if [ ! -f "$OIAM_TLS_KEY_FILE" ] ||
       ! openssl x509 -in "$OIAM_TLS_CERT_FILE" -noout -checkend 3600 >/dev/null 2>&1; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=localhost \
            -addext 'subjectAltName=IP:127.0.0.1,IP:::1,DNS:localhost' \
            -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>"$tmp/openssl.log" || {
            echo "Could not generate loopback certificate. Check OpenSSL -addext support." >&2
            exit 1
        }
        mv "$tmp/key.pem" "$OIAM_TLS_KEY_FILE"
        mv "$tmp/cert.pem" "$OIAM_TLS_CERT_FILE"
    fi
fi
cleanup
trap - EXIT HUP INT TERM
exec "$@"
