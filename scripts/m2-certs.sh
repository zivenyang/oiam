#!/bin/sh
# Loopback development only. Discard both CA private keys after issuing
# the short-lived certificates for the two separate trust domains.
set -eu
umask 077
if [ "$#" != 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 NEW_DIRECTORY" >&2
    exit 2
fi
case "$1" in
    /*) dir=$1 ;;
    *) dir=./$1 ;;
esac
mkdir "$dir"
cd "$dir"
work=$(mktemp -d ./issue.XXXXXXXX)
cleanup() {
    for file in ca-key.pem public-ca-key.pem extensions leaf.csr log; do
        if [ -f "$work/$file" ]; then
            rm "$work/$file"
        fi
    done
    rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

issue_ca() {
    openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days 2 -sha256 -subj "/CN=oiam-dev-$1" \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$work/$1-key.pem" -out "$1.pem" 2>"$work/log"
}

issue_leaf() {
    cat >"$work/extensions" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=$3
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1$4
EOF
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -subj "/CN=$1" -keyout "$1-key.pem" \
        -out "$work/leaf.csr" 2>"$work/log"
    openssl x509 -req -in "$work/leaf.csr" -days 2 -sha256 \
        -CA "$2.pem" -CAkey "$work/$2-key.pem" -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$work/extensions" -out "$1.pem" 2>"$work/log"
}

issue_ca ca
issue_ca public-ca
for name in oiam ai-cloud-auth yaji; do
    issue_leaf "$name" ca serverAuth,clientAuth ",URI:spiffe://oiam.local/$name"
    issue_leaf "$name-public" public-ca serverAuth ",DNS:$name.localhost"
done
# Gateway mTLS is distinct from the authentication backend and never signs JWTs.
issue_leaf ai-cloud-yaji ca serverAuth,clientAuth ",URI:spiffe://oiam.local/ai-cloud-yaji"
openssl rand -hex 32 >master-key
openssl rand -hex 32 >client-secret
