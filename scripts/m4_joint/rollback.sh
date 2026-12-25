#!/usr/bin/env bash
# Exercise the product's own populated DB upgrade/rollback fixture, without a developer DSN.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../../ai-cloud"
seed=6892cbea4453504b4274640a893b96e027652e2c
compat=d36fe5ea84834b26bab2f7f640b945a7513b9b13
image=minio/minio:RELEASE.2025-09-07T16-13-09Z
pg=${PG_BINDIR:-$(dirname "$(command -v pg_ctl)")}
for bin in postgres initdb pg_ctl createdb; do
    [[ -x "$pg/$bin" ]] || { echo 'Set PG_BINDIR to a PostgreSQL server installation' >&2; exit 1; }
done
[[ -x backend/.venv/bin/python && ! -e backend/.env ]] || {
    echo 'Requires an ai-cloud backend virtualenv and a checkout without backend/.env' >&2
    exit 1
}
# Keep the compatibility reference tied to the exact 046 migration and export script.
[[ $(git rev-parse 6892cbea) == "$seed" ]]
git merge-base --is-ancestor "$compat" HEAD
git diff --exit-code --quiet "$compat" -- backend/alembic
[[ -z $(git ls-files -o --exclude-standard backend/alembic/versions) ]]
git diff --exit-code --quiet 18ead3b7 -- scripts/export-reviewed-compat.sh
for rev in "$seed" "$compat"; do
    [[ -z $(git ls-tree -r --name-only "$rev" backend/.env) ]]
done
host=${DOCKER_HOST:-$(docker context inspect --format '{{(index .Endpoints "docker").Host}}')}
[[ "$host" == unix:///* ]] || { echo 'Requires a local Docker socket' >&2; exit 1; }
work=$(mktemp -d /tmp/oiam-m4-rollback.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
export PATH="$pg:$PATH"
printf 'ai-cloud HEAD %s\n045 seed %s\n046 compatibility %s\n' "$(git rev-parse HEAD)" "$seed" "$compat"
if [[ -n $(git status --porcelain -- backend scripts/export-reviewed-compat.sh) ]]; then
    echo 'Feature source includes local changes'
fi
shasum -a 256 backend/tests/verify_reviewed_upgrade.py backend/alembic/versions/046_reviewed_writes.py
postgres --version
env -i PATH="$PATH" HOME="$work" DOCKER_HOST="$host" docker image inspect "$image" --format 'MinIO {{.Id}}'
cd backend
# The fixture creates and destroys its own PG cluster (Unix socket only) and MinIO tmpfs.
# Calling the test directly prevents pytest selection, skips and implicit plugins.
if ! env -i HOME="$work" TMPDIR="$work" PATH="$PATH" DOCKER_HOST="$host" LC_ALL=C \
    DATABASE_URL_SYNC=sqlite:// DATABASE_URL=sqlite+aiosqlite:///:memory: \
    .venv/bin/python -B -c 'from tests.verify_reviewed_upgrade import test_reviewed_upgrade
test_reviewed_upgrade()' >"$work/private.log" 2>&1; then
    echo 'FAIL ai-cloud 046 compatibility rehearsal' >&2
    exit 1
fi
echo 'PASS 045 populated seed -> 046 compatibility (DB copy) -> 046 feature -> 046 compatibility -> 046 feature'
echo 'PASS UUID, LDAP/UniGate/OIDC bindings, workspace/chat, storage prefix and MinIO object preserved'
echo 'PASS active and legacy logins retained, revoked logins rejected, write routes only on feature builds'
echo 'PASS undelivered identity/read/write counts and stream heads, disabled policies, synthetic unknown operation and original receipt retained'
echo 'Scope: isolated backend applications and synthetic data, no queue delivery, production traffic or image downgrade'
