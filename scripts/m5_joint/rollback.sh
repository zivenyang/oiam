#!/usr/bin/env bash
# Use ai-cloud's own isolated 046 -> 047 populated-copy rehearsal.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../../ai-cloud"
seed=853a3e54d02f54cb2e0e79b680793973acc65b1b
compat=9f0f969bef8b963ee712d1c9eb052f1ebf42df2e
feature=e97289fbb7c3c01249ec2b61e3f021e6dfbdf544
image=minio/minio:RELEASE.2025-09-07T16-13-09Z
pg=${PG_BINDIR:-$(dirname "$(command -v pg_ctl)")}
for bin in postgres initdb pg_ctl createdb; do
    [[ -x "$pg/$bin" ]] || { echo 'Set PG_BINDIR to a PostgreSQL server installation' >&2; exit 1; }
done
[[ -x backend/.venv/bin/python && ! -e backend/.env ]] || {
    echo 'Requires an ai-cloud backend virtualenv and a checkout without backend/.env' >&2
    exit 1
}
[[ $(git rev-parse 853a3e54) == "$seed" ]]
git merge-base --is-ancestor "$compat" HEAD
git diff --exit-code --quiet "$compat" -- backend/alembic
[[ -z $(git ls-files -o --exclude-standard backend/alembic/versions) ]]
git diff --exit-code --quiet "$feature" -- scripts/export-connectors-compat.sh
for rev in "$seed" "$compat"; do
    [[ -z $(git ls-tree -r --name-only "$rev" backend/.env) ]]
done
host=${DOCKER_HOST:-$(docker context inspect --format '{{(index .Endpoints "docker").Host}}')}
[[ "$host" == unix:///* ]] || { echo 'Requires a local Docker socket' >&2; exit 1; }
export PATH="$pg:$PATH"
printf 'ai-cloud HEAD %s\n046 seed %s\n047 compatibility %s\n' "$(git rev-parse HEAD)" "$seed" "$compat"
if [[ -n $(git status --porcelain -- backend scripts/export-connectors-compat.sh) ]]; then
    echo 'Feature source includes local changes'
fi
shasum -a 256 backend/tests/verify_{connectors,reviewed}_upgrade.py backend/alembic/versions/047_connectors.py scripts/export-connectors-compat.sh
postgres --version
cd backend
# No developer DSNs, .env, pytest cache or stdout/stderr from the test.
# rehearse() stops the private PG cluster and disposable MinIO container in finally.
env -i PATH="$PATH" DOCKER_HOST="$host" LC_ALL=C .venv/bin/python -IB - "$image" <<'PY'
import os
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="oiam-m5-rollback-", dir="/tmp") as tmp:
    env = dict(os.environ, HOME=tmp, TMPDIR=tmp, DATABASE_URL_SYNC="sqlite://",
               DATABASE_URL="sqlite+aiosqlite:///:memory:")
    subprocess.run(["docker", "image", "inspect", sys.argv[1], "--format", "MinIO {{.Id}}"],
                   env=env, check=True)
    with tempfile.TemporaryFile(dir=tmp) as private:
        result = subprocess.run(
            [sys.executable, "-B", "-c",
             "from tests.verify_connectors_upgrade import test_connector_upgrade; test_connector_upgrade()"],
            env=env, stdout=private, stderr=subprocess.STDOUT,
        )
    if result.returncode:
        raise SystemExit("FAIL ai-cloud 047 compatibility rehearsal")
PY
echo 'PASS 046 populated seed -> 047 compatibility (DB copy) -> 047 feature -> 047 compatibility -> 047 feature'
echo 'PASS UUID, password field, LDAP/UniGate/OIDC and personal OAuth binding reference, chat, workspace, storage prefix and MinIO object retained'
echo 'PASS existing logins retained, logged-out tokens still rejected, M4 route present, connector route on feature builds only'
echo 'PASS old read/write policies, undelivered event counts, stream heads, synthetic unknown operation and original receipt retained'
echo 'PASS withdrawn search scope generation 2 retained, logout on rollback revoked the synthetic connector grant and queued event 1, still revoked on re-upgrade'
echo 'Scope: ai-cloud backend, synthetic seed and local PostgreSQL/MinIO only. No delivery, other product upgrade, image downgrade or production cutover.'
