#!/usr/bin/env bash
# Two real RPs, one synthetic enterprise OP, two fresh Unix-socket databases.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
work=$(mktemp -d /tmp/enterprise35.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
bin=${1:-}
if [[ -z "$bin" ]]; then
  bin=$work/build
  mkdir "$bin"
  "$here/build35.sh" "$bin"
fi
[[ "$bin" = /* && -x "$bin/yajid" && -f "$bin/web-dist/index.html" && -f "$bin/frontend-dist/index.html" ]]
(cd "$root/yaji/backend" && GOWORK=off GOPROXY=off go build -mod=vendor -o "$work/yaji-admin" ./cmd/yaji-admin)
# Don't write tests or bytecode into the original trees or the shared build.
cp -R "$bin/ai-cloud/backend" "$work/backend"
ln -s "$bin/ai-cloud/agent" "$work/agent"
cp "$here"/enterprise35.{py,cjs} "$work/backend/tests/"
cd "$work/backend"
pg=${PG_BINDIR:-/opt/homebrew/opt/postgresql@14/bin}
if [[ ! -x "$pg/postgres" ]]; then pg=$(dirname "$(command -v postgres)"); fi
[[ -x "$pg/postgres" && ! -e .env && -f tests/fixtures/m3.5.json ]]
env -i PATH="$pg:$PATH" HOME="$work" TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1 \
  M3_BIN_DIR="$bin" AGENT_TEST_LIB="${AGENT_TEST_LIB:-}" NO_PROXY='*' DOCKER_HOST="unix://$work/no-docker.sock" \
  DATABASE_URL=sqlite+aiosqlite:///:memory: DATABASE_URL_SYNC=sqlite:// \
  "$root/ai-cloud/backend/.venv/bin/python" -B -c '
import os, secrets, sys, pytest
os.environ["JWT_SECRET"] = secrets.token_hex(32)
sys.path.extend(filter(None, os.environ["AGENT_TEST_LIB"].split(os.pathsep)))
sys.exit(pytest.main(["-q", "-s", "-p", "no:cacheprovider", "--tb=no", "--disable-warnings", "--show-capture=no", "tests/enterprise35.py"]))
' 2>&1 | awk '/^ENTERPRISE35 /{ print; fflush() }'
