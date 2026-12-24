#!/usr/bin/env bash
# Real peers, private PostgreSQL sockets and disposable Docker resources.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
root=$PWD
mode=${1:-all}
case "$mode" in central|direct|all) ;; *) echo "MODE must be central, direct or all" >&2; exit 2;; esac
host=${DOCKER_HOST:-$(docker context inspect --format '{{(index .Endpoints "docker").Host}}')}
[[ "$host" == unix:///* ]] || { echo "Local Docker required"; exit 2; }
pg=${PG_BINDIR:-$(dirname "$(command -v pg_ctl)")}
for bin in postgres initdb createdb pg_ctl; do test -x "$pg/$bin"; done
py="$root/ai-cloud/backend/.venv/bin/python"
test -x "$py"
test ! -e ai-cloud/backend/.env
test ! -e ai-cloud/frontend/.env
work=$(mktemp -d /tmp/oiam-m4.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
export GOPROXY=off GOWORK=off GOTOOLCHAIN=local
(cd oiam; shasum -a 256 -c contracts/m4.sha256; python3 -IB scripts/m3_joint/matrix.py)
for f in m4.json m4-direct.json; do
  cmp "oiam/contracts/$f" "yaji/backend/internal/platform/testdata/m4/$f"
  cmp "oiam/contracts/$f" "ai-cloud/backend/tests/fixtures/$f"
done
for image in user-env:latest minio/minio:RELEASE.2025-09-07T16-13-09Z; do
  env -i PATH="$PATH" HOME="$work" DOCKER_HOST="$host" docker image inspect "$image" --format "$image {{.Id}}"
done
"$pg/postgres" --version
go version
node --version
for repo in oiam ai-cloud yaji; do
  (cd "$repo"
   echo "$repo $(git rev-parse HEAD) changes=$(git status --porcelain -uall | wc -l | tr -d ' ')"
   git ls-files -co --exclude-standard -z | python3 -IB -c '
import hashlib,os,sys
h=hashlib.sha256()
for p in sorted(sys.stdin.buffer.read().split(b"\0")):
    if not p or not os.path.isfile(p) or p.startswith(b"docs/") or os.path.basename(p).startswith(b".env"): continue
    with open(p,"rb") as f: h.update(p+b"\0"+hashlib.sha256(f.read()).digest())
print("source (excluding docs/ and .env*)",h.hexdigest())')
done
mkdir "$work/bin"
(cd yaji/backend; go build -mod=vendor -o "$work/bin/" ./cmd/yajid ./cmd/yaji-admin)
if [[ $mode != direct ]]; then
  (cd oiam; go build -mod=readonly -o "$work/bin/" ./cmd/oiamd ./cmd/oiam-admin)
fi
(cd "$work/bin"; shasum -a 256 *)
if ! "$py" -B -c 'import claude_agent_sdk' 2>/dev/null; then
  uv pip install --offline --python "$py" --target "$work/lib" -r ai-cloud/agent/requirements.txt >"$work/deps" 2>&1 || { echo 'Missing cached Agent dependencies'; exit 2; }
fi
cd ai-cloud/backend
env -i PATH="$pg:$PATH" HOME="$work" TMPDIR="$work" DOCKER_HOST="$host" \
  M4_BIN_DIR="$work/bin" M4_MODE="$mode" AGENT_TEST_LIB="$work/lib" \
  DATABASE_URL_SYNC=sqlite:// DATABASE_URL=sqlite+aiosqlite:///:memory: \
  "$py" -B "$root/oiam/scripts/m4_joint/runner.py"
