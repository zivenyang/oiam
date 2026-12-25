#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
root=$PWD
mode=${1:-all}
case "$mode" in direct|central|all) ;; *) exit 2;; esac
pg=${PG_BINDIR:-$(dirname "$(command -v pg_ctl)")}
py="$root/ai-cloud/backend/.venv/bin/python"
test ! -f ai-cloud/backend/.env
if [[ ! -x "$pg/postgres" && -z "${PG_BINDIR:-}" ]]; then pg=/opt/homebrew/opt/postgresql@14/bin; fi
test -x "$pg/postgres" || { echo 'Full PostgreSQL server tools required; set PG_BINDIR' >&2; exit 2; }
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local
work=$(mktemp -d /tmp/oiam-m5.XXXXXXXX)
trap 'python3 -IB -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$work"' EXIT
mkdir "$work/bin"
(cd yaji/backend && go build -mod=vendor -o "$work/bin/" ./cmd/yajid ./cmd/yaji-admin)
if [[ "$mode" != direct ]]; then
  (cd oiam && go build -mod=readonly -o "$work/bin/" ./cmd/oiamd ./cmd/oiam-admin)
fi
uv pip install --quiet --offline --python "$py" --target "$work/lib" -r ai-cloud/agent/requirements.txt 'PyJWT>=2.10,<3'
cd ai-cloud/backend
env -i PATH="$pg:$PATH" HOME="$work" TMPDIR="$work" M3_BIN_DIR="$work/bin" AGENT_TEST_LIB="$work/lib" M5_MODE="$mode" DATABASE_URL=sqlite+aiosqlite:///:memory: DATABASE_URL_SYNC=sqlite:// "$py" -B "$root/oiam/scripts/m5_joint/runner.py"
