#!/usr/bin/env bash
# Two products, no platform daemon, certificates, issuer DB or .env.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
work=$(mktemp -d /tmp/oiam-check.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
suite=$PWD/oiam/scripts/m3_joint
py=$PWD/ai-cloud/backend/.venv/bin/python
case "$(docker context inspect --format '{{(index .Endpoints "docker").Host}}')" in unix:///*) ;; *) exit 2;; esac
case "${DOCKER_HOST:-}" in ''|unix:///*) ;; *) exit 2;; esac
cmp oiam/contracts/m3.5.json ai-cloud/backend/tests/fixtures/m3.5.json
cmp oiam/contracts/m3.5.json yaji/backend/internal/api/testdata/oiam-m3.5.json
"$suite/build35.sh" "$work"
if ! "$py" -B -c 'import claude_agent_sdk' 2>/dev/null; then
  uv pip install --offline --python "$py" --target "$work/agent-lib" -r ai-cloud/agent/requirements.txt >"$work/deps.log" 2>&1 || { echo 'FAIL offline Agent dependencies'; exit 1; }
fi
cp "$suite/direct35_live.py" "$work/ai-cloud/backend/tests/"
"$py" -B "$suite/launch.py" "$work" direct
