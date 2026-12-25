#!/usr/bin/env bash
# No service discovery or automatic fallback. Product runs use disposable copies.
set -euo pipefail
umask 077
script=$(cd "$(dirname "$0")" && pwd -P)/m3.5.sh
cd "$(dirname "$script")/.."
if [[ $# == 3 && "$2" == --driver ]]; then
  exec python3 -IB scripts/m3_joint/evidence.py "$1" "$3"
fi
if [[ $# -gt 1 ]]; then echo "Unexpected arguments" >&2; exit 1; fi

case "${1:-local}" in
  all)
    result=0
    for scenario in cloud yaji direct enterprise central; do
      echo "BEGIN $scenario"
      status=0
      "$script" "$scenario" || status=$?
      if [[ "$status" == 2 ]]; then
        if [[ "$result" == 0 ]]; then result=2; fi
      elif [[ "$status" != 0 ]]; then
        result=1
      fi
    done
    if [[ "$result" == 0 ]]; then echo "PASS M3.5 product scenarios 5/5"; fi
    exit "$result" ;;
  central)
    # make also uses 2 for errors. Reserve it here for missing counterparts.
    make m3-joint || exit 1
    echo 'PASS central: browser, WebSocket, DB, failure recovery and rollback'
    exit 0 ;;
  cloud)
    python3 -B scripts/m3_joint/standalone.py cloud
    python3 -IB scripts/m3_joint/cloud_local.py
    echo 'PASS cloud standalone'
    exit 0 ;;
  yaji)
    python3 -IB scripts/m3_joint/yaji_local.py
    exit 0 ;;
  local|direct|enterprise) ;;
  *) echo 'Usage: scripts/m3.5.sh [local|cloud|yaji|direct|enterprise|central|all]' >&2; exit 1 ;;
esac

# The synthetic peers use only the shared JSON and Go module cache. Never import
# daemon code, credentials, database settings, development config or sibling files.
scenario=${1:-local}
contract_go() {
  env -i PATH="$PATH" HOME="$HOME" GOPROXY=off GOWORK=off GOTOOLCHAIN=local \
    go test -mod=readonly -race -count=1 -run "$1" ./contracts
}
if [[ "$scenario" != enterprise ]]; then
  python3 -IB contracts/test_m35.py
  python3 -IB contracts/test_direct_state.py
  contract_go '^TestDirect'
  echo 'PASS synthetic direct peers only'
fi
if [[ "$scenario" != direct ]]; then
  contract_go '^TestEnterprise'
  echo 'PASS synthetic enterprise OP and RPs only'
fi
if [[ "$scenario" == local ]]; then exit 0; fi

# Synthetic checks alone never qualify a product scenario.
cmp contracts/m3.5.json ../ai-cloud/backend/tests/fixtures/m3.5.json
cmp contracts/m3.5.json ../yaji/backend/internal/api/testdata/oiam-m3.5.json
shasum -a 256 contracts/m3.5.md contracts/m3.5.json
if [[ "$scenario" == direct ]]; then
  ./scripts/m3_joint/direct35.sh || exit 1
else
  ./scripts/m3_joint/enterprise35.sh || exit 1
fi
echo "PASS $scenario product checks"
