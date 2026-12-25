#!/bin/sh
set -eu
unset OIAM_M5
python_bin=${OIAM_M5_PYTHON:-$(uv run --offline --with "PyJWT>=2.10,<3" --with cryptography python -c 'import sys;print(sys.executable)')}
export OIAM_M5_PYTHON="$python_bin" OIAM_TEST_M5=1
"$python_bin" -B scripts/m5_peers.py
./scripts/integration.sh -v -run '^TestM5' ./internal/db ./internal/platform ./cmd/oiamd
