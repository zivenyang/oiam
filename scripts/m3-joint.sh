#!/usr/bin/env bash
# Real sibling working trees, disposable services. Do not copy .env or external DSNs.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$root"
py=$root/ai-cloud/backend/.venv/bin/python
[[ -x "$py" && -x ai-cloud/frontend/node_modules/.bin/vite && -x yaji/web/node_modules/.bin/vite ]]
case "$(docker context inspect --format '{{(index .Endpoints "docker").Host}}')" in unix://*) ;; *) exit 2;; esac
case "${DOCKER_HOST:-}" in ''|unix://*) ;; *) exit 2;; esac
for image in postgres:16-alpine rustfs/rustfs:1.0.7 user-env:latest; do
  printf '%s ' "$image"
  docker image inspect "$image" --format '{{.Id}}'
done
python3 -B oiam/scripts/m3_joint/matrix.py
cmp oiam/contracts/m3.json yaji/backend/internal/api/testdata/oiam-m3.json
for d in oiam ai-cloud yaji;do
  printf '%s ' "$d";git -C "$d" log -1 --format=%H
  (cd "$d"; git ls-files -co --exclude-standard -z | python3 -c '
import hashlib,os,sys
h=hashlib.sha256()
for p in sorted(sys.stdin.buffer.read().split(b"\0")):
    if not p or not os.path.isfile(p) or p.startswith(b"docs/") or os.path.basename(p).startswith(b".env"): continue
    with open(p,"rb") as f: h.update(p+b"\0"+hashlib.sha256(f.read()).digest())
print("source (excluding docs/ and .env*)",h.hexdigest())')
done
shasum -a 256 oiam/contracts/README.md oiam/contracts/m3.json
work=$(mktemp -d /tmp/oiam-check.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
export GOPROXY=off
(cd oiam && go build -mod=readonly -o "$work/" ./cmd/oiamd ./cmd/oiam-admin)
(cd yaji/backend && go build -mod=vendor -o "$work/yajid" ./cmd/yajid)
stage=$work/ai-cloud/backend
mkdir -p "$stage/static" "$work/ai-cloud/agent" "$work/oiam/scripts"
cp oiam/scripts/m2-certs.sh "$work/oiam/scripts/"
cp ai-cloud/backend/{pyproject.toml,alembic.ini} "$stage"
rsync -r --include='*/' --include='*.py' --exclude='*' ai-cloud/backend/{app,tests,alembic} "$stage/"
rsync -r --exclude='.venv' --exclude='node_modules' --include='*/' --include='*.py' --exclude='*' ai-cloud/agent/ "$work/ai-cloud/agent/"
for tree in ai-cloud/frontend yaji/web;do
  dest=$work/$tree
  mkdir -p "$dest"
  git -C "$tree" ls-files -z --cached --others --exclude-standard -- . ':!.env*' | rsync -r --from0 --files-from=- --exclude='.env*' "$tree/" "$dest/"
  # Vite writes temporary files inside node_modules. Keep sibling checkouts read-only.
  if [[ $(uname) == Darwin ]]; then
    cp -cR "$root/$tree/node_modules" "$dest/node_modules"
  else
    cp -R "$root/$tree/node_modules" "$dest/node_modules"
  fi
  (cd "$dest"; env -i PATH="$PATH" HOME="$work" TMPDIR="$work" node_modules/.bin/vite build --outDir "$work/${tree##*/}-dist") >"$work/build.log" 2>&1 || { echo "FAIL build $tree"; exit 1; }
done
cp oiam/scripts/m3_joint/live.py "$stage/tests/m3_live.py"
"$py" -B oiam/scripts/m3_joint/launch.py "$work"
