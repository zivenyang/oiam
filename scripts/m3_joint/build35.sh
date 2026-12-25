#!/usr/bin/env bash
# Caller owns the empty, private work directory. No sibling build products or .env are loaded.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
root=$PWD
work=$1
[[ "$work" = /* && -d "$work" && -z "$(ls -A "$work")" ]]
export GOPROXY=off GOWORK=off
(cd yaji/backend && go build -mod=vendor -o "$work/yajid" ./cmd/yajid)
stage=$work/ai-cloud/backend
mkdir -p "$stage/static" "$work/ai-cloud/agent"
cp ai-cloud/backend/{pyproject.toml,alembic.ini} "$stage"
rsync -r --include='*/' --include='*.py' --include='m3.5.json' --exclude='*' ai-cloud/backend/{app,tests,alembic} "$stage/"
rsync -r --exclude='.venv' --exclude='node_modules' --include='*/' --include='*.py' --exclude='*' ai-cloud/agent/ "$work/ai-cloud/agent/"
for tree in ai-cloud/frontend yaji/web;do
  dest=$work/$tree
  mkdir -p "$dest"
  git -C "$tree" ls-files -z --cached --others --exclude-standard -- . ':!.env*' | rsync -r --from0 --files-from=- --exclude='.env*' "$tree/" "$dest/"
  if [[ $(uname) == Darwin ]]; then
    cp -cR "$root/$tree/node_modules" "$dest/node_modules"
  else
    cp -R "$root/$tree/node_modules" "$dest/node_modules"
  fi
  (cd "$dest"; env -i PATH="$PATH" HOME="$work" TMPDIR="$work" node_modules/.bin/vite build --outDir "$work/$(basename "$tree")-dist") >"$work/build.log" 2>&1 || { echo "FAIL build $tree" >&2; exit 1; }
done
