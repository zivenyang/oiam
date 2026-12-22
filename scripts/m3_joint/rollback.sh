#!/usr/bin/env bash
# Rehearse the ai-cloud schema/data path with the *current* M3 source, not its M2 HEAD.
# Requires sibling ai-cloud/backend/.venv, local release history and PostgreSQL server tools.
set -euo pipefail
cloud=$(cd "$(dirname "$0")/../../../ai-cloud" && pwd -P)
pg=${PG_BINDIR:-$(dirname "$(command -v pg_ctl)")}
if [[ ! -x "$pg/postgres" && -z ${PG_BINDIR:-} && -x /opt/homebrew/opt/postgresql@14/bin/postgres ]]; then
    pg=/opt/homebrew/opt/postgresql@14/bin
fi
[[ -x "$pg/postgres" && -x "$cloud/backend/.venv/bin/python" ]] || {
    echo 'Requires PG_BINDIR with PostgreSQL server tools and ai-cloud/backend/.venv' >&2
    exit 1
}
# Do not inherit application configuration, PGHOSTADDR, PGSERVICE, or a developer .env.
exec env -i PATH="$pg:$PATH" LC_ALL=C bash -s -- "$cloud" <<'REHEARSAL'
set -euo pipefail
umask 077
cloud=$1
venv=$cloud/backend/.venv/bin
work=$(mktemp -d /tmp/oiam-m3-rollback.XXXXXXXX)
cleanup() {
    if [[ -f "$work/db/postmaster.pid" ]]; then
        pg_ctl -D "$work/db" -m fast -w stop >/dev/null || return 1
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
export HOME="$work" TMPDIR="$work" TEST_ROOT="$work" PYTHONDONTWRITEBYTECODE=1
cd "$work"
# Reuse the official rollback assertions and synthetic data, including the concurrent logout.
# The upstream shell driver only accepts Git revisions, which omit uncommitted M3 files.
"$venv/python" - "$cloud/backend/scripts/verify_oiam_rollback.sh" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text()
marker = "<<'PY'"
fixture = source.split(marker + '\n', 1)[1].split('\nPY\n', 1)[0]
assert "data['legacy']" in fixture and "data.setdefault('events'" in fixture
Path('fixture.py').write_text(fixture + '\n')
PY
for ref in 3310f2a2 36ec7f96 ce95732d 6f4c2879; do
    mkdir "$ref"
    git -C "$cloud" archive "$ref" backend/app backend/alembic backend/alembic.ini | tar -xf - -C "$ref"
done
mkdir -p M3/backend
cp "$cloud/backend/alembic.ini" M3/backend/
rsync -r --exclude='__pycache__' --include='*/' --include='*.py' --exclude='*' \
    "$cloud/backend/app" "$cloud/backend/alembic" M3/backend/
diff -qr -x .gitkeep ce95732d/backend/alembic/versions M3/backend/alembic/versions
postgres --version
initdb -D "$work/db" -U rehearsal --auth-local=trust --auth-host=reject --encoding=UTF8 --locale=C >/dev/null
pg_ctl -D "$work/db" -l "$work/postgres.log" -o "-k $work -h ''" -w start >/dev/null
export DATABASE_URL_SYNC="postgresql://rehearsal@/postgres?host=$work"
export DATABASE_URL="postgresql+asyncpg://rehearsal@/postgres?host=$work"
JWT_SECRET=$("$venv/python" -c 'import secrets;print(secrets.token_urlsafe(32))')
export JWT_SECRET AUTH_SESSION_TRACKING=true OIAM_BRIDGE_ENABLED=false YAJI_WEB_SSO_ENABLED=false
export OIAM_ISSUER=https://issuer.test PYTHONPATH=.
check_stage() {
    local stage=$1 ref=$2 head=$3
    cd "$work/$ref/backend"
    [[ ! -e .env ]]
    [[ $("$venv/alembic" heads) == "$head (head)" ]]
    "$venv/alembic" upgrade head
    [[ $(psql -XAt -v ON_ERROR_STOP=1 "$DATABASE_URL_SYNC" -c 'select version_num from alembic_version') == "$head" ]]
    "$venv/python" "$work/fixture.py" "$stage"
    if [[ $stage == rollback || $stage == reapply ]]; then
        # A fresh login during compatibility rollback must also survive re-upgrade.
        "$venv/python" - "$stage" <<'PY'
import asyncio, json, os, sys
from pathlib import Path
from app.auth.sessions import issue_login, token_user
from app.database import async_session_factory
from app.config import get_settings

async def test():
    root = Path(os.environ['TEST_ROOT'])
    data = json.loads((root / 'data.json').read_text())
    async with async_session_factory() as session:
        if sys.argv[1] == 'rollback':
            user = await token_user(session, data['legacy'])
            (root / 'compat').write_text(await issue_login(session, user, 'ldap'))
        else:
            assert get_settings().yaji_mcp_mode == 'oauth'
        still_valid = await token_user(session, (root / 'compat').read_text())
        assert str(still_valid.id) == data['old']
asyncio.run(test())
PY
    fi
    echo "PASS ai-cloud $stage $ref $head"
}
exec 3>&2
trap 'echo "FAIL rollback at ${stage:-setup} (details suppressed)" >&3' ERR
set -E
{
    check_stage old         3310f2a2 033
    check_stage base        36ec7f96 043
    check_stage C           ce95732d 044
    check_stage M2          6f4c2879 044
    check_stage I           M3       044
    check_stage rollback-M2 6f4c2879 044
    check_stage rollback    ce95732d 044
    check_stage reapply     M3       044
} 2>"$work/stages.log"
echo 'PASS data preserved, two undelivered event IDs stable, revoked logins refused, compatibility login retained'
REHEARSAL
