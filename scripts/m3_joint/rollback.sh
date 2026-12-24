#!/usr/bin/env bash
# Preserve the historical 044 rollback, then verify 045 with its audited compatibility export.
# Requires sibling ai-cloud/backend/.venv, local release history and PostgreSQL server tools.
set -euo pipefail
cloud=$(cd "$(dirname "$0")/../../../ai-cloud" && pwd -P)
# Unknown application heads need their own reviewed compatibility release.
python3 -B - "$cloud" "$(dirname "$0")" <<'MATRIX'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from matrix import check_cloud
check_cloud(Path(sys.argv[1]).parent)
MATRIX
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
# Build the historical 044 and current 045 applications separately.
"$venv/python" - "$cloud/backend/scripts/verify_oiam_rollback.sh" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text()
marker = "<<'PY'"
fixture = source.split(marker + '\n', 1)[1].split('\nPY\n', 1)[0]
assert "data['legacy']" in fixture and "data.setdefault('events'" in fixture
Path('fixture.py').write_text(fixture + '\n')
PY
for ref in 3310f2a2 36ec7f96 ce95732d 6f4c2879 5a417f33; do
    mkdir "$ref"
    git -C "$cloud" archive "$ref" backend/app backend/alembic backend/alembic.ini | tar -xf - -C "$ref"
done
# The initial 045 commit alone mishandles pending events without an issuer.
bash "$cloud/scripts/export-identity-compat.sh" "$work/compat045"
[[ $(shasum -a 256 compat045/backend/app/oiam/outbox.py | cut -d' ' -f1) == b998c8abee53ec9f220b6daef50217c2db5ed07c8607e0e2ffeebeee7c3c3d02 ]]
mkdir -p current/backend
cp "$cloud/backend/alembic.ini" current/backend/
rsync -r --exclude='__pycache__' --include='*/' --include='*.py' --exclude='*' \
    "$cloud/backend/app" "$cloud/backend/alembic" current/backend/
diff -qr -x .gitkeep ce95732d/backend/alembic/versions 5a417f33/backend/alembic/versions
diff -qr -x .gitkeep compat045/backend/alembic/versions current/backend/alembic/versions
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
    if [[ $stage == rollback || $stage == reapply || $head == 045 ]]; then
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
        if sys.argv[1] == 'rollback045':
            (root / 'compat045-login').write_text(await issue_login(session, still_valid, 'ldap'))
        if sys.argv[1] in ('rollback045', 'reapply045'):
            active = await token_user(session, (root / 'compat045-login').read_text())
            assert str(active.id) == data['old']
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
    check_stage I           5a417f33 044
    check_stage rollback-M2 6f4c2879 044
    check_stage rollback    ce95732d 044
    check_stage reapply     5a417f33 044
    check_stage C045        compat045 045
    check_stage M3.5        current   045
    check_stage rollback045 compat045 045
    check_stage reapply045  current   045
    echo 'PASS data preserved, two undelivered event IDs stable, revoked logins refused, compatibility login retained'

    # Dedicated DB for the official dual-outbox fixture. Keep the original 044 data checks intact.
    cd "$work"
    "$venv/python" - "$cloud/backend/tests/verify_independent_upgrade.py" <<'PY'
import ast, sys
from pathlib import Path
source = ast.parse(Path(sys.argv[1]).read_text())
value, = (n.value for n in source.body if isinstance(n, ast.Assign) and
          isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'PROBE')
probe = ast.literal_eval(value)
assert 'send.assert_not_awaited()' in probe and 'DirectEvent' in probe
Path('probe.py').write_text(probe)
PY
    createdb -U rehearsal -h "$work" dual
    export DATABASE_URL_SYNC="postgresql://rehearsal@/dual?host=$work"
    export DATABASE_URL="postgresql+asyncpg://rehearsal@/dual?host=$work"
    unset OIAM_ISSUER
    stage=dual
    for pair in 0:5a417f33 1:compat045 2:current 3:compat045 4:current; do
        cd "$work/${pair#*:}/backend"
        "$venv/alembic" upgrade head
        STEP=${pair%:*} "$venv/python" "$work/probe.py"
    done
    echo 'PASS 044 -> 045 compatibility -> current -> compatibility -> current: both outboxes, no delivery for empty issuer (mock transport)'
} 2>"$work/stages.log"
REHEARSAL
