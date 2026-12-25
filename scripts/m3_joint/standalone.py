"""Run one sibling at a time, with no external identity or connector settings."""

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TESTS = """auth login_sessions ldap_auth unigate_auth unigate_oidc unigate_router
identity_service workspace chat_router_endpoints file mcp_oauth""".split()


def cloud(work, env):
    source = ROOT / "ai-cloud/backend"
    python = source / ".venv/bin/python"
    if not python.exists():
        print("BLOCKED cloud: need ai-cloud/backend/.venv")
        return 2
    for tree in ("app", "tests"):
        shutil.copytree(
            source / tree,
            work / tree,
            ignore=lambda path, names: [
                n
                for n in names
                if n == "__pycache__"
                or n.startswith(".")
                or not (n.endswith(".py") or (Path(path) / n).is_dir())
            ],
        )
    shutil.copy(source / "pyproject.toml", work)
    (work / "static").mkdir()
    env.update(
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        DATABASE_URL_SYNC="sqlite://",
        DOCKER_HOST="unix://" + str(work / "absent.sock"),
        JWT_SECRET=secrets.token_hex(32),
        PYTHONPATH=str(work),
        PYTHONDONTWRITEBYTECODE="1",
        NO_PROXY="*",
    )
    shutil.copy(HERE / "cloud_checks.py", work)
    status = subprocess.run(
        [python, "-B", "cloud_checks.py", *[f"tests/test_{name}.py" for name in TESTS]],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=300,
    )
    # Only the dedicated reporter's counts may leave the temporary directory.
    reported = False
    for line in status.stdout.splitlines():
        if (
            line.startswith(b"COUNTS ")
            and len(line.split()) == 5
            and all(n.isdigit() for n in line.split()[1:])
        ):
            reported = True
            print("cloud passed/failed/skipped/blocked-network", *map(int, line.split()[1:]))
    return status.returncode if reported else 1


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="product-check-") as tmp:
        isolated = dict(PATH=os.environ["PATH"], HOME=tmp, TMPDIR=tmp, LC_ALL="C")
        if sys.argv[1:] != ["cloud"]:
            raise SystemExit("Usage: standalone.py cloud")
        sys.exit(cloud(Path(tmp), isolated))
