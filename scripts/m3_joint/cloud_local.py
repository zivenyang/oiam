"""Isolated ai-cloud source startup. Run with python3 -IB cloud_local.py."""

import asyncio
import contextlib
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess as sp
import tempfile
import time
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[2] / "ai-cloud/backend"
STAGE = "prerequisites"


def docker(*args, env=None):
    return sp.check_output(
        ["docker", *args], env=env, timeout=30, stderr=sp.DEVNULL, text=True
    ).strip()


def service(name, port, image, mount, **env):
    docker(
        "run",
        "-d",
        "--pull=never",
        "--label",
        "m35-cloud=" + name,
        "--name",
        name,
        "--tmpfs",
        mount,
        "-p",
        f"127.0.0.1::{port}",
        *(a for key in env for a in ("-e", key)),
        image,
        env={**os.environ, **env},
    )
    addr = docker("port", name, str(port))
    assert addr.startswith("127.0.0.1:") and addr.split(":")[1].isdigit()
    return addr


def run(work, stack):
    global STAGE
    host = os.environ.get("DOCKER_HOST") or docker(
        "context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}'
    )
    if not host.startswith("unix:///"):
        raise RuntimeError()
    label = "m35-cloud-" + secrets.token_hex(9)

    def cleanup():
        for tag in (
            "m35-cloud=" + label + "-pg",
            "m35-cloud=" + label + "-s3",
            "oiam-m3-workspace=" + label,
        ):
            for cid in docker("ps", "-aq", "--filter", "label=" + tag).splitlines():
                docker("rm", "-fv", cid)

    stack.callback(cleanup)
    STAGE = "private database and storage"
    password, access, secret = (secrets.token_hex(20) for _ in range(3))
    pg = service(
        label + "-pg",
        5432,
        "postgres:16-alpine",
        "/var/lib/postgresql/data:rw,size=512m",
        POSTGRES_USER="test",
        POSTGRES_PASSWORD=password,
        POSTGRES_DB="cloud",
    )
    s3 = service(
        label + "-s3",
        9000,
        "rustfs/rustfs:1.0.7",
        "/data:rw,mode=1777,size=256m",
        RUSTFS_ACCESS_KEY=access,
        RUSTFS_SECRET_KEY=secret,
        RUSTFS_CONSOLE_ENABLE="false",
        RUSTFS_VOLUMES="/data",
    )
    for _ in range(100):
        try:
            docker(
                "exec", label + "-pg", "pg_isready", "-h", "127.0.0.1", "-U", "test", "-d", "cloud"
            )
            sp.run(
                [
                    "curl",
                    "--noproxy",
                    "*",
                    "--max-time",
                    "2",
                    "-fs",
                    "-o",
                    "/dev/null",
                    f"http://{s3}/health",
                ],
                check=True,
            )
            break
        except sp.CalledProcessError:
            time.sleep(0.25)
    else:
        raise TimeoutError()
    STAGE = "source snapshot"
    for tree in ("app", "alembic"):
        shutil.copytree(
            SOURCE / tree, work / tree, ignore=shutil.ignore_patterns(".*", "__pycache__")
        )
    for file in ("alembic.ini", "pyproject.toml"):
        shutil.copy(SOURCE / file, work)
    (work / "static").mkdir()
    for file in ("cloud_local.py", "files.py"):
        shutil.copy(HERE / file, work)
    env = dict(
        PATH=os.environ["PATH"],
        HOME=str(work),
        TMPDIR=str(work),
        LC_ALL="C",
        PYTHONPATH=str(work),
        PYTHONDONTWRITEBYTECODE="1",
        NO_PROXY="*",
        DATABASE_URL=f"postgresql+asyncpg://test:{password}@{pg}/cloud",
        DATABASE_URL_SYNC=f"postgresql://test:{password}@{pg}/cloud",
        JWT_SECRET=secrets.token_hex(32),
        ADMIN_PASSWORD=secrets.token_hex(20) + "AB3!",
        LOG_LEVEL="WARNING",
        LOG_ACCESS_LOG="false",
        MINIO_ENDPOINT=s3,
        MINIO_ACCESS_KEY=access,
        MINIO_SECRET_KEY=secret,
        DOCKER_HOST="unix://" + str(work / "unset.sock"),
        SINGLE_WORKER_LOCK_PATH=str(work / "local.lock"),
        M3_TEST_DOCKER=host,
        M3_RUN_LABEL=label,
        AUTOMATION_WORKER_ENABLED="false",
        MCP_OAUTH_REFRESH_WORKER_ENABLED="false",
    )
    python = SOURCE / ".venv/bin/python"
    STAGE = "migration"
    sp.run(
        [python, "-B", "-m", "alembic", "upgrade", "head"],
        env=env,
        cwd=work,
        timeout=90,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
        check=True,
    )
    STAGE = "live service"
    out = sp.run(
        [python, "-B", "cloud_local.py"],
        cwd=work,
        env=env,
        timeout=110,
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
        text=True,
        errors="replace",
    )
    for line in out.stdout.splitlines():
        if line.startswith(("CLOUD35 | ", "M3 | PASS isolated user-env file ")):
            print(line, flush=True)
    assert out.returncode == 0 and "CLOUD35 | PASS shutdown" in out.stdout


def note(label):
    print("\nCLOUD35 | " + label, flush=True)


async def live():
    global STAGE
    STAGE = "imports"
    import asyncpg
    import httpx
    import uvicorn
    from app.main import app, settings
    from app.database import async_session_factory
    from app.minio_client import get_minio_client
    import files

    assert not any(
        (
            settings.yaji_direct,
            settings.oiam_bridge_enabled,
            settings.enterprise_oidc,
            settings.yaji_base_url,
            settings.yaji_web_sso_enabled,
            settings.oidc_provider_enabled,
        )
    )
    STAGE = "Uvicorn startup"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(
            uvicorn.Config(
                app, log_config=None, access_log=False, lifespan="on", proxy_headers=False
            )
        )
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(25):
                while not server.started and not task.done():
                    await asyncio.sleep(0.05)
            assert server.started
            db = await asyncpg.connect(settings.database_url_sync)
            async with (
                contextlib.AsyncExitStack() as cleanup,
                httpx.AsyncClient(
                    base_url="http://127.0.0.1:" + str(sock.getsockname()[1]),
                    trust_env=False,
                    timeout=20,
                ) as client,
            ):
                cleanup.push_async_callback(db.close)
                assert await db.fetchval("select version_num from alembic_version") == "047"
                assert await db.fetchval("select count(*) from alembic_version") == 1
                assert not await db.fetchval(
                    "select exists(select from yaji_write_decisions) or exists(select from connectors)"
                    " or exists(select from connector_grants)"
                )
                assert get_minio_client().bucket_exists(settings.minio_bucket)
                assert (await client.get("/api/v1/auth/oiam/config")).json() == dict(
                    issuer="", yaji_origin=""
                )
                note(
                    "PASS FastAPI/Uvicorn lifespan, PostgreSQL 16 revision 047, RustFS bucket, no identity or market configuration"
                )
                STAGE = "register and login"
                name = "fileslocal"
                info = dict(username=name, password=secrets.token_hex(12) + "Aa1!")
                reg = await client.post(
                    "/api/v1/auth/register", json=dict(**info, email=name + "@example.com")
                )
                assert reg.status_code == 201
                login = await client.post(
                    "/api/v1/auth/login", json=dict(**info, auth_type="local")
                )
                assert login.status_code == 200
                token = login.json()["access_token"]
                headers = {"Authorization": "Bearer " + token}
                me = await client.get("/api/v1/auth/me", headers=headers)
                assert me.status_code == 200 and me.json()["username"] == name
                uid = UUID(me.json()["id"])
                note("PASS register 201, password login 200, member profile 200")
                STAGE = "chat"
                created = await client.post(
                    "/api/chat/sessions",
                    json=dict(workspace_id="park", title="local"),
                    headers=headers,
                )
                assert created.status_code == 201
                sid = created.json()["id"]
                assert (
                    await client.get("/api/chat/sessions/" + sid, headers=headers)
                ).status_code == 200
                assert (
                    await client.get("/api/chat/sessions?workspace_id=park", headers=headers)
                ).status_code == 200
                assert (
                    await db.fetchval(
                        "select count(*) from chat_sessions where user_id=$1 and id=$2",
                        uid,
                        UUID(sid),
                    )
                    == 1
                )
                note("PASS create/list/read chat with one matching persisted session")
                STAGE = "file API"
                await files.verify(
                    SimpleNamespace(
                        client=client, people={name}, cloud_db=db, factory=async_session_factory
                    ),
                    token,
                    uid,
                )
                STAGE = "logout"
                assert (
                    await client.post("/api/v1/auth/logout", headers=headers)
                ).status_code == 200
                assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 401
                note("PASS logout and invalidated session 401")
        finally:
            server.should_exit = True
            await task
    note("PASS shutdown")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit(1)
    os.umask(0o077)

    def interrupt(*_):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, interrupt)
    try:
        if HERE == Path.cwd() and HERE.name.startswith("cloud-standalone-"):
            asyncio.run(live())
        else:
            with (
                tempfile.TemporaryDirectory(prefix="cloud-standalone-") as temp,
                contextlib.ExitStack() as stack,
            ):
                run(Path(temp), stack)
    except Exception as exc:
        tb = exc.__traceback__
        lines = []
        while tb:
            if Path(tb.tb_frame.f_code.co_filename).name in ("cloud_local.py", "files.py"):
                lines.append(str(tb.tb_lineno))
            tb = tb.tb_next
        note(f"FAIL {STAGE} {type(exc).__name__} lines {','.join(lines)}")
        raise SystemExit(1) from None
