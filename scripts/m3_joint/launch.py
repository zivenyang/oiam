"""Create only ephemeral Docker resources. Pass private fixture settings via the environment."""

import contextlib
import os
import secrets
import signal
import subprocess as sp
import sys
import time
from pathlib import Path

root = Path(__file__).resolve().parents[3]
work = Path(sys.argv[1]).resolve(strict=True)
assert work.parent == Path("/tmp").resolve() and work.name.startswith("oiam-check.")
direct = sys.argv[2:] == ["direct"]
assert direct or len(sys.argv) == 2
label = "oiam-joint-" + secrets.token_hex(8)


def docker(*args, env=None):
    return sp.check_output(["docker", *args], env=env, text=True, timeout=30).strip()


def cleanup_workspaces():
    # Covers interruption during the file container's short lifetime.
    for cid in docker("ps", "-aq", "--filter", "label=oiam-m3-workspace=" + label).splitlines():
        docker("rm", "-fv", cid)


def cleanup(name):
    containers = docker(
        "ps", "-aq", "--filter", "label=oiam-m3=" + label, "--filter", "name=^/" + name + "$"
    )
    if containers:
        docker("rm", "-fv", containers)


def instance(stack, suffix, image, port, mount, settings):
    name = label + "-" + suffix
    stack.callback(cleanup, name)
    opts = [arg for key in settings for arg in ("-e", key)]
    docker(
        "run",
        "-d",
        "--pull=never",
        "--name",
        name,
        "--label",
        "oiam-m3=" + label,
        "--tmpfs",
        mount,
        "-p",
        f"127.0.0.1::{port}",
        *opts,
        image,
        env={**os.environ, **settings},
    )
    mapping = docker("port", name, str(port))
    assert mapping.startswith("127.0.0.1:") and mapping.split(":")[1].isdigit()
    return mapping


def run():
    host = os.environ.get("DOCKER_HOST") or docker(
        "context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}'
    )
    assert host.startswith("unix:///")
    with contextlib.ExitStack() as stack:
        pw, access, secret = secrets.token_hex(24), secrets.token_hex(10), secrets.token_hex(24)
        pg = instance(
            stack,
            "pg",
            "postgres:16-alpine",
            5432,
            "/var/lib/postgresql/data:rw,size=512m",
            dict(POSTGRES_USER="test", POSTGRES_PASSWORD=pw, POSTGRES_DB="postgres"),
        )
        s3 = instance(
            stack,
            "s3",
            "rustfs/rustfs:1.0.7",
            9000,
            "/data:rw,mode=1777,size=256m",
            dict(
                RUSTFS_ACCESS_KEY=access,
                RUSTFS_SECRET_KEY=secret,
                RUSTFS_CONSOLE_ENABLE="false",
                RUSTFS_VOLUMES="/data",
            ),
        )
        for _ in range(90):
            if (
                sp.run(
                    [
                        "docker",
                        "exec",
                        label + "-pg",
                        "pg_isready",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "test",
                    ],
                    stdout=sp.DEVNULL,
                    stderr=sp.DEVNULL,
                ).returncode
                == 0
                and not sp.run(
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
                    ]
                ).returncode
            ):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("PG / RustFS readiness")
        databases = ("cloud", "rp") if direct else ("cloud", "issuer", "rp")
        for name in databases:
            docker("exec", label + "-pg", "createdb", "-U", "test", name)
        print(
            "READY", f"PostgreSQL 16 x {len(databases)} databases, RustFS 1.0.7, tmpfs", flush=True
        )
        env = dict(
            PATH=os.environ["PATH"],
            HOME=str(work),
            TMPDIR=str(work),
            NO_PROXY="*",
            LC_ALL="C",
            PYTHONDONTWRITEBYTECODE="1",
            JWT_SECRET=secrets.token_hex(32),
            PYTHONPATH=os.pathsep.join(
                [str(work / "ai-cloud/backend"), str(Path(__file__).parent)]
            ),
            DOCKER_HOST="unix://" + str(work / "no-docker.sock"),
            LOG_ACCESS_LOG="false",
            LOG_LEVEL="WARNING",
            M3_TEST_DOCKER=host,
            M3_RUN_LABEL=label,
            M3_BIN_DIR=str(work),
            M3_ROOT=str(root),
            M3_PG=f"postgresql://test:{pw}@{pg}",
            DATABASE_URL=f"postgresql+asyncpg://test:{pw}@{pg}/cloud",
            MINIO_ENDPOINT=s3,
            MINIO_ACCESS_KEY=access,
            MINIO_SECRET_KEY=secret,
            AUTOMATION_WORKER_ENABLED="false",
            MCP_OAUTH_REFRESH_WORKER_ENABLED="false",
        )
        if os.environ.get("OIAM_TEST_CHROME"):
            env["OIAM_TEST_CHROME"] = os.environ["OIAM_TEST_CHROME"]
        # Print only synthetic assertion labels. Even failed test diagnostics may contain credentials.
        command = [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-s",
            "--tb=no",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:logging",
            "--disable-warnings",
            "-q",
            "tests/direct35_live.py" if direct else "tests/m3_live.py",
        ]
        stack.callback(cleanup_workspaces)
        child = sp.Popen(
            command,
            env=env,
            cwd=work / "ai-cloud/backend",
            stdout=sp.PIPE,
            stderr=sp.STDOUT,
            text=True,
            errors="replace",
            start_new_session=True,
        )

        def stop(*_):
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGHUP, stop)
        try:
            for line in child.stdout:
                if line.startswith(("M3 | ", "M3.5 | ")):
                    print(line.rstrip(), flush=True)
            status = child.wait()
            print("PASS joint suite" if status == 0 else "FAIL joint suite (details suppressed)")
            return status
        finally:
            if child.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=8)
                except sp.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()


if __name__ == "__main__":
    sys.exit(run())
