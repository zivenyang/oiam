"""Use a loopback-only browser proxy, the real ASGI routes and two synthetic accounts."""

import asyncio
import json
import os
import socket
from contextlib import nullcontext
from pathlib import Path

import uvicorn
from app.main import app


class _Server(uvicorn.Server):
    capture_signals = staticmethod(nullcontext)


async def verify(lab):
    owner, _ = await lab.local("browserone")
    other, _ = await lab.local("browsertwo")
    params = dict(
        cloud=lab.cloud,
        issuer=lab.issuer,
        site=lab.site,
        certDir=str(lab.tls),
        **lab.people["browserone"],
        second=lab.people["browsertwo"],
    )
    # The browser needs no database, signing or object store environment.
    env = {
        k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "OIAM_TEST_CHROME") if k in os.environ
    }
    env["AI_CLOUD_FRONTEND"] = str(Path(os.environ["M3_ROOT"]) / "ai-cloud/frontend")
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", lab.api))
        server = _Server(
            uvicorn.Config(
                app,
                lifespan="off",
                log_config=None,
                access_log=False,
                proxy_headers=False,
                ws="none",
            )
        )
        worker = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(10):
                while not server.started and not worker.done():
                    await asyncio.sleep(0.05)
                assert server.started
            proc = await asyncio.create_subprocess_exec(
                "node",
                Path(__file__).with_name("browser.cjs"),
                cwd=lab.path,
                env=env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                async with asyncio.timeout(100):
                    output, _ = await proc.communicate(json.dumps(params).encode())
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
            for label in output.decode(errors="replace").splitlines():
                if label.startswith(("PASS ", "FAIL ")):
                    print("\nM3 | Chrome " + label, flush=True)
            assert proc.returncode == 0, "Chrome Web and independent OAuth"
            for subject in (owner, other):
                assert (
                    await lab.rp_db.fetchval(
                        "select count(*) from users where issuer=$1 and subject=$2",
                        lab.issuer,
                        subject,
                    )
                    == 1
                )
        finally:
            server.should_exit = True
            await asyncio.wait_for(worker, timeout=8)
