"""Drive the registered assistant's terminal and a real cloud confirmation component."""

import asyncio
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from app.main import app
from chat import _Server, _until

FRONTEND = Path(__file__).resolve().parents[3] / "ai-cloud/frontend"


async def _browser(origin, token, interaction, cert):
    # Private pipes only. No credentials in arguments, browser traces or pytest logs.
    node = await asyncio.create_subprocess_exec(
        "node",
        str(Path(__file__).with_suffix(".mjs")),
        cwd=FRONTEND,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        data = dict(origin=origin, token=token, interaction=interaction, cert=cert)
        async with asyncio.timeout(35):
            code, _ = await node.communicate(json.dumps(data).encode())
        assert node.returncode == 0
        assert re.fullmatch(rb"[-A-Za-z0-9._~]{22,128}", code)
        return code.decode("ascii")
    finally:
        if node.returncode is None:
            node.terminate()
            await node.wait()


async def confirm(env, r, client, member):
    """Confirm only the disposable central art registration for the active login."""
    lab, peers = env.lab, env.peers
    origin = r.settings.oiam_public_origin
    assert lab.mode == "central" and origin == lab.env["OIAM_AI_CLOUD_ORIGIN"]
    assert re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", origin)
    assert env.assistant["target"]["client_id"] == peers.B
    assert env.assistant["target"]["resource"] == env.env["YAJI_PUBLIC_ORIGIN"] + "/mcp"
    tls = peers.certificate("handoff-browser", None, lab.pub)
    server = _Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=urlsplit(origin).port,
            ssl_keyfile=tls["key"],
            ssl_certfile=tls["cert"],
            lifespan="off",
            proxy_headers=False,
            log_config=None,
            access_log=False,
        )
    )
    loop = asyncio.get_running_loop()

    class Interactive:
        mode = "central"

        def context(self, cfg, interaction):
            # Lab.terminal runs on a worker thread. Its normal synthetic
            # source is replaced with a real same-origin browser interaction.
            assert cfg is env.assistant
            job = _browser(origin, env.login, interaction, tls["cert"])
            return asyncio.run_coroutine_threadsafe(job, loop).result(timeout=40)

    async def count():
        return await env.db.fetchval(
            """select count(*) from m5_tokens t join m5_registrations r using(stream,route)
               where r.client_id=$1 and t.user_id=$2""",
            peers.B,
            member,
        )

    before = await count()
    task = asyncio.create_task(server.serve())
    try:
        await _until(lambda: server.started or task.done())
        assert server.started
        await asyncio.to_thread(
            peers.Lab.terminal,
            Interactive(),
            env.assistant,
            "yaji_list_my_works",
            member.encode(),
        )
        assert await count() == before + 1
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, timeout=8)
