"""Loopback Chat WS and Agent tool HTTP for the isolated ai-cloud pytest runtime.

Only Docker, Agent stdio and the model's selection of yaji_lookup are substituted.
The parent fixture owns the DB, application settings and the synthetic users.
"""

import asyncio
import json
import logging
import os
import socket
from contextlib import asynccontextmanager, nullcontext
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

import uvicorn
from sqlalchemy import select
from websockets.asyncio.client import connect

from app.auth import streams
from app.models.asset_binding import AssetBinding
from app.models.chat import ChatMessage, ChatSession
from app.models.container import Container
from app.services.agent_session_coordinator import AgentSessionCoordinator
from tests import verify_yaji_joint as base
from tests.test_agent_runtime_reload import running_container


class _Server(uvicorn.Server):
    # Let the test process keep its own SIGTERM/SIGINT handlers.
    capture_signals = staticmethod(nullcontext)


async def _until(predicate):
    async with asyncio.timeout(8):
        while not predicate():
            await asyncio.sleep(0.01)


@asynccontextmanager
async def transport(r, test_session_factory, monkeypatch, *, connector_path=None):
    """Use a new fixture runtime, before any Agent process has started."""
    monkeypatch.setattr(streams, "async_session_factory", test_session_factory)
    monkeypatch.syspath_prepend(str(base.ROOT / "agent"))
    # The WS route accepts the synthetic login in the query string. Don't log it.
    for name in ("websockets.client", "websockets.server", "uvicorn.error", "uvicorn.access"):
        monkeypatch.setattr(logging.getLogger(name), "disabled", True)
    with patch("utils.logging_config.configure_logging", return_value="ERROR"):
        from agent_server import AgentServer

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host = "127.0.0.1:" + str(sock.getsockname()[1])
        monkeypatch.setattr(
            r.settings, "agent_assets_api_url", "http://" + host + "/api/internal/agent-assets"
        )
        chat = _Chat(r, test_session_factory, AgentServer, host)
        chat.tool_path = connector_path or base.chat_test.LOOKUP
        config = uvicorn.Config(
            chat.serve,
            interface="asgi3",
            lifespan="off",
            access_log=False,
            log_config=None,
            proxy_headers=False,
            ws="websockets-sansio",
        )
        server = _Server(config)
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            await _until(lambda: server.started or task.done())
            assert server.started
            yield chat
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=10)


class _Chat:
    def __init__(self, runtime, factory, agent, host):
        self.r, self.factory, self.agent, self.host = runtime, factory, agent, host
        self.closed = asyncio.Event()
        self.envs = {}
        self.tool_posts = 0

    async def serve(self, scope, receive, send):
        # A browser must never be driven through an OAuth redirect by this query.
        if scope["type"] == "http":
            assert scope["path"] == self.tool_path and scope["method"] == "POST"
            self.tool_posts += 1
            return await base.app(scope, receive, send)
        try:
            assert scope["type"] == "websocket" and scope["path"] == "/api/chat/ws/park"
            await base.app(scope, receive, send)
        finally:
            self.closed.set()

    async def _conversation(self, uid):
        async with self.factory() as db:
            if not await db.scalar(select(Container.id).where(Container.user_id == uid)):
                db.add(running_container(uid, "joint-" + uuid4().hex))
            session_id = await db.scalar(
                select(ChatSession.id).where(
                    ChatSession.user_id == uid, ChatSession.workspace_id == "park"
                )
            )
            if not session_id:
                session_id = uuid4()
                db.add(ChatSession(id=session_id, user_id=uid, workspace_id="park"))
            await db.commit()
            return session_id

    @asynccontextmanager
    async def connect(self, login, *, user=None, ask=True):
        """One attachment at a time. Reuse an active turn with ask=False."""
        r = self.r
        uid = r.user.id if user is None else getattr(user, "id", user)
        sid = await self._conversation(uid)
        query = urlencode(dict(session_id=sid, token=login))
        before = len(r.manager.calls)
        self.closed.clear()
        async with connect("ws://" + self.host + "/api/chat/ws/park?" + query, proxy=None) as conn:
            await _until(
                lambda: len(r.manager.calls) > before
                and r.manager.calls[-1]["message"]["type"] == "status_request"
            )
            r.proc = r.manager.get_process_by_session(str(sid))
            if sid not in self.envs:
                container = r.manager.docker_client.containers.get.return_value
                env = container.client.api.exec_create.call_args.kwargs["environment"]
                assert not any(key.startswith(("YAJI_", "OIAM_")) for key in env)
                self.envs[sid] = {
                    k: env[k]
                    for k in (
                        "AGENT_ASSETS_API_URL",
                        "AGENT_ASSETS_API_TOKEN",
                        "AGENT_YAJI_ENABLED",
                        "AGENT_CONNECTOR_TOOLS",
                    ) if k in env
                }
            r.asset_env = self.envs[sid]
            assert r.asset_env["AGENT_ASSETS_API_URL"] == r.settings.agent_assets_api_url
            r.token = r.asset_env["AGENT_ASSETS_API_TOKEN"]
            r.coordinator = AgentSessionCoordinator(
                state=r.proc,
                session_id=sid,
                workspace_id="park",
                container_id=r.proc.container_id,
                settings=r.settings,
                session_factory=self.factory,
                user_id=uid,
            )
            if ask:
                await self._question(conn, uid, sid)
            yield conn
        # Uvicorn may still be detaching the session after the network close.
        await asyncio.wait_for(self.closed.wait(), timeout=6)

    async def _question(self, conn, uid, sid):
        r = self.r
        question = base.chat_test.QUESTION
        await conn.send(json.dumps(dict(type="user_message", content=question)))
        await _until(lambda: r.manager.calls[-1]["message"]["type"] == "user_message")
        frame = r.manager.calls[-1]["message"]
        r.turn = frame["turn_id"]
        assert frame == dict(type="user_message", content=question, turn_id=r.turn)
        async with self.factory() as db:
            assert await db.scalar(
                select(ChatMessage.id).where(
                    ChatMessage.session_id == sid,
                    ChatMessage.role == "user",
                    ChatMessage.content == question,
                )
            )
            assert not await db.scalar(
                select(AssetBinding.id).where(
                    AssetBinding.scope_key == str(uid), AssetBinding.asset_key == "yaji"
                )
            )
        with patch.dict(os.environ, r.asset_env, clear=True):
            agent = self.agent()
        self.server = agent._build_capability_tools_server()
        with patch.object(agent._protocol, "send_message") as output:
            agent._begin_platform_turn(source="chat", turn_id=r.turn, response_id=str(uuid4()))
            await r.coordinator.project(output.call_args.args[0])
        assert r.proc.active_turn_id == r.turn and r.proc.active_turn_owner == "chat"

    async def lookup(self, **params):
        """Deterministically pick the Agent's official lookup tool instead of invoking a model."""
        before = self.tool_posts
        answer = await self.server.execute_tool("yaji_lookup", {**base.chat_test.WORKS, **params})
        assert self.tool_posts == before + 1 and not answer.get("isError")
        page = json.loads(answer["content"][0]["text"])
        assert set(page) == {"collection", "items", "next_cursor"} and page["collection"] == "works"
        assert all(
            set(item) == {"work_id", "drafts", "visibility", "default_version_id"}
            for item in page["items"]
        )
        return page

    async def finish(self):
        await self.r.coordinator.project(dict(type="done", turn_id=self.r.turn))

    async def check_reconnect(self, login, second_login):
        """Start immediately after detaching an unfinished chat with the first login."""
        r = self.r
        assert (await r.lookup()).status_code == 403
        async with self.connect(second_login, ask=False):
            assert (await r.lookup()).status_code == 403
        async with self.connect(login, ask=False):
            await self.lookup()
            await self.finish()
            assert (await r.lookup()).status_code == 404
            auto = str(uuid4())
            assert await r.proc.try_begin_turn(
                "scheduled",
                owner="automation",
                automation_run_id=str(uuid4()),
                turn_id=auto,
                excluded=True,
            )
            await r.coordinator.project(
                dict(type="turn_started", source="automation", turn_id=auto)
            )
            assert r.proc.active_turn_owner == "automation"
            assert (await r.lookup(turn=auto)).status_code == 404
            await r.coordinator.project(dict(type="done", turn_id=auto))
        previous = r.turn
        async with self.connect(second_login):
            assert (await r.lookup(turn=previous)).status_code == 403
            await self.lookup()
            await self.finish()
