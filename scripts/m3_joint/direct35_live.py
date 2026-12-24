"""Direct pair acceptance in disposable cloud and RP databases, without a platform process."""

import asyncio
import contextlib
import json
import logging
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import sys
import tempfile
from urllib.parse import urlsplit
from unittest.mock import patch, AsyncMock

import asyncpg
import pytest
import uvicorn

from app.auth.jwt import decode_access_token
from app.config import Settings
from app.database import get_session
from app.direct import grant, internal, provider, state
from app.main import app
from app.services import yaji_gateway, yaji_proposals
from tests import test_direct_identity as d
from tests import verify_yaji_joint as base

import chat
import checks
import live
import matrix

test_session_factory, test_session = live.test_session_factory, live.test_session
signing, runtime = d.signing, d.runtime
BIN, PG, SUITE = live.BIN, live.PG, live.SUITE
sys.path.append(str(BIN / "agent-lib"))


def note(label):
    print("\nM3.5 | " + label, flush=True)


class Pair(live.Lab):
    def allow(self, uid):
        self.subjects[uid] = "direct-sub-" + str(len(self.subjects) + 1)

    def write(self, name, value):
        dest = self.path / name
        dest.write_text(json.dumps(value))
        return str(dest)

    async def setup(self, stack):
        self.subjects = {}
        self.logins = {}
        self.issuer = self.cloud + "/api/id"
        self.tls.mkdir()
        self.public = d.certificate_factory(self.path / "public")
        cloud = self.public("ai-cloud-auth.localhost")
        rp = self.public("yaji.localhost")
        for name, peer in (("ai-cloud-auth", cloud), ("yaji", rp)):
            shutil.copy(peer.cert_file, self.tls / (name + "-public.pem"))
            shutil.copy(peer.key_file, self.tls / (name + "-public-key.pem"))
        self.trust = ssl.create_default_context(cafile=cloud.ca_file)
        for name in (
            "pilot",
            "webfirst",
            "concurrent",
            "browserone",
            "browsertwo",
            "devices",
            "outage",
        ):
            self.logins[name] = await self.local(name)
        s = self.config
        receiver = d.registration(
            self.path, self.keys, s, self.r.user.id, self.site, rp, self.patch
        )
        reg = s.yaji_direct
        reg.issuer = self.issuer
        reg.subjects = self.subjects
        s.yaji_mcp_pilot_users = tuple(self.subjects)
        Settings.model_validate(s.model_dump())
        assert not (
            s.oiam_bridge_enabled or s.oiam_issuer or s.oiam_ca_file or s.yaji_web_sso_enabled
        )
        assert not any(k.startswith("OIAM_") for k in os.environ)
        assert not (BIN / "oiamd").exists()
        resolve = socket.getaddrinfo

        def loopback(host, *args, **kwargs):
            return resolve("127.0.0.1" if host == "receiver.test" else host, *args, **kwargs)

        self.patch.setattr(socket, "getaddrinfo", loopback)
        status = f"https://localhost:{reg.listen_port}" + internal.BASE
        subjects = list(reg.subjects.values())
        pair = dict(
            listen="127.0.0.1:" + str(urlsplit(reg.events_origin).port),
            source_dns=reg.source_dns,
            receiver_dns=reg.receiver_dns,
            status=status + "access-status",
            reconcile=status + "reconcile",
            events=reg.events_origin + internal.BASE + "identity-events",
            **vars(receiver),
            clients=[
                dict(
                    client_id=reg.client_id,
                    subjects=subjects,
                    resource=self.site + "/mcp",
                    token_endpoint=self.site + "/oauth/token",
                    client_jwks_file=self.write(
                        "reader",
                        dict(keys=[provider.public_key(s.yaji_client_key_file, s.yaji_client_kid)]),
                    ),
                )
            ],
            user_jwks_file=self.write(
                "user", dict(keys=[provider.public_key(reg.user_key_file, reg.user_kid)])
            ),
        )
        registration = dict(
            id=s.yaji_web_provider,
            label="Cloud",
            issuer=reg.issuer,
            web_client=reg.web_client,
            secret_file=reg.web_secret_file,
            public_ca_file=cloud.ca_file,
            subjects=subjects,
            provision=True,
            authorization_endpoint=reg.issuer + "/authorize",
            oidc_token_endpoint=reg.issuer + "/token",
            oidc_jwks=reg.issuer + "/jwks",
            direct=pair,
        )
        self.envs["yajid"] = dict(
            YAJI_DATABASE_URL=PG + "/rp?sslmode=disable",
            YAJI_PUBLIC_ORIGIN=self.site,
            YAJI_ADDR=f"127.0.0.1:{self.backend}",
            YAJI_COOKIE_SECURE="true",
            YAJI_S3_ENDPOINT="http://" + os.environ["MINIO_ENDPOINT"],
            YAJI_S3_ACCESS_KEY=os.environ["MINIO_ACCESS_KEY"],
            YAJI_S3_SECRET_KEY=os.environ["MINIO_SECRET_KEY"],
            YAJI_PREVIEW_ADDR=f"127.0.0.1:{base.port()}",
            YAJI_PREVIEW_ENABLED="false",
            YAJI_SESSION_SECRET=secrets.token_hex(32),
            YAJI_DEV_SEED="false",
            YAJI_WEB_DIST=BIN / "web-dist",
            YAJI_DIRECT_ENABLED="true",
            YAJI_PROVIDERS_FILE=self.write("providers", [registration]),
        )
        self.cloud_db = await asyncpg.connect(PG + "/cloud")
        self.rp_db = await asyncpg.connect(PG + "/rp")
        stack.push_async_callback(self.cloud_db.close)
        stack.push_async_callback(self.rp_db.close)
        assert not await self.cloud_db.fetchval(
            "select count(*) from pg_database where datname='issuer'"
        )

        async def sessions():
            async with self.factory() as session:
                yield session

        app.dependency_overrides[get_session] = sessions
        app.include_router(provider.router(s))
        server = chat._Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=self.api,
                log_config=None,
                access_log=False,
                proxy_headers=False,
                ws="none",
                lifespan="off",
            )
        )
        runner = asyncio.create_task(server.serve())
        stack.push_async_callback(live.cancel, runner)
        await chat._until(lambda: server.started or runner.done())
        assert server.started
        stack.callback(self.close)
        self.spawn(
            "proxy",
            [
                "node",
                SUITE / "edge.cjs",
                self.tls,
                BIN / "frontend-dist",
                self.cloud,
                str(self.api),
                self.site,
                str(self.backend),
            ],
        )
        await self.ready("proxy", urlsplit(self.site).port)
        self.listener = await internal.activate(s, self.factory)
        stack.push_async_callback(self.offline)
        await self.start("yajid")
        await matrix.verify_sql(self.rp_db, live.ROOT / "yaji/backend/migrations")
        await matrix.verify_read_only(self.cloud_db, self.rp_db)
        stack.push_async_callback(
            live.cancel, asyncio.create_task(internal.worker(s, self.factory))
        )
        self.ws = await stack.enter_async_context(chat.transport(self.r, self.factory, self.patch))
        await self.drained()
        note(
            "PASS direct 046 / 0044, two DBs, dedicated mTLS, registered OP and client, no platform config or binary"
        )

    async def offline(self):
        self.listener.close()
        await self.listener.wait_closed()

    async def web(self, b, login):
        path = "/"
        response = await b.get(
            self.site + "/api/auth/oidc/start",
            params=dict(provider=self.config.yaji_web_provider, return_to=path),
        )
        assert response.status_code == 302 and str(response.next_request.url).startswith(
            self.issuer + "/authorize?"
        )
        auth = await b.get(response.next_request.url)
        confirmed = await b.post(
            self.cloud + "/api/v1/auth/direct/confirm",
            headers={"Origin": self.cloud, "Authorization": "Bearer " + login},
            json={"flow": d.page_flow(auth)},
        )
        assert confirmed.status_code == 200
        callback = await b.get(confirmed.json()["redirect"])
        assert callback.status_code == 303 and callback.headers["location"] == path
        return (await b.get(self.site + "/api/me")).json()["user"]["id"]

    async def drained(self):
        async def done():
            if await self.cloud_db.fetchval(
                "select count(*) from direct_events where delivered_at is null or blocked"
            ):
                return False
            n = await self.cloud_db.fetchval("select head from direct_streams")
            return (
                await self.rp_db.fetchval(
                    "select received from direct_streams where not blocked and checked_at is not null and received=head"
                )
                == n
            )

        await checks.until(done)

    async def same(self, uid, login, member):
        sid = decode_access_token(login).sid
        assert (
            await self.rp_db.fetchval(
                """select count(*) from user_identities
            where source='direct' and issuer=$1 and subject=$2 and user_id=$3""",
                self.issuer,
                self.subjects[uid],
                member,
            )
            == 1
        )
        for table in ("sessions", "delegation_tokens"):
            assert (
                await self.rp_db.fetchval(
                    "select count(*) from "
                    + table
                    + " where user_id=$1 and login_sid=$2 and platform_sid is null and revoked_at is null",
                    member,
                    sid,
                )
                > 0
            )

    async def access(self):
        i = self.r.proc.chat_interaction
        assert i.admitted and i.turn_id == self.r.turn
        async with self.factory() as db:

            async def check(issued=None):
                binding, login = await state.binding(db, self.config, i.login_sid, False)
                if issued:
                    assert binding == issued
                await db.commit()
                return login

            async with self.browser() as http:
                token, member, _, _ = await grant.exchange(db, self.config, http, i, check)
        p = checks.Protocol(self)
        me = await p.rpc(token, "yaji_whoami")
        assert me.json()["result"]["structuredContent"]["object"]["user"]["id"] == member
        return token


async def first(lab):
    db = lab.rp_db
    assert not await lab.cloud_db.fetchval("select count(*) from asset_bindings")
    for order in ("pilot", "webfirst", "concurrent"):
        uid, login = lab.logins[order]
        before = await db.fetchval("select count(*) from users")
        async with lab.ws.connect(login, user=uid), lab.browser() as b:
            if order == "pilot":
                assert before == 0 and not b.cookies
                note("START real chat WS: 我在雅集有哪些作品？ members=0 bindings=0")
                page = await lab.ws.lookup()
                for table in ("sessions", "oauth_tokens"):
                    assert not await db.fetchval("select count(*) from " + table)
                assert await db.fetchval("select count(*) from delegation_tokens") == 1
                assert await db.fetchval("select count(*) from users") == 1
                note(
                    "PASS MCP first: users 0->1, Web=0 OAuth=0, actual empty list, no prior authorization"
                )
                await lab.ws.finish()
            elif order == "webfirst":
                member = await lab.web(b, login)
                page = await lab.ws.lookup()
            else:
                member, page = await asyncio.gather(lab.web(b, login), lab.ws.lookup())
            assert page == live.EMPTY
            assert await db.fetchval("select count(*) from users") == before + 1
            if order != "pilot":
                await lab.same(uid, login, member)
                assert (await b.get(lab.site + "/api/works/wk_local")).status_code == 404
                await lab.ws.finish()
                note(
                    "PASS " + order + " one new member, same Web/MCP login, private work invisible"
                )
        if order == "pilot":
            member = await db.fetchval("select id from users where role='member'")
            await db.execute(
                "insert into works(id,owner_id,title,slug,kind,created_at,updated_at) values('wk_local',$1,'私稿','demo','doc',now(),now())",
                member,
            )
            await db.execute(
                "insert into work_versions(id,work_id,semver,status,digest,created_at) values('ver_local','wk_local','1.0.0','ready','test',now())"
            )
            async with lab.ws.connect(login, user=uid), lab.browser() as b:
                assert (await lab.ws.lookup())["items"] == [
                    dict(
                        work_id="wk_local", visibility="private", drafts=1, default_version_id=None
                    )
                ]
                assert await lab.web(b, login) == member
                await lab.same(uid, login, member)
                await lab.ws.finish()
                note(
                    "PASS next turn private card without title or body, Web ID = token member = whoami.user.id"
                )
            lab.r.password = lab.people["pilot"]["password"]
            for method in ("ldap", "unigate"):
                other = await base.sign_in(lab.r, lab.client, method, lab.patch)
                async with lab.ws.connect(other, user=uid), lab.browser() as b:
                    assert (await lab.ws.lookup())["items"][0]["work_id"] == "wk_local"
                    assert await lab.web(b, other) == member
                    await lab.same(uid, other, member)
                    await lab.ws.finish()
            note(
                "PASS synthetic LDAP and UniGate identities, real logins resolve original member and same private work"
            )


async def chrome(lab):
    params = dict(
        cloud=lab.cloud,
        issuer=lab.issuer,
        site=lab.site,
        certDir=str(lab.tls),
        **lab.people["browserone"],
        second=lab.people["browsertwo"],
        mode="direct",
    )
    env = {
        k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "OIAM_TEST_CHROME") if k in os.environ
    }
    env["AI_CLOUD_FRONTEND"] = str(BIN / "ai-cloud/frontend")
    proc = await asyncio.create_subprocess_exec(
        "node",
        SUITE / "browser.cjs",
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
            note("Chrome " + label)
    assert proc.returncode == 0
    for name in ("browserone", "browsertwo"):
        uid, _ = lab.logins[name]
        assert (
            await lab.rp_db.fetchval(
                "select count(*) from user_identities where issuer=$1 and subject=$2",
                lab.issuer,
                lab.subjects[uid],
            )
            == 1
        )
    await lab.drained()


async def faults(lab):
    """Assert direct status and event effects independently, before a user request can revoke."""
    p = checks.Protocol(lab)
    uid, a = lab.logins["devices"]
    b = await lab.login("devices")
    async with lab.browser() as wa, lab.browser() as wb:
        async with lab.ws.connect(a, user=uid):
            member = await lab.web(wa, a)
            await lab.ws.lookup()
            ta = await lab.access()
            await checks.tools(p, ta, direct=True)
            await lab.ws.finish()
        async with lab.ws.connect(b, user=uid):
            assert await lab.web(wb, b) == member
            tb = await lab.access()
            await lab.ws.finish()
        await checks.logout(lab, a)
        await lab.drained()
        assert (await wa.get(lab.site + "/api/me")).status_code == 401
        assert (await p.rpc(ta)).status_code == 401
        assert (await wb.get(lab.site + "/api/me")).status_code == 200
        assert (await p.rpc(tb)).status_code == 200
        note("PASS direct logout invalidates Web + MCP for A, retains B")
        async with lab.ws.connect(b, user=uid):
            old = await lab.access()
            async with lab.factory() as db:
                await state.change(db, lab.site, uid, "revoke")
                await db.commit()
            await lab.drained()
            with (
                patch.object(yaji_gateway, "_access_token", new_callable=AsyncMock) as prior,
                patch.object(
                    yaji_proposals, "yaji_connection", new_callable=AsyncMock
                ) as connection,
            ):
                assert (await lab.r.lookup()).status_code == 403
                prior.assert_not_called()
                connection.assert_not_called()
            assert (await wb.get(lab.site + "/api/me")).status_code == 200
            async with lab.factory() as db:
                await state.change(db, lab.site, uid, "restore")
                await db.commit()
            await lab.drained()
            assert (await p.rpc(old)).status_code == 401
            assert (await lab.ws.lookup()) == live.EMPTY
            note(
                "PASS revoke/restore: no OAuth fallback, old token 401, Web retained, new chat succeeds"
            )
            await lab.ws.finish()
    uid, login = lab.logins["outage"]
    async with lab.ws.connect(login, user=uid), lab.browser() as b:
        member = await lab.web(b, login)
        token = await lab.access()
        await lab.offline()
        assert (await lab.r.lookup()).status_code == 503
        assert (await p.rpc(token)).status_code == 503
        assert (await b.get(lab.site + "/api/me")).status_code == 503
        lab.listener = await internal.activate(lab.config, lab.factory)
        assert (await p.rpc(token)).status_code == 200
        assert (await lab.ws.lookup()) == live.EMPTY
        note("PASS source mTLS offline: gateway, Web and existing MCP all 503; recovery 200")
        await lab.drained()
        head = await lab.rp_db.fetchval("select received from direct_streams")
        lab.stop("yajid")
        assert (await lab.r.lookup()).status_code == 503
        await checks.logout(lab, login)

        async def queued():
            return (
                await lab.cloud_db.fetchval(
                    "select count(*) from direct_events where delivered_at is null and attempts>0 and not blocked"
                )
                == 1
            )

        await checks.until(queued)
        assert await lab.rp_db.fetchval("select received from direct_streams") == head
        for table in ("delegation_tokens", "sessions"):
            assert (
                await lab.rp_db.fetchval(
                    "select count(*) from " + table + " where user_id=$1 and revoked_at is null",
                    member,
                )
                > 0
            )
        await lab.start("yajid")
        await lab.drained()
        # No protected request after restart until the durable receiver is checked.
        assert await lab.rp_db.fetchval("select received from direct_streams") == head + 1
        for table in ("delegation_tokens", "sessions"):
            assert not await lab.rp_db.fetchval(
                "select count(*) from " + table + " where user_id=$1 and revoked_at is null", member
            )
        assert (await p.rpc(token)).status_code == 401
        assert (await b.get(lab.site + "/api/me")).status_code == 401
        await lab.ws.finish()
        note(
            "PASS recipient outage: gateway 503, one retry pending, Web and MCP revoked in DB before next read"
        )
    sent = await lab.cloud_db.fetchval(
        "select count(*) from direct_events where delivered_at is not null"
    )
    received = await lab.rp_db.fetchval("select count(*) from direct_events")
    assert sent == received and sent >= 5
    assert not await lab.cloud_db.fetchval(
        "select count(*) from identity_outbox where delivered_at is not null"
    )
    assert not await lab.rp_db.fetchval("select count(*) from identity_events")
    note(
        f"PASS single hop delivered={sent} received={received}, backlog=0 blocked=0, central receipts=0"
    )


@pytest.mark.timeout(350)
async def test_direct35(runtime, signing, client, test_session_factory, monkeypatch):
    logging.disable(logging.CRITICAL)
    with tempfile.TemporaryDirectory(dir=BIN) as temp:
        lab = Pair(Path(temp), runtime, signing, test_session_factory, client, monkeypatch)
        async with contextlib.AsyncExitStack() as stack:
            try:
                await lab.setup(stack)
                await first(lab)
                await chrome(lab)
                await faults(lab)
                await matrix.verify_read_only(lab.cloud_db, lab.rp_db)
                note("PASS direct read only, no M4 registration, decision, token or step")
            except Exception as exc:
                trace = exc.__traceback__
                while trace:
                    code = trace.tb_frame.f_code
                    if Path(code.co_filename).parent == SUITE or code.co_filename == __file__:
                        note(
                            f"FAIL {type(exc).__name__} {Path(code.co_filename).name} {code.co_name} line {trace.tb_lineno}"
                        )
                    trace = trace.tb_next
                raise
