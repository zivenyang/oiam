"""Exercise real ai-cloud LDAP and UniGate clients against the repository's synthetic directories."""

import asyncio
import os
import secrets
import socket
import sys
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

import uvicorn
from app.main import app
from app.services import unigate_oidc
from tests import verify_yaji_joint as base

import chat


@asynccontextmanager
async def _directories(lab):
    root = Path(os.environ["M3_ROOT"]) / "ai-cloud/tools/mocks"
    loopback = "127.0.0.1"
    with ExitStack() as stack, lab.patch.context() as settings:

        def start(name, **env):
            env.update(PATH=os.environ["PATH"], HOME=str(lab.path), MOCK_LOG_LEVEL="CRITICAL")
            lab.spawn(name, [sys.executable, "-B", root / ("mock_" + name + ".py")], env)
            stack.callback(lab.stop, name)

        bind, password, client_secret = (secrets.token_urlsafe(24) for _ in range(3))
        ldap = base.port()
        start(
            "ldap",
            MOCK_LDAP_HOST=loopback,
            MOCK_LDAP_PORT=str(ldap),
            MOCK_LDAP_BIND_PASSWORD=bind,
            MOCK_LDAP_USER_PASSWORD=password,
        )
        await lab.ready("ldap", ldap)
        port = base.port()
        uni = f"http://{loopback}:{port}"
        cfg = dict(
            ldap_enabled=True,
            ldap_server_url=f"ldap://{loopback}:{ldap}",
            ldap_bind_dn="cn=admin,dc=mock,dc=local",
            ldap_bind_password=bind,
            ldap_base_dn="ou=people,dc=mock,dc=local",
            ldap_use_ssl=False,
            ldap_user_filter="(sAMAccountName={username})",
            ldap_username_attribute="sAMAccountName",
            ldap_email_attribute="sAMAccountName",
            ldap_external_id_attribute="objectGUID",
            unigate_enabled=True,
            unigate_authority=uni + "/",
            unigate_client_id="joint-pilot",
            unigate_client_secret=client_secret,
            unigate_public_base_url=lab.cloud,
        )
        for name, value in cfg.items():
            settings.setattr(lab.config, name, value)
        start(
            "unigate",
            MOCK_HOST=loopback,
            MOCK_PORT=str(port),
            MOCK_ISSUER=uni + "/",
            MOCK_AUTHORIZE_BASE=uni,
            MOCK_SERVER_BASE=uni,
            MOCK_CLIENT_ID=lab.config.unigate_client_id,
            MOCK_CLIENT_SECRET=client_secret,
            MOCK_REDIRECT_URI=lab.config.unigate_redirect_uri,
            MOCK_LOGOUT_REDIRECT_URI=lab.config.unigate_post_logout_redirect_uri,
        )
        await lab.ready("unigate", port)
        stack.callback(unigate_oidc.reset_oidc_caches)
        sock = stack.enter_context(socket.socket())
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((loopback, lab.api))
        server = chat._Server(
            uvicorn.Config(
                app,
                lifespan="off",
                log_config=None,
                access_log=False,
                proxy_headers=False,
                ws="none",
            )
        )
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            await chat._until(lambda: server.started or task.done())
            assert server.started
            yield password, uni
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=8)


async def _unigate(client, auth, uni):
    request = await client.get(auth + "/oauth/unigate/authorize")
    assert request.status_code == 302
    url = str(request.next_request.url)
    assert url.startswith(uni + "/connect/authorize?")
    page = await client.get(url)
    assert page.status_code == 200 and 'name="user" value="alice"' in page.text
    fields = dict(parse_qsl(urlsplit(url).query))
    assert fields["code_challenge_method"] == "S256"
    approved = await client.post(uni + "/approve", data={**fields, "user": "alice"})
    assert approved.status_code == 302
    callback = str(approved.next_request.url)
    assert callback.startswith(auth + "/oauth/unigate/callback?")
    result = await client.get(callback)
    assert result.status_code == 302 and str(result.next_request.url).endswith(
        "/auth/callback?flow=login&status=ok"
    )
    return await client.post(auth + "/oauth/exchange")


async def verify(lab):
    auth = lab.cloud + "/api/v1/auth"
    async with _directories(lab) as (password, uni):
        for n, method in enumerate(("ldap", "unigate") * 2, start=1):
            async with lab.browser() as client:
                if method == "ldap":
                    result = await client.post(
                        auth + "/login",
                        json=dict(username="alice", password=password, auth_type="ldap"),
                    )
                else:
                    result = await _unigate(client, auth, uni)
                assert result.status_code == 200
                login = result.json()["access_token"]
                profile = await client.get(
                    auth + "/me", headers={"Authorization": "Bearer " + login}
                )
                assert profile.status_code == 200
                uid = UUID(profile.json()["id"])
                if n == 1:
                    subject = uid
                    lab.allow(uid)
                    assert not await lab.rp_db.fetchval(
                        "select count(*) from users where subject=$1", uid
                    )
                else:
                    assert uid == subject
                    assert {"ldap", "unigate"} <= {
                        m["provider"] for m in profile.json()["login_methods"]
                    }
            async with lab.ws.connect(login, user=uid):
                assert await lab.ws.lookup() == dict(collection="works", items=[], next_cursor=None)
                await lab.ws.finish()
            async with lab.browser() as browser:
                member = await lab.web(browser, login)
                assert (await browser.get(lab.site + "/api/works/wk_local")).status_code == 404
            assert await lab.rp_db.fetchval("select count(*) from users where subject=$1", uid) == 1
            assert await lab.rp_db.fetchval("select id from users where subject=$1", uid) == member
            if n == 1:
                original_member = member
            assert original_member == member
            assert (
                await lab.issuer_db.fetchval(
                    "select count(distinct login_sid) from platform_sessions where subject=$1", uid
                )
                == n
            )
            assert (
                await lab.rp_db.fetchval(
                    """select count(distinct t.platform_sid) from delegation_tokens t
                join sessions s on s.user_id=t.user_id and s.platform_sid=t.platform_sid where t.user_id=$1""",
                    member,
                )
                == n
            )
            if n == 2:
                assert (
                    await lab.cloud_db.fetchval(
                        "select count(distinct method) from auth_sessions where user_id=$1", subject
                    )
                    == 2
                )
                print(
                    "M3 | PASS loopback LDAP bind + UniGate PKCE/callback/handoff: one UUID, one member, two Web+MCP sessions, private 404",
                    flush=True,
                )
        methods = await lab.cloud_db.fetch(
            """select method, count(*) as n from auth_sessions
            where user_id=$1 group by method""",
            subject,
        )
        assert {row["method"]: row["n"] for row in methods} == {"ldap": 2, "unigate": 2}
        print(
            "M3 | PASS bound LDAP and UniGate signed in again: same UUID and member, four distinct login sessions, each matching Web and MCP",
            flush=True,
        )
