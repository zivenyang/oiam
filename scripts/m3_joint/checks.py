"""Server-side contract assertions using only this fixture's synthetic interactive accounts."""

import asyncio
import secrets
import time
from uuid import uuid4

import files
import httpx
from jose import jwt
from app.oiam import transport
from app.oiam.delegation import CLIENT, SCOPE


def note(label):
    print("\nM3 | " + label, flush=True)


async def same(lab, uid, member):
    db = lab.rp_db
    assert (
        await db.fetchval(
            "select count(*) from users where issuer=$1 and subject=$2", lab.issuer, uid
        )
        == 1
    )
    assert (
        await db.fetchval("select id from users where issuer=$1 and subject=$2", lab.issuer, uid)
        == member
    )
    ws = await db.fetchval("select platform_sid from sessions where user_id=$1", member)
    token = await db.fetchval("select platform_sid from delegation_tokens where user_id=$1", member)
    assert ws and ws == token
    assert (
        await lab.issuer_db.fetchval("select count(*) from platform_sessions where subject=$1", uid)
        == 1
    )
    assert (
        await lab.issuer_db.fetchval("select id::text from platform_sessions where subject=$1", uid)
        == ws
    )


async def ordering(lab):
    for tag in ("webfirst", "parallel"):
        uid, login = await lab.local(tag)
        db = lab.rp_db
        assert not await db.fetchval("select count(*) from users where subject=$1", uid)
        async with lab.ws.connect(login, user=uid), lab.browser() as b:
            if tag == "webfirst":
                member = await lab.web(b, login)
                page = await lab.ws.lookup()
            else:
                member, page = await asyncio.gather(lab.web(b, login), lab.ws.lookup())
            assert page == dict(collection="works", items=[], next_cursor=None)
            await same(lab, uid, member)
            # Rename via the public profile API. Separate subjects retain their own membership.
            csrf = (await b.get(lab.site + "/api/auth/session")).json()["csrfToken"]
            assert (
                await b.patch(
                    lab.site + "/api/me/profile",
                    json={"displayName": "同名测试"},
                    headers={"X-CSRF-Token": csrf},
                )
            ).status_code == 200
            assert (await b.get(lab.site + "/api/works/wk_local")).status_code == 404
            assert (await lab.ws.lookup())["items"] == []
            if tag == "webfirst":
                await db.execute(
                    """insert into works(id,owner_id,title,slug,kind,created_at,updated_at)
                    values('wk_namesake',$1,'同名私稿','namesake','doc',now(),now())""",
                    member,
                )
                assert [x["work_id"] for x in (await lab.ws.lookup())["items"]] == ["wk_namesake"]
            else:
                assert (await b.get(lab.site + "/api/works/wk_namesake")).status_code == 404
            await lab.ws.finish()
        note(
            "PASS "
            + tag
            + " first use: 0 -> 1 member, exactly one platform SID, other private work hidden"
        )
    assert (
        await db.fetchval("select count(distinct subject) from users where display_name='同名测试'")
        == 2
    )
    note("PASS same display name, two independent subjects, private work invisible to namesake")


async def pagination(lab):
    uid, login = await lab.local("pages")
    async with lab.ws.connect(login, user=uid):
        assert (await lab.ws.lookup())["items"] == []
        member = await lab.rp_db.fetchval("select id from users where subject=$1", uid)
        await lab.rp_db.execute(
            """insert into works(id,owner_id,title,slug,kind,created_at,updated_at)
            select 'wk_page_'||n,$1,'分页私稿','page-'||n,'doc',now(),now() from generate_series(1,11) n""",
            member,
        )
        first = await lab.ws.lookup(query="分页")
        handle = first["next_cursor"]
        assert handle and len(first["items"]) == 10
        end = await lab.ws.lookup(query="分页", cursor=handle)
        assert len(end["items"]) == 1 and end["next_cursor"] is None
        assert {x["work_id"] for x in first["items"] + end["items"]} == {
            f"wk_page_{n}" for n in range(1, 12)
        }
        assert (await lab.r.lookup(cursor=handle)).status_code == 422
        other = await lab.ws.lookup(query="不匹配")
        assert not other["items"] and other["next_cursor"]
        await lab.ws.finish()
    async with lab.ws.connect(login, user=uid):
        assert (await lab.r.lookup(cursor=other["next_cursor"])).status_code == 422
        await lab.ws.finish()
    note("PASS private pagination 10+1, local title filter, used and previous-turn cursors denied")


class Protocol:
    """Companion conformance client. Use only inside a live fixture turn. No token logging."""

    def __init__(self, lab):
        self.lab = lab
        self.origin = lab.site
        self.resource = lab.site + "/mcp"
        self.endpoint = lab.site + "/oauth/token"

    async def request(self, key):
        i = self.lab.r.proc.chat_interaction
        assert i.admitted and i.turn_id == self.lab.r.turn
        body = dict(
            login_sid=i.login_sid,
            workspace_id=i.workspace_id,
            conversation_id=i.conversation_id,
            turn_id=i.turn_id,
            client_id=CLIENT,
            resource=self.resource,
            purpose="read",
            scope=SCOPE,
        )
        cfg = self.lab.config
        ctx = transport.context(cfg, gateway=True)
        async with httpx.AsyncClient(verify=ctx, trust_env=False, timeout=3) as c:
            res = await c.post(
                cfg.oiam_internal_origin + transport.DELEGATIONS,
                json=body,
                headers={"X-Request-ID": str(uuid4()), "Idempotency-Key": key},
            )
            assert res.headers["cache-control"] == "no-store"
            return res

    def proof(self):
        now = int(time.time())
        return jwt.encode(
            dict(
                iss=CLIENT,
                sub=CLIENT,
                aud=self.endpoint,
                iat=now,
                exp=now + 60,
                jti=secrets.token_urlsafe(24),
            ),
            self.lab.keys[self.lab.key_index],
            algorithm="RS256",
            headers={"kid": self.lab.config.yaji_client_kid, "typ": "JWT"},
        )

    async def form(self):
        result = await self.request(str(uuid4()))
        assert result.status_code == 200
        return self.make_form(result.json())

    def make_form(self, data):
        assert int(time.time()) < data["expires_at"] <= int(time.time()) + 60
        return dict(
            client_id=CLIENT,
            scope=SCOPE,
            resource=self.resource,
            assertion=data["assertion"],
            grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer",
            client_assertion=self.proof(),
            client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        )

    async def redeem(self, form):
        async with self.lab.browser() as client:
            return await client.post(self.endpoint, data=form)

    async def grant(self):
        response = await self.redeem(await self.form())
        assert response.status_code == 200
        data = response.json()
        assert (
            data["scope"] == SCOPE
            and data["resource"] == self.resource
            and "refresh_token" not in data
        )
        assert 0 < data["expires_in"] <= 300 and data["token_type"] == "Bearer"
        token = data["access_token"]
        result = await self.rpc(token, "yaji_whoami")
        assert (
            result.json()["result"]["structuredContent"]["object"]["user"]["id"]
            == data["member_id"]
        )
        return token

    async def rpc(self, token, tool=None, args=None, profile=None):
        body = dict(id=1, jsonrpc="2.0", method="tools/list", params={})
        if tool:
            body.update(method="tools/call", params=dict(name=tool, arguments=args or {}))
        headers = {"Authorization": "Bearer " + token, "MCP-Protocol-Version": "2025-06-18"}
        if profile:
            headers["X-Yaji-Profile"] = profile
        async with self.lab.browser() as c:
            return await c.post(self.resource, headers=headers, json=body)


async def tools(p, token, *, direct=False):
    async def counts():
        return tuple(
            await p.lab.rp_db.fetchrow(
                "select (select count(*) from operations),(select count(*) from works),(select count(*) from work_versions),(select count(*) from notifications),(select count(read_at) from notifications),(select count(*) from issue_labels),(select count(*) from oauth_tokens)"
            )
        )

    before = await counts()
    async with p.lab.browser() as c:
        assert (
            await c.get(p.lab.site + "/api/me", headers={"Authorization": "Bearer " + token})
        ).status_code == 401
    for profile in (None, "use", "publish", "maintain", "full"):
        listing = (await p.rpc(token, profile=profile)).json()["result"]["tools"]
        assert [x["name"] for x in listing] == ["yaji_whoami", "yaji_list_my_works"]
    for tool, args in [
        ("yaji_whoami", {"limit": 1}),
        ("yaji_list_my_works", {"limit": 101}),
        ("yaji_list_my_works", {"limit": 0}),
        ("yaji_list_my_works", {"limit": "2"}),
        ("yaji_mark_notification_read", {"all": True}),
        ("yaji_list_issue_labels", {"workId": "wk_local"}),
        ("yaji_create_work", {"title": "test"}),
    ]:
        response = await p.rpc(token, tool, args)
        forbidden = tool not in {"yaji_whoami", "yaji_list_my_works"}
        expected = 403 if direct and forbidden else 200
        assert response.status_code == expected and response.json()["error"]["code"] == -32602
    assert before == await counts()
    note(
        "PASS five discovery profiles, only whoami/list_my_works; 7 invalid or non-read calls denied, Web API 401, business, read and label counts unchanged"
    )


async def protocol(lab):
    uid, login = await lab.local("proofs")
    p = Protocol(lab)
    async with lab.ws.connect(login, user=uid):
        assert (await lab.ws.lookup())["items"] == []
        key = str(uuid4())
        one, two = await asyncio.gather(p.request(key), p.request(key))
        ok, used = sorted((one, two), key=lambda r: r.status_code)
        assert (
            ok.status_code == 200
            and used.status_code == 409
            and used.json()["error"] == "already_used"
        )
        form = p.make_form(ok.json())
        results = await asyncio.gather(*[p.redeem(form) for _ in range(4)])
        assert sorted(r.status_code for r in results) == [200, 400, 400, 400]
        token = next(r.json()["access_token"] for r in results if r.status_code == 200)
        for field, error in [
            ("client_assertion", "invalid_client"),
            ("assertion", "invalid_grant"),
        ]:
            new = await p.form()
            new[field] = form[field]
            res = await p.redeem(new)
            assert res.status_code == 400 and res.json()["error"] == error
        note(
            "PASS idempotency 200/409, 4 concurrent exchanges exactly 1 success, both proof types individually single-use"
        )
        await tools(p, token)
        old = await p.form()
        kid = await lab.issuer_db.fetchval(
            "select kid from signing_keys where purpose='delegation' and verify_until is null"
        )
        lab.admin("rotate-delegation")
        assert (
            await lab.issuer_db.fetchval(
                "select kid from signing_keys where purpose='delegation' and verify_until is null"
            )
            != kid
        )
        assert (await p.redeem(old)).status_code == 200
        assert (await lab.ws.lookup())["items"] == []
        note("PASS oiam signing rotation: pending proof and new chat both work")
        lab.public_keys([0, 1])
        await lab.start("yajid")
        assert (await lab.ws.lookup())["items"] == []
        lab.key_index = 1
        lab.configure(yaji_client_kid="pilot-1", yaji_client_key_file=str(lab.signer(1)))
        assert (await lab.ws.lookup())["items"] == []
        assert (await p.rpc(token)).status_code == 200
        assert (await p.redeem(form)).status_code == 400
        note(
            "PASS gateway JWKS overlap and signer switch, spent proof stays spent across Yaji restart"
        )
        await lab.ws.finish()


async def until(check, seconds=25):
    async with asyncio.timeout(seconds):
        while not await check():
            await asyncio.sleep(0.2)


async def drained(lab):
    async def done():
        return (
            not await lab.cloud_db.fetchval(
                "select count(*) from identity_outbox where delivered_at is null or blocked"
            )
            and not await lab.issuer_db.fetchval("select count(*) from identity_jobs")
            and not await lab.rp_db.fetchval(
                "select count(*) from platform_subjects where reconcile"
            )
        )

    await until(done)


async def local_exit(lab, b):
    csrf = (await b.get(lab.site + "/api/auth/session")).json()["csrfToken"]
    assert (
        await b.post(lab.site + "/api/auth/logout", headers={"X-CSRF-Token": csrf})
    ).status_code == 200
    assert (await b.get(lab.site + "/api/me")).status_code == 401


async def logout(lab, login, reason="logout"):
    res = await lab.client.post(
        "/api/v1/auth/logout?reason=" + reason, headers={"Authorization": "Bearer " + login}
    )
    assert res.status_code == 200


async def lifecycle(lab):
    from unittest.mock import patch, AsyncMock
    from app.models.asset_binding import AssetBinding
    from app.services import yaji_gateway, yaji_proposals
    from app.services.asset_control_plane import AssetControlPlaneService as Assets
    from app.services.mcp_oauth import YAJI_DRAFT_AGENT, YAJI_DRAFT_KEY

    p = Protocol(lab)
    uid, a = await lab.local("devices")
    b = await lab.login("devices")
    async with lab.browser() as wa, lab.browser() as wb:
        async with lab.ws.connect(a, user=uid):
            member = await lab.web(wa, a)
            await lab.ws.lookup()
            ta = await p.grant()
            await local_exit(lab, wa)
            assert (await p.rpc(ta)).status_code == 200
            assert await lab.web(wa, a) == member
            await lab.ws.finish()
        async with lab.ws.connect(b, user=uid):
            assert await lab.web(wb, b) == member
            tb = await p.grant()
            # Keep one issued grant unused throughout the entire revocation window.
            unused = (await p.redeem(await p.form())).json()["access_token"]
            pending = await p.form()
            epoch = await lab.issuer_db.fetchval(
                "select policy_version from app_grants where subject=$1", uid
            )
            lab.admin("revoke-delegation", str(uid))
            assert (await p.rpc(ta)).status_code == (await p.rpc(tb)).status_code == 401
            # Synthetic historical connection metadata, no real or reusable OAuth secret.
            async with lab.factory() as db:
                binding = AssetBinding(
                    agent_key=YAJI_DRAFT_AGENT,
                    asset_key=YAJI_DRAFT_KEY,
                    asset_type=Assets.MCP_ASSET_TYPE,
                    scope=Assets.USER_SCOPE,
                    scope_key=str(uid),
                    enabled=False,
                    config={
                        "oauth": dict(
                            status="connected", release_management=True, resource=lab.site + "/mcp"
                        )
                    },
                )
                db.add(binding)
                await db.commit()
                assert (await yaji_gateway.yaji_connection(db, uid, community=False))["connected"]
                with (
                    patch.object(yaji_gateway, "_access_token", new_callable=AsyncMock) as prior,
                    patch.object(
                        yaji_proposals, "yaji_connection", new_callable=AsyncMock
                    ) as connection,
                ):
                    assert (await lab.r.lookup()).status_code == 403
                    prior.assert_not_called()
                    connection.assert_not_called()
                await db.delete(binding)
                await db.commit()
            assert (
                (await wa.get(lab.site + "/api/me")).status_code
                == (await wb.get(lab.site + "/api/me")).status_code
                == 200
            )
            lab.admin("restore-delegation", str(uid))
            assert (await p.rpc(unused)).status_code == 401
            assert (await p.redeem(pending)).json()["error"] == "invalid_grant"
            assert (await p.rpc(ta)).status_code == (await p.rpc(tb)).status_code == 401
            assert (
                await lab.issuer_db.fetchval(
                    "select policy_version from app_grants where subject=$1", uid
                )
                == epoch
            )
            assert (await lab.ws.lookup())["items"] == []
            tb = await p.grant()
            await lab.ws.finish()
        note(
            "PASS local logout retains MCP; independent revocation covers two devices, Web retained, no legacy binding path, unused grant and pending assertion stay denied"
        )
        async with lab.ws.connect(a, user=uid):
            ta = await p.grant()
            await logout(lab, a, "switch")
            await drained(lab)
            assert (await wa.get(lab.site + "/api/me")).status_code == 401
            assert (await wb.get(lab.site + "/api/me")).status_code == 200
            assert (await p.rpc(ta)).status_code == 401 and (await p.rpc(tb)).status_code == 200
            assert (await lab.r.lookup()).status_code in (401, 403, 404)
            await lab.ws.finish()
        note("PASS cloud switch: Web + MCP revoked on A, Web + MCP remain active on B")
        async with lab.ws.connect(b, user=uid):
            lab.admin("remove-grant", "yaji", str(uid))
            assert (await lab.r.lookup()).status_code == 403
            lab.admin("grant", "yaji", str(uid))
            assert (await p.rpc(tb)).status_code == 401
            assert (await wb.get(lab.site + "/api/me")).status_code == 401
            assert (await lab.ws.lookup())["items"] == []
            assert await lab.web(wb, b) == member
            await lab.ws.finish()
        note(
            "PASS app removal + regrant: stale Web and delegated tokens denied, fresh access maps to original member"
        )
    # Use a new disposable user with no real workspace container.
    uid, login = await lab.local("statuspilot")
    _, manager = await lab.local("manager", admin=True)
    async with lab.browser() as web:
        async with lab.ws.connect(login, user=uid):
            token = await p.grant()
            member = await lab.web(web, login)
            await lab.ws.finish()

        async def change(target):
            reply = await lab.client.patch(
                f"/api/v1/admin/users/{uid}/status",
                json={"status": target},
                headers={"Authorization": "Bearer " + manager},
            )
            assert reply.status_code == 200
            await drained(lab)
            assert (
                await lab.rp_db.fetchval(
                    "select status from platform_subjects where subject=$1", uid
                )
                == target
            )

        await change("suspended")
        assert (await p.rpc(token)).status_code == 401
        assert (
            await lab.client.post(
                "/api/v1/auth/login", json=dict(**lab.people["statuspilot"], auth_type="local")
            )
        ).status_code == 403
        await change("active")
        assert (await p.rpc(token)).status_code == 401 and (
            await web.get(lab.site + "/api/me")
        ).status_code == 401
        assert await lab.web(web, await lab.login("statuspilot")) == member
    note(
        "PASS administrator suspension and restoration propagated; old session and MCP denied, new login uses same member"
    )


async def deadline_start(lab):
    p = Protocol(lab)
    minutes = lab.config.jwt_expire_minutes
    lab.config.jwt_expire_minutes = 1
    try:
        uid, login = await lab.local("shortpilot")
    finally:
        lab.config.jwt_expire_minutes = minutes
    async with lab.ws.connect(login, user=uid):
        token = await p.grant()
        assert await lab.rp_db.fetchval(
            "select max(t.expires_at-t.created_at) <= interval '60 seconds' from delegation_tokens t join users u on t.user_id=u.id where u.subject=$1",
            uid,
        )
        await lab.ws.finish()
    uid, login = await lab.local("longpilot")
    async with lab.ws.connect(login, user=uid):
        regular = await p.grant()
        pending = await p.form()
        end = time.time() + 61
        await lab.ws.finish()
    note("PASS normal one-minute login caps MCP token; real-time expiry watch started")
    return token, regular, pending, end


async def deadline_end(lab, state):
    p = Protocol(lab)
    token, regular, pending, end = state
    await asyncio.sleep(max(0, end - time.time()))
    assert (await p.rpc(token)).status_code == 401
    assert (await p.rpc(regular)).status_code == 200
    fresh_proof = dict(pending, client_assertion=p.proof())
    assert (await p.redeem(fresh_proof)).json()["error"] == "invalid_grant"
    note(
        "PASS actual expiry: short token 401, expired user assertion denied, unexpired 300s token still usable after 60s"
    )


async def ordinary(lab, name, uid):
    login = await lab.login(name)
    headers = {"Authorization": "Bearer " + login}
    for path in (
        "/api/v1/auth/me",
        "/api/chat/sessions?workspace_id=park",
        "/api/v1/file-shares?workspace=park&path=test.txt",
    ):
        assert (await lab.client.get(path, headers=headers)).status_code == 200
    create = await lab.client.post(
        "/api/chat/sessions", headers=headers, json=dict(workspace_id="park", title="joint")
    )
    assert create.status_code == 201
    assert (
        await lab.client.get("/api/chat/sessions/" + create.json()["id"], headers=headers)
    ).status_code == 200
    note("PASS offline independent login, profile, create/read chat and list shares")
    await files.verify(lab, login, uid)


async def outages(lab):
    p = Protocol(lab)
    db = lab.rp_db

    async def revocations():
        return await db.fetchval("select count(*) from revoked_platform_sessions")

    for idx, peer in enumerate(("oiamd", "yajid")):
        await drained(lab)
        name = "files" + str(idx)
        owner, _ = await lab.local(name)
        before = await revocations()
        uid, login = await lab.local("queue" + str(idx))
        async with lab.ws.connect(login, user=uid), lab.browser() as b:
            member = await lab.web(b, login)
            token = await p.grant()
            lab.stop(peer)
            assert (await lab.r.lookup()).status_code == 503
            if peer == "oiamd":
                assert (await b.get(lab.site + "/api/me")).status_code == 503
                assert (await p.rpc(token)).status_code == 503
            await ordinary(lab, name, owner)
            await logout(lab, login)

            async def waiting():
                if peer == "oiamd":
                    return (
                        await lab.cloud_db.fetchval(
                            "select count(*) from identity_outbox where delivered_at is null and attempts>0 and not blocked"
                        )
                        == 1
                    )
                return (
                    await lab.issuer_db.fetchval(
                        "select count(*) from identity_jobs where attempts>0 and quarantined_at is null"
                    )
                    == 1
                    and await lab.cloud_db.fetchval(
                        "select count(*) from identity_outbox where delivered_at is null"
                    )
                    == 0
                )

            await until(waiting)
            assert await revocations() == before
            assert (
                await db.fetchval(
                    "select count(*) from delegation_tokens where user_id=$1 and revoked_at is null",
                    member,
                )
                == 1
            )
            await lab.start(peer)
            await drained(lab)
            # Read the receiver before *any* protected request can cause on-demand invalidation.
            assert await revocations() == before + 1
            for table in ("sessions", "delegation_tokens"):
                assert (
                    await db.fetchval(
                        "select count(*) from "
                        + table
                        + " where user_id=$1 and revoked_at is null",
                        member,
                    )
                    == 0
                )
            assert (await p.rpc(token)).status_code == 401
            assert (await b.get(lab.site + "/api/me")).status_code == 401
            note(
                "PASS "
                + peer
                + " outage: query 503, durable retry, delivery drained, receiver revoked Web and MCP before next read"
            )
            await lab.ws.finish()


async def flags(lab):
    uid, login = await lab.local("flags")
    p = Protocol(lab)
    async with lab.ws.connect(login, user=uid), lab.browser() as b:
        member = await lab.web(b, login)
        t = await p.grant()
        issued = await lab.issuer_db.fetchval(
            "select count(*) from delegation_requests where issued"
        )
        lab.config.yaji_mcp_mode = "oauth"
        assert (await lab.r.lookup()).json()["detail"]["code"] == "authorize"
        assert (
            await lab.issuer_db.fetchval("select count(*) from delegation_requests where issued")
            == issued
        )
        lab.envs["yajid"]["YAJI_DELEGATION_ENABLED"] = "false"
        await lab.start("yajid")
        assert not await lab.rp_db.fetchval(
            "select count(*) from delegation_tokens where revoked_at is null"
        )
        # A stale caller cannot obtain a grant while the recipient is disabled.
        lab.config.yaji_mcp_mode = "delegated_read"
        assert (await lab.r.lookup()).status_code == 503
        assert (
            await lab.issuer_db.fetchval("select count(*) from delegation_requests where issued")
            == issued
        )
        assert (await b.get(lab.site + "/api/me")).status_code == 200
        lab.config.yaji_mcp_mode = "oauth"
        lab.envs["oiamd"].pop("OIAM_DELEGATION_ORIGIN")
        await lab.start("oiamd")
        assert (await b.get(lab.site + "/api/me")).json()["user"]["id"] == member
        note("PASS oauth flag, Yaji disabled + stale caller, oiam disabled; no grant, Web retained")
        # Remain off for the maximum assertion acceptance window. All stored tokens are already revoked.
        await asyncio.sleep(63)
        lab.envs["oiamd"]["OIAM_DELEGATION_ORIGIN"] = lab.site
        await lab.start("oiamd")
        lab.envs["yajid"]["YAJI_DELEGATION_ENABLED"] = "true"
        await lab.start("yajid")
        lab.config.yaji_mcp_mode = "delegated_read"
        assert (await p.rpc(t)).status_code == 401
        assert (await lab.ws.lookup())["items"] == []
        assert (await b.get(lab.site + "/api/me")).json()["user"]["id"] == member
        await lab.ws.finish()
        note("PASS re-enable after 63s, old access denied, fresh chat succeeds, Web unchanged")


async def summary(lab):
    await drained(lab)
    sent = await lab.cloud_db.fetchval(
        "select count(*) from identity_outbox where delivered_at is not null"
    )
    received = await lab.issuer_db.fetchval("select count(*) from identity_inbox")
    assert sent == received and sent >= 4
    assert not await lab.issuer_db.fetchval("select count(*) from subjects where blocked")
    count = await lab.rp_db.fetchval("select count(*) from identity_events")
    assert count == sent
    assert not await lab.rp_db.fetchval(
        "select count(*) from (select issuer,subject from users group by 1,2 having count(*)>1) d"
    )
    note(
        f"PASS delivered={sent}, oiam inbox={received}, Yaji inbox={count}, outstanding/blocked/reconcile/duplicate groups=0"
    )
