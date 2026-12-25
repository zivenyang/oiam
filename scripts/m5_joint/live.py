"""Actual products and executable reference resources on private local databases."""

import asyncio
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
from pathlib import Path
import asyncpg
import pytest
from app.auth.password import hash_password
from app.auth.sessions import subject_changed
from app.connectors import lifecycle, registry
from app.database import get_session
from app.main import app
from tests import conftest, test_yaji_delegation as chat_test
from tests.test_connectors import invoke, READ
import chat
import traffic
import m5_pair as pair
import m5_peers as peers
from matrix import verify_sql

ROOT = Path(__file__).resolve().parents[3]
client, work, runtime = conftest.client, pair.work, pair.runtime
test_session, test_session_factory = pair.test_session, pair.test_session_factory
pytestmark = [pytest.mark.integration, pytest.mark.timeout(150, method="signal")]


def note(msg):
    os.write(int(os.environ["M5_FD"]), (msg + "\n").encode())


async def wait(check):
    async with asyncio.timeout(26):
        while not await check():
            await asyncio.sleep(0.15)


async def agent(ws, cid, operation, args=None):
    name = operation + "_" + hashlib.sha256(cid.encode()).hexdigest()[:12]
    before = ws.tool_posts
    reply = await ws.server.execute_tool(name, args or {})
    assert ws.tool_posts == before + 1 and not reply.get("isError")
    result = json.loads(reply["content"][0]["text"])
    assert result["connector_id"] == cid and result["operation"] == operation
    return result["items"]


async def test_products(
    runtime, client, monkeypatch, work, request, test_session_factory
):
    mode = request.node.callspec.params["work"]
    central = mode == "central"
    note("BEGIN " + mode)
    r = runtime
    uid = str(r.user.id)
    with monkeypatch.context() as m:
        other = await chat_test.chat_runtime(
            r.db, test_session_factory, m, client, name="second", cid="container-2"
        )
    second = str(other.user.id)
    monkeypatch.setattr(peers, "SECOND", second)
    monkeypatch.setenv("PYTHONPATH", os.environ["AGENT_TEST_LIB"])
    monkeypatch.setattr(
        chat_test, "QUESTION", "分别列出我在雅集的作品，并在 @kb @east 查找报销制度。"
    )
    for name in ("common.py", "example-knowledge.py", "example-assistant.py"):
        shutil.copyfile(ROOT / "oiam/examples" / name, work / name)

    async def sessions():
        async with test_session_factory() as db:
            yield db

    monkeypatch.setitem(app.dependency_overrides, get_session, sessions)
    configs = {}

    async def extend(lab, inventory, stack):
        for cid in ("kb", "east"):
            if not central:
                lab.oa = peers.port()
            cfg = lab.resource(cid, [peers.A], prepare_only=True)
            cfg["documents"][0]["title"] = cid + "报销制度"
            cfg["documents"][1]["body"] = "报销制度"
            for entry in cfg["registrations"]:
                entry["members"][second if central else "second-user"] = cid + "-02"
            scopes = ["knowledge:list", "knowledge:search"]
            if central:
                for who, scope in [
                    (uid, scopes[1]),
                    (second, scopes[0]),
                    (second, scopes[1]),
                ]:
                    lab.admin(
                        "m5-policy", who, peers.A, cid, "knowledge-read-1", scope, "on"
                    )
            lab.start_kb(cid, cfg)
            configs[cid] = cfg
            reg = lab.peers[peers.A, cid].copy()
            for k in ("target", "password_file", "database", "sub"):
                reg.pop(k, None)
            reg.update(
                internal=cfg["internal"],
                enabled=True,
                instance_id=cid,
                service_id="knowledge",
                display_name=cid,
                profile="knowledge-read-1",
                mode=mode,
                origin=lab.origins[cid],
                iss=lab.issuer,
                scopes=scopes,
                users={
                    uid: dict(sub=uid if central else "local-user", scopes=scopes),
                    second: dict(
                        sub=second if central else "second-user", scopes=scopes
                    ),
                },
            )
            inventory.append(reg)

    async def other_user():
        from app.services import agent_manager
        from app.routers import chat as chat_router

        with monkeypatch.context() as m:
            m.setattr(agent_manager, "get_agent_manager", lambda: other.manager)
            m.setattr(chat_router, "get_agent_manager", lambda: other.manager)
            other.user.password_hash = hash_password(r.password)
            await r.db.commit()
            res = await client.post(
                "/api/v1/auth/login",
                json=dict(username="second", password=r.password, auth_type="local"),
            )
            assert res.status_code == 200
            async with chat.transport(
                other, test_session_factory, m, connector_path=READ
            ) as ws:
                audit.chat(ws.host)
                async with ws.connect(res.json()["access_token"]):
                    for cid in configs:
                        assert await agent(
                            ws, cid, "knowledge_search", dict(query="报销制度")
                        ) == [dict(id="d2", title="Beta")]
                    assert (
                        await invoke(other, client, "art", "yaji_list_my_works")
                    ).status_code == 403
                    await ws.finish()
            note("CHECK knowledge_acl")
            note(
                "PASS second user, same query, both knowledge ACLs isolated, no Yaji access"
            )

    with traffic.monitor(work, monkeypatch, enabled=not central) as audit:
        async with pair.paired_stack(
            r, client, monkeypatch, work, mode, test_session_factory, extend=extend
        ) as env:
            audit.pair(env)
            lab, db = env.lab, env.db
            assert set(registry.sites) == {"art", "kb", "east"}
            await verify_sql(db, ROOT / "yaji/backend/migrations")
            assert await db.fetchval("select count(*) from users") == 0
            if not central:
                assert not r.settings.oiam_bridge_enabled and not r.settings.oiam_issuer
                assert lab.issuer_proc is None and not any("OIAM" in k for k in env.env)
                assert not await db.fetchval(
                    "select exists(select from pg_database where datname='issuer')"
                )
                note("CHECK no_platform_process no_platform_config no_platform_db")
            note(
                "PASS 047 / 0045, "
                + (
                    "central"
                    if central
                    else "no platform registration, child or database"
                )
            )
            async with chat.transport(
                r, test_session_factory, monkeypatch, connector_path=READ
            ) as ws:
                audit.chat(ws.host)
                async with ws.connect(env.login):
                    assert await agent(ws, "art", "yaji_list_my_works") == []
                    member = await db.fetchval("select id from users")
                    assert member
                    await db.execute(
                        "insert into works(id,owner_id,title,slug,kind,created_at,updated_at) values('wk_local',$1,'Alpha','demo','doc',now(),now())",
                        member,
                    )
                    assert await agent(ws, "art", "yaji_list_my_works") == [
                        dict(work_id="wk_local")
                    ]
                    for cid in configs:
                        assert await agent(
                            ws, cid, "knowledge_search", dict(query="报销制度")
                        ) == [dict(id="d1", title=cid + "报销制度")]
                        with sqlite3.connect(cid + ".db") as conn:
                            assert conn.execute(
                                "select distinct member from tickets"
                            ).fetchall() == [(cid + "-01",)]
                        assert member != cid + "-01"
                    note("CHECK a_yaji a_knowledge independent_members")
                    note(
                        "PASS actual Chat WS, AgentServer, HTTP, 3 MCP resources, empty first use and private work projection, distinct memberships"
                    )
                    await second_client(env, r, client, member, ws)
                    await ws.finish()
                await isolation(
                    env,
                    r,
                    client,
                    ws,
                    configs,
                    work,
                    test_session_factory,
                    monkeypatch,
                    other_user,
                )
    if not central:
        note("CHECK no_platform_traffic")


async def second_client(env, r, client, member, ws):
    cfg, lab, db = env.assistant, env.lab, env.db
    interaction = secrets.token_urlsafe(24)
    if lab.mode == "central":
        from handoff import confirm

        await confirm(env, r, client, member)
        note(
            "PASS Chrome OrganizationConnectors and assistant terminal, real same-origin confirmation and Yaji ticket"
        )
        headers = {
            "Authorization": "Bearer " + env.login,
            "X-Bingdi-Confirm": "1",
            "Origin": r.settings.oiam_public_origin,
        }

        async def authorize(cid, scope):
            return await client.post(
                "/api/v1/connectors/handoff",
                headers=headers,
                json=dict(
                    connector_id=cid,
                    client_id=peers.B,
                    scope=scope,
                    interaction_id=interaction,
                ),
            )

        assert (await authorize("kb", "knowledge:list")).status_code == 403
        response = await authorize("art", "yaji:read")
        assert response.status_code == 200
        code = response.json()["context_code"]
        issued = await asyncio.to_thread(peers.assistant.issue, cfg, interaction, code)
        with pytest.raises(peers.wire.Failure):
            await asyncio.to_thread(peers.assistant.issue, cfg, interaction, code)
        note("CHECK source_handoff")
        note(
            "PASS source handoff through authenticated same-origin API; one-time use; unregistered B to knowledge refused"
        )
    else:
        subprocess.run(
            [
                env.binaries / "yaji-admin",
                "m5-bind",
                "-issuer",
                env.local.issuer,
                "-member",
                member,
                "-subject",
                env.sub,
            ],
            env=env.env,
            check=True,
            capture_output=True,
        )
        local = peers.assistant.LocalAuthority(cfg)
        env.processes.callback(local.server.shutdown)
        issued = await asyncio.to_thread(local.issue, interaction)
        k = lab.peers[peers.A, "kb"]
        denied = dict(k["target"], client_id=peers.B)
        await asyncio.to_thread(
            peers.reject,
            lambda: peers.wire.post(
                k,
                k["internal"],
                peers.wire.PREFIX + "capabilities",
                denied,
                peers.wire.resource_peer(denied),
            ),
            "forbidden",
        )
        note(
            "PASS direct B explicitly bound; knowledge resource refuses undeclared B capability"
        )
    ticket, end = await asyncio.to_thread(peers.assistant.exchange, cfg, issued)

    async def query():
        return await asyncio.to_thread(peers.assistant.query, cfg, ticket, end, {})

    assert await query() == dict(
        member_id=member, items=[dict(id="wk_local", title="Alpha")]
    )
    assert await db.fetchval("select count(*) from users") == 1
    if lab.mode == "central":
        lab.admin("m5-client-state", peers.B, "off")
    else:
        local.revoke()

    async def revoked():
        return await db.fetchval(
            """select exists(select from m5_events e join m5_tokens t using(stream,jti_hash)
        join m5_registrations r using(stream,route) where r.client_id=$1 and t.jti_hash=$2 and t.revoked_at is not null)""",
            peers.B,
            hashlib.sha256(issued["jti"].encode()).hexdigest(),
        )

    await wait(revoked)
    with pytest.raises(peers.wire.Failure):
        await query()
    if lab.mode == "central":
        lab.admin("m5-client-state", peers.B, "on")
    else:
        issued2 = await asyncio.to_thread(local.issue, secrets.token_urlsafe(24))
        assert issued2["jti"] != issued["jti"]
    with pytest.raises(peers.wire.Failure):
        await query()
    assert await agent(ws, "art", "yaji_list_my_works") == [dict(work_id="wk_local")]
    note("CHECK b_yaji b_knowledge_denied shared_member client_revoke restore_denied")
    note(
        "PASS same member and private work, client B revocation delivered, original ticket denied after regrant, A unaffected"
    )


async def isolation(
    env, r, client, ws, configs, work, factory, monkeypatch, other_user
):
    from app.auth.sessions import lock_user
    from app.oiam import outbox
    from app.auth.sessions import verify_login
    from contextlib import closing

    lab = env.lab
    central = lab.mode == "central"
    uid = str(r.user.id)
    owner = await asyncpg.connect(
        user="test", database="issuer" if central else "cloud", host=str(work)
    )

    async def event_rows(cid):
        statement = (
            "select seq,event_id::text,jti,delivered,attempts from m5_events where instance_id=$1"
            if central
            else "select seq,event_id::text,jti,delivered_at,attempts from connector_events where connector_id=$1"
        )
        return await owner.fetch(statement + " order by seq", cid)

    async def drained(cid):
        rows = await event_rows(cid)
        if not rows or not all(x[3] for x in rows):
            return False
        with closing(sqlite3.connect(cid + ".db")) as db:
            inbox = db.execute(
                "select seq,event,jti from inbox order by seq"
            ).fetchall()
            assert not db.execute("select 1 from quarantine").fetchone()
        return inbox == [tuple(x)[:3] for x in rows] and [x[0] for x in inbox] == list(
            range(1, len(rows) + 1)
        )

    async def reconcile(cid):
        site = registry.sites[cid]
        rows = await event_rows(cid)
        assert rows and await drained(cid)
        request = dict(site.stream, after_seq=len(rows))
        reply = await asyncio.to_thread(
            peers.wire.post,
            configs[cid],
            site.authority,
            peers.wire.PREFIX + "reconcile",
            request,
            peers.wire.CENTRAL if central else peers.wire.DIRECT,
        )
        assert reply == dict(request, head_seq=len(rows))
        if not central:
            assert await owner.fetchval(
                "select watermark=head from connectors where connector_id=$1", cid
            )

    async def policy(cid, allow):
        if central:
            lab.admin(
                "m5-policy",
                uid,
                peers.A,
                cid,
                "knowledge-read-1",
                "knowledge:search",
                "on" if allow else "off",
            )
        else:
            await registry.withdraw(
                r.db, cid, r.user.id, "knowledge:search", restore=allow
            )

    async def keys(cid):
        reg = registry.sites[cid]
        reply = await asyncio.to_thread(
            peers.wire.post,
            configs[cid],
            reg.authority,
            peers.wire.PREFIX + "jwks",
            reg.stream,
            peers.wire.CENTRAL if central else peers.wire.DIRECT,
        )
        return reply["keys"]

    async def visible(cid):
        result = await invoke(r, client, cid)
        assert result.status_code == 200 and result.json()["items"] == [
            dict(id="d1", title=cid + "报销制度")
        ]

    async def search(cid):
        return await invoke(r, client, cid, "knowledge_search", dict(query="报销制度"))

    async def restart(**changes):
        path = Path(r.settings.connectors_file)
        cfg = json.loads(path.read_text())
        next(x for x in cfg["instances"] if x["instance_id"] == "kb").update(changes)
        await env.connectors.aclose()
        peers.put(path, cfg)
        await lifecycle.start(env.connectors, r.settings, factory)
        assert not registry.unavailable

    async def loaded(cid):
        res = await invoke(r, client, cid)
        if res.status_code == 503:
            return False
        assert res.status_code == 200 and res.json()["items"] == [
            dict(id="d1", title=cid + "报销制度")
        ]
        return True

    async def art():
        assert await agent(ws, "art", "yaji_list_my_works") == [
            dict(work_id="wk_local")
        ]

    async def authorize_both():
        for cid in configs:
            await wait(lambda: loaded(cid))
            assert await agent(ws, cid, "knowledge_search", dict(query="报销制度")) == [
                dict(id="d1", title=cid + "报销制度")
            ]
        await art()

    try:
        if central:
            await verify_sql(owner, ROOT / "oiam/migrations")
            assert await owner.fetchval("select count(*) from schema_migrations") == 12
        note("MIGRATIONS 047 0045 " + ("012" if central else "absent"))
        old, other = await keys("kb"), await keys("east")
        assert len(old) == 1 and old != other
        if central:
            lab.admin("m5-rotate", "kb")
        else:
            priv, _ = peers.signing("kb-new")
            await restart(
                previous_jwks=peers.put("kb-old-public.json", dict(keys=old)),
                user_key=priv,
                user_kid="kb-new",
            )
            for cid in configs:
                await wait(lambda: drained(cid))
        fresh = await keys("kb")
        assert len(fresh) == 2 and old[0] in fresh and await keys("east") == other
        async with ws.connect(env.login):
            await authorize_both()
            await ws.finish()
        note(
            "PASS kb issuer key rotation and overlapping JWKS; east signing keys unchanged"
        )
        note("CHECK instance_rotation")
        before = len(await event_rows("kb"))
        if central:
            lab.admin("m5-instance-state", "kb", "off")
        else:
            await restart(enabled=False)
        async with ws.connect(env.login):
            denied = await invoke(r, client, "kb")
            assert denied.status_code == 403
            if not central:
                assert (await invoke(r, client, "east")).status_code == 403
            await ws.finish()
        assert len(await event_rows("kb")) > before
        await wait(lambda: drained("kb"))
        if not central:
            await wait(lambda: drained("east"))
        with monkeypatch.context() as m:
            m.setattr(
                chat_test, "QUESTION", "列出我在雅集的作品，并查询 @east 的文档。"
            )
            async with ws.connect(env.login):
                await wait(lambda: loaded("east"))
                await art()
                await ws.finish()
        if central:
            lab.admin("m5-instance-state", "kb", "on")
        else:
            await restart(enabled=True)
            await wait(lambda: drained("east"))
        note("PASS kb disabled and restored; independent east and Yaji turn succeeded")
        note("CHECK instance_disable")
        async with ws.connect(env.login):
            await authorize_both()
            before = {cid: len(await event_rows(cid)) for cid in configs}
            peers.stop(lab.kb)
            assert (await search("kb")).status_code == 503
            await visible("east")
            await art()
            for cid in configs:
                await policy(cid, False)
                assert len(await event_rows(cid)) > before[cid]

            async def pending():
                return any(
                    not row[3] and row[4] > 0
                    for row in (await event_rows("kb"))[before["kb"] :]
                )

            await wait(pending)
            await wait(lambda: drained("east"))
            assert await pending()
            await visible("east")
            assert (await search("east")).status_code == 403
            await art()
            lab.start_kb("kb", configs["kb"])
            await wait(lambda: drained("kb"))
            await wait(lambda: loaded("kb"))
            for cid in configs:
                assert (await search(cid)).status_code == 403
                await visible(cid)
                await reconcile(cid)
                await policy(cid, True)
                if not central:
                    assert (await search(cid)).status_code == 403
            await ws.finish()
        note(
            "PASS offline kb retries while east delivered; both inboxes match every seq/event/jti; search removed while list retained"
        )
        note("CHECK capability_revoke offline_delivery reconciliation")

        async def login():
            return await pair.joint.sign_in(r, client, "local", monkeypatch)

        async def valid(token):
            async with factory() as db:
                return bool(await verify_login(db, token))

        async def active():
            sql = (
                "select instance_id,jti from m5_grants where client_id='ai-cloud' and not revoked and jti is not null"
                if central
                else "select connector_id,jti from connector_grants where not revoked"
            )
            return {tuple(row) for row in await owner.fetch(sql)}

        async def issue_set(token):
            prev = await active()
            async with ws.connect(token):
                await authorize_both()
                await ws.finish()
            added = (await active()) - prev
            assert {cid for cid, _ in added} == {"art", "kb", "east"}
            return added

        async def delivered(expected):
            events = {cid: await event_rows(cid) for cid in registry.sites}
            if not all(
                any(row[2] == jti and row[3] for row in events[cid])
                for cid, jti in expected
            ):
                return False
            if not await drained("kb") or not await drained("east"):
                return False
            received = await env.db.fetch(
                """select e.seq,e.event_id,e.jti_hash from m5_events e
                join m5_streams s using(stream) where s.issuer=$1 order by e.seq""",
                lab.issuer,
            )
            return [tuple(x) for x in received] == [
                (seq, eid, hashlib.sha256(jti.encode()).hexdigest())
                for seq, eid, jti, *_ in events["art"]
            ]

        async def propagate(expected):
            if central:
                assert await outbox.deliver_one(r.settings, factory)
                async with factory() as db:
                    from sqlalchemy import text

                    assert (
                        await db.scalar(
                            text(
                                "select count(*) from identity_outbox where delivered_at is null"
                            )
                        )
                        == 0
                    )
            assert expected.isdisjoint(await active())
            await wait(lambda: delivered(expected))

        async def change(suspended):
            async with factory() as db:
                user = await lock_user(db, r.user.id)
                user.status = "suspended" if suspended else "active"
                await subject_changed(
                    db, user, "suspended" if suspended else "reactivated"
                )
                await db.commit()

        device = await login()
        first = await issue_set(env.login)
        second = await issue_set(device)
        assert env.login != device and first.isdisjoint(second)
        assert (
            await client.post(
                "/api/v1/auth/logout", headers={"Authorization": "Bearer " + env.login}
            )
        ).status_code == 200
        await propagate(first)
        assert second <= await active()
        assert not await valid(env.login) and await valid(device)
        second |= await issue_set(device)
        note(
            "PASS one device logout, per-login revocation to all three resources, second device still authorized"
        )

        third = await login()
        second |= await issue_set(third)
        await change(True)
        await propagate(second)
        assert not await valid(device) and not await valid(third)
        await other_user()
        await change(False)
        if central:
            assert await outbox.deliver_one(r.settings, factory)
        assert not await valid(device) and not await valid(third)
        assert second.isdisjoint(await active())
        fresh = await issue_set(await login())
        assert fresh.isdisjoint(second | first)
        totals = [str(len(await event_rows(cid))) for cid in ("art", "kb", "east")]
        note(
            "PASS suspended across two remaining logins, second subject unaffected, fresh login required; matched art/kb/east events "
            + "/".join(totals)
        )
        note("CHECK global_disable")
    finally:
        await owner.close()
