"""M4 acceptance against sibling product builds, without production settings."""

import hashlib
import os
import ssl
import subprocess
from contextlib import AsyncExitStack
from pathlib import Path

import asyncpg
import docker
import httpx
import pytest

from app.reviewed import gateway
from app.services.agent_assets import AgentAssetService
from tests import verify_reviewed_joint as peers
from tests import conftest
from tests.verify_reviewed_browser import exercise
from approval import approve
from scenarios import (
    watch_first,
    guards,
    policies,
    fault_and_logout,
    reader,
    interrupted,
)
from matrix import verify_m5_off, verify_sql

ROOT = Path(__file__).resolve().parents[3]
chat = peers.chat
client, work = conftest.client, peers.work
runtime, signing, keys = peers.runtime, peers.signing, peers.keys
test_session, test_session_factory = peers.test_session, peers.test_session_factory
pytestmark = [pytest.mark.integration, pytest.mark.timeout(240, method="signal")]


def note(message):
    os.write(int(os.environ["M4_FD"]), ("PASS " + message + "\n").encode())


async def workspace(stack, r, monkeypatch, content):
    docker_client = docker.from_env()
    stack.callback(docker_client.close)
    container = docker_client.containers.run(
        "user-env:latest",
        ["600"],
        entrypoint="sleep",
        detach=True,
        network_disabled=True,
        tmpfs={"/home/user/workspaces": "rw,nosuid,nodev,mode=1777"},
        read_only=True,
    )
    stack.callback(container.remove, force=True, v=True)
    assert container.exec_run(["mkdir", "/home/user/workspaces/park"]).exit_code == 0

    def save(data):
        subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                "-u",
                "user",
                container.id,
                "sh",
                "-c",
                "cat > /home/user/workspaces/park/report.md",
            ],
            input=data,
            check=True,
            timeout=10,
        )

    async def inspect(self, cid):
        assert cid == r.proc.container_id
        return container

    save(content)
    monkeypatch.setattr(AgentAssetService, "_docker_container", inspect)
    monkeypatch.setattr(AgentAssetService, "_exec_container", REAL_EXEC)
    return save


REAL_EXEC = AgentAssetService._exec_container


async def check_db(stack, lab, work, mode):
    async def connect(name):
        db = await asyncpg.connect(user="test", database=name, host=str(work))
        stack.push_async_callback(db.close)
        return db

    cloud = await connect("cloud")
    db = lab.db
    assert await cloud.fetchval(
        "select array_agg(version_num) from alembic_version"
    ) == ["047"]
    await verify_sql(db, ROOT / "yaji/backend/migrations")
    assert await db.fetchval("select max(version) from schema_migrations") == 45
    issuer = None
    if mode == "central":
        issuer = await connect("issuer")
        await verify_sql(issuer, ROOT / "oiam/migrations")
        assert await issuer.fetchval("select count(*) from schema_migrations") == 12
        assert (
            await issuer.fetchval("select count(*) from write_policies where enabled")
            == 4
        )
    else:
        assert len(lab.daemons) == 1 and not any("OIAM" in name for name in lab.rp)
        assert not await db.fetchval(
            "select exists(select from pg_database where datname='issuer')"
        )
    assert (
        await db.fetchval("select profile from write_registrations where enabled")
        == lab.profile
    )
    for table in (
        "works",
        "work_versions",
        "users",
        "sessions",
        "oauth_tokens",
        "reviewed_steps",
        "write_tokens",
    ):
        assert not await db.fetchval("select count(*) from " + table)
    note(
        f"{mode} {lab.profile}, 047/0045, "
        + ("oiam 012" if issuer else "no issuer DB or oiam process")
        + ", zero members/Web/OAuth/works"
    )
    await verify_m5_off(cloud, db, issuer)
    return cloud, issuer


async def verify_draft(lab, cloud, target, raw):
    db = lab.db
    row = await db.fetchrow("""select owner_id, w.id, v.id as version from works w
        join work_versions v on w.id=v.work_id where w.visibility='private'
        and not w.ever_public and not w.allow_fork and v.status='ready'""")
    assert row and (row["id"], row["version"]) == (
        target["work_id"],
        target["version_id"],
    )
    for table, n in (
        ("works", 1),
        ("work_versions", 1),
        ("users", 1),
        ("reviewed_steps", 2),
        ("approvals", 0),
        ("sessions", 0),
        ("oauth_tokens", 0),
    ):
        assert await db.fetchval("select count(*) from " + table) == n
    assert (
        await db.fetchval(
            "select count(*) from reviewed_steps where user_id=$1 and state='committed'",
            row["owner_id"],
        )
        == 2
    )
    assert (
        await cloud.fetchval(
            """select count(*) from yaji_write_decisions
        where state='completed' and progress->>'member'=$1 and json_array_length(progress->'receipts')=2""",
            row["owner_id"],
        )
        == 1
    )
    digest = hashlib.sha256(raw).hexdigest()
    key = f"blobs/sha256/{digest[:2]}/{digest[2:4]}/{digest}"
    obj = lab.store.get_object("rehearsal", key)
    try:
        assert obj.read() == raw
    finally:
        obj.close()
        obj.release_conn()
    note(
        f"Chrome WSS + AgentServer + confirmation double-click, one member/work/private ready, two receipts, MinIO and user-env identical ({len(raw)} bytes)"
    )


class Interaction:
    def __init__(self, lab, r, client):
        self.lab, self.r, self.client = lab, r, client

    async def prepare(self, **args):
        r = self.r
        return await self.client.post(
            chat.PREPARE,
            json=args,
            headers={
                "Authorization": "Bearer " + r.token,
                "X-Bingdi-Turn-ID": r.turn,
            },
        )

    async def card(self, **args):
        r = self.r
        response = await self.prepare(**args)
        assert response.status_code == 200
        proposal = response.json()
        key = proposal["card"]
        await r.coordinator.project(
            dict(
                type="tool_confirm",
                tool="BingdiDecision",
                tool_use_id=key,
                input=dict(
                    provider="yaji_review",
                    proposal=proposal,
                    expires_at=proposal["expires_at"],
                    turn_id=r.turn,
                ),
            )
        )

        async def click(action="view", token=None, **params):
            return await self.client.post(
                "/api/v1/yaji/review/" + r.proc.session_id + "/" + key,
                json=dict(action=action, **params),
                headers={
                    "Authorization": "Bearer " + (token or r.login),
                    "Origin": self.lab.cloud,
                    "X-Bingdi-Review": "1",
                },
            )

        view = (await click()).json()
        assert view["status"] == "pending"
        return click, view

    async def review(self, *, status="completed", **args):
        click, view = await self.card(**args)
        res = await click("confirm", version=view["version"])
        assert res.status_code == 200
        done = res.json()
        assert done["status"] == status
        assert (await click("confirm", version=view["version"])).status_code == 409
        return done


async def business(lab, i, monkeypatch, work, approval, target):
    db = lab.db
    version = "/api/works/" + target["work_id"] + "?version=v1.0.0"
    async with httpx.AsyncClient(
        base_url=lab.site,
        trust_env=False,
        verify=ssl.create_default_context(cafile=lab.public.ca_file),
    ) as anon:
        assert (await anon.get(version)).status_code == 404
        task = await i.review(action="publish", **target)
        assert task["revision"] == 2
        assert (
            await db.fetchval("select count(*) from works where visibility='private'")
            == 1
        )
        assert (
            await db.fetchval(
                "select count(*) from work_versions where status='published'"
            )
            == 1
        )
        assert (await anon.get(version)).status_code == 404
        note(
            "publish start/advance private, revision=2, anonymous 404, repeated confirmation 409"
        )
        await i.review(
            action="issue",
            visibility="internal",
            title="更新日期",
            body="请补充周五情况。",
            **target,
        )
        issue = await db.fetchval("select id from issues")
        read = gateway.response

        async def lose_reply(*a, **kw):
            value = await read(*a, **kw)
            if "structuredContent" in value.get("result", {}):
                raise ConnectionError
            return value

        click, view = await i.card(
            action="comment",
            visibility="internal",
            issue_id=issue,
            body="已核对。",
            **target,
        )
        with monkeypatch.context() as fault:
            fault.setattr(gateway, "response", lose_reply)
            assert (await click("confirm", version=view["version"])).json()[
                "status"
            ] == "unknown"
        assert (await click()).json()["status"] == "completed"
        assert await db.fetchval("select count(*) from issue_comments") == 1
        note(
            "one issue, committed comment reply discarded, unknown -> completed via original key, one comment"
        )
        if approval == "manual":
            pending = await i.review(
                status="waiting_approval", action="share", **target
            )
            assert (await anon.get(version)).status_code == 404
            await i.review(
                action="share",
                step="cancel",
                task_id=pending["task_id"],
                revision=pending["revision"],
                **target,
            )
            assert (
                await db.fetchval(
                    "select count(*) from approvals where status='pending'"
                )
                == 1
            )
            shared = await i.review(status="waiting_approval", action="share", **target)
            assert pending["approval_id"] != shared["approval_id"]
            assert (
                await db.fetchval(
                    "select count(*) from approvals where status='pending'"
                )
                == 1
            )
            note(
                "manual share waiting, anonymous 404, task cancellation retained approval, replacement requested"
            )
            await approve(
                db=db,
                site=lab.site,
                ca_file=lab.public.ca_file,
                bins=lab.bins,
                rp=lab.rp,
                work=work,
                target=target,
                shared=shared,
            )
            note(
                "independent administrator Web approval consumed, duplicate 409, anonymous 404 -> 200"
            )
        else:
            shared = await i.review(action="share", **target)
            assert not await db.fetchval("select count(*) from approvals")
        assert (await anon.get(version)).status_code == 200
        await i.review(
            action="share",
            step="finish",
            task_id=shared["task_id"],
            revision=shared["revision"],
            **target,
        )
        await i.review(
            action="topic", visibility="public", body="公开讨论周报。", **target
        )
        topic = await db.fetchval("select id from work_topics")
        await i.review(
            action="reply",
            visibility="public",
            topic_id=topic,
            body="进度已核对。",
            **target,
        )
        assert await db.fetchval("select count(*) from work_topic_replies") == 1
        note("separate finish confirmation, public fixed version 200, topic and reply")


@pytest.mark.parametrize("approval", ["manual", "auto"])
async def test_live(
    runtime,
    work,
    client,
    signing,
    keys,
    monkeypatch,
    test_session_factory,
    request,
    approval,
):
    r = runtime
    mode = request.node.callspec.params["work"]
    note(f"begin isolated {mode} {approval}")
    async with AsyncExitStack() as stack:
        lab = await stack.enter_async_context(
            peers.reviewed_stack(
                r,
                work,
                signing,
                keys,
                monkeypatch,
                test_session_factory,
                mode,
                approval,
                local_login=approval == "manual",
            )
        )
        cloud, issuer = await check_db(stack, lab, work, mode)
        raw = chat.flows[0]["payload"]["version"]["files"][0]["content"].encode()
        save = await workspace(stack, r, monkeypatch, raw)
        method = "local" if approval == "manual" else ("ldap" if issuer else "unigate")
        login = await peers.joint.sign_in(r, client, method, monkeypatch)
        r.mode, r.login, r.flow = mode, login, chat.flows[0]
        note(f"{method} login (LDAP/UniGate upstream synthetic)")
        if not issuer:
            await reader(stack, r, test_session_factory)
        with monkeypatch.context() as watch:
            observed = await watch_first(lab, watch, raw)
            await exercise(
                r,
                "draft",
                client,
                watch,
                work,
                test_session_factory,
                live_port=lab.browser_port,
            )
            assert observed
        note(
            "before real confirm: zero members, works, versions, write tickets, approvals and receipts"
        )
        draft = r.outcome
        assert set(draft) == {"work_id", "version_id", "status"}
        target = dict(work_id=draft["work_id"], version_id=draft["version_id"])
        await verify_draft(lab, cloud, target, raw)
        async with r.connect(login):
            i = Interaction(lab, r, client)
            assert (await i.prepare(action="result")).json() == draft
            await guards(i, save, raw, monkeypatch, note)
            await business(lab, i, monkeypatch, work, approval, target)
            await policies(i, note)
            large = b"# Weekly report\n" + b"line 1\n" * 18722
            large = large.ljust(128 * 1024, b" ")
            assert len(large) == 128 * 1024
            save(large)
            second = await i.review(action="doc", title="周报补充", path="report.md")
            assert second["work_id"] != target["work_id"]
            assert (
                await lab.db.fetchval(
                    "select count(*) from work_versions where status='ready'"
                )
                == 1
            )
            note("128 KiB document created after regrant")
            save(raw)
            await interrupted(i, monkeypatch, note)
            steps = 17 if approval == "manual" else 14
            assert await lab.db.fetchval("select count(*) from reviewed_steps") == steps
            assert (
                await lab.db.fetchval(
                    "select count(distinct operation_id) from reviewed_steps where state='committed'"
                )
                == steps
            )
            assert (
                await lab.db.fetchval(
                    "select count(distinct user_id) from reviewed_steps"
                )
                == 1
            )
            if issuer:
                assert (
                    await issuer.fetchval("select count(*) from write_steps") == steps
                )
            note(f"{steps} committed steps, distinct operation IDs, one author")
            await fault_and_logout(i, cloud, issuer, note)
            await verify_m5_off(cloud, lab.db, issuer)
            note("M5 registrations, grants and events empty before and after M4")
