"""Behavioral checks with real signed decisions and isolated, disposable peers."""

import asyncio
import signal
import time
from contextlib import contextmanager, suppress

from app.direct import internal, state
from app.reviewed import browser, lifecycle
from tests import verify_reviewed_joint as peers

chat = peers.chat


@contextmanager
def paused(child):
    assert child.poll() is None
    child.send_signal(signal.SIGSTOP)
    try:
        yield
    finally:
        child.send_signal(signal.SIGCONT)


async def eventually(check, seconds=22):
    async with asyncio.timeout(seconds):
        while not await check():
            await asyncio.sleep(0.2)


async def watch_first(lab, monkeypatch, raw):
    """Observe before the real handler, never replace a decision or its result."""
    observed = []
    original = browser.decide

    async def observe(db, s, row, session, action, version):
        if action == "confirm" and not observed:
            assert not await lab.db.fetchval(
                """select exists(select from users) or exists(select from works)
                or exists(select from reviewed_steps) or exists(select from write_tokens)
                or exists(select from work_versions) or exists(select from approvals)"""
            )
            assert (
                row.context["payload"]["version"]["files"][0]["content"].encode() == raw
            )
            observed.append(True)
        return await original(db, s, row, session, action, version)

    monkeypatch.setattr(browser, "decide", observe)
    return observed


async def guards(i, save, raw, monkeypatch, note):
    db, r = i.lab.db, i.r
    args = chat.arguments(chat.flows[0])
    before = await db.fetchval("select count(*) from reviewed_steps")
    other = await peers.joint.sign_in(r, i.client, "local", monkeypatch)
    click, view = await i.card(**args)
    assert (
        await click("confirm", version=view["version"], token=other)
    ).status_code == 403
    assert (await click("cancel", version=view["version"])).json()[
        "status"
    ] == "cancelled"
    assert (await click("confirm", version=view["version"])).status_code == 409
    click, view = await i.card(**args)
    save(raw + b"revision 2")
    assert (await click("confirm", version=view["version"])).json()[
        "status"
    ] == "changed"
    save(b"x" * (128 * 1024 + 1))
    assert (await i.prepare(**args)).status_code == 403
    save(raw)
    assert await db.fetchval("select count(*) from reviewed_steps") == before
    assert await db.fetchval("select count(*) from works") == 1
    note(
        "different device denied, cancellation final, changed file and 128 KiB+1 rejected, zero additional steps"
    )


async def policies(i, note):
    r, lab = i.r, i.lab
    db = lab.db
    args = chat.arguments(chat.flows[0])
    before = await db.fetchval("select count(*) from reviewed_steps")
    for family in (True, False):
        click, view = await i.card(**args)
        for enable in (False, True):
            if lab.admin:
                if family:
                    lab.admin(
                        "enable-write" if enable else "revoke-write",
                        str(r.user.id),
                        "draft",
                    )
                else:
                    lab.admin(
                        "restore-delegation" if enable else "revoke-delegation",
                        str(r.user.id),
                    )
            else:
                if family:
                    await lifecycle.change(r.db, lab.site, r.user.id, "draft", enable)
                else:
                    await state.change(
                        r.db, lab.site, r.user.id, "restore" if enable else "revoke"
                    )
                await r.db.commit()
            if not enable:
                assert (await i.prepare(**args)).status_code == 403
                result = await r.lookup()
                if family:
                    assert (
                        result.status_code == 200
                        and result.json()["items"][0]["work_id"] == r.outcome["work_id"]
                    )
                else:
                    assert result.status_code == 403
        old = await click("confirm", version=view["version"])
        assert old.status_code in (403, 409) or old.json()["status"] in (
            "access_denied",
            "changed",
        )
        assert await db.fetchval("select count(*) from reviewed_steps") == before
        click, view = await i.card(**args)
        assert (await click("cancel", version=view["version"])).json()[
            "status"
        ] == "cancelled"
        assert (await r.lookup()).status_code == 200
        note(
            (
                "draft disabled, read retained"
                if family
                else "total revoke blocked read and write"
            )
            + ", restore accepted fresh preview only"
        )


async def fault_and_logout(i, cloud, issuer, note):
    lab, r = i.lab, i.r
    db = lab.db
    args = chat.arguments(chat.flows[0])
    for child in lab.daemons:
        with paused(child):
            assert (await i.prepare(**args)).status_code == 503
            for path in (
                "/api/v1/auth/me",
                "/api/chat/sessions?workspace_id=park",
                "/api/v1/file-shares?workspace=park&path=report.md",
            ):
                res = await i.client.get(
                    path, headers={"Authorization": "Bearer " + r.login}
                )
                assert res.status_code == 200
        assert (await i.prepare(**args)).json()["status"] == "requires_review"
    note(
        "isolated peer pauses: write unavailable, local profile/chats/file-share list 200, fresh preview after resume"
    )
    queue = "identity_outbox" if issuer else "yaji_write_events"
    inbox = "identity_events" if issuer else "write_events"

    async def drained():
        # The direct read and write senders commit acknowledgements independently.
        if not issuer and await cloud.fetchval(
            "select count(*) from direct_events where delivered_at is null or blocked"
        ):
            return False
        if issuer and await issuer.fetchval("select count(*) from identity_jobs"):
            return False
        return not await cloud.fetchval(
            "select count(*) from " + queue + " where delivered_at is null or blocked"
        )

    await eventually(drained)
    received = await db.fetchval("select count(*) from " + inbox)
    active = "select count(*) from write_tokens where revoked_at is null and expires_at>now()"
    assert await db.fetchval(active) > 0
    start = time.monotonic()
    with paused(lab.daemons[-1]):
        response = await i.client.post(
            "/api/v1/auth/logout", headers={"Authorization": "Bearer " + r.login}
        )
        assert response.status_code == 200

        async def attempted():
            if issuer:
                return (
                    await issuer.fetchval(
                        "select count(*) from identity_jobs where attempts>0 and quarantined_at is null"
                    )
                    == 1
                )
            return (
                await cloud.fetchval(
                    "select count(*) from yaji_write_events where attempts>0 and not blocked and delivered_at is null"
                )
                == 1
            )

        await eventually(attempted)
        assert await db.fetchval("select count(*) from " + inbox) == received
        assert await db.fetchval(active) > 0

    async def received_logout():
        return (
            await drained()
            and await db.fetchval("select count(*) from " + inbox) == received + 1
        )

    await eventually(received_logout)
    # Verify local revocation before any protected request can refresh status.
    assert (
        await db.fetchval("select count(*) from write_tokens where revoked_at is null")
        == 0
    )
    assert (
        await db.fetchval(
            "select count(*) from write_tokens where revoked_at is not null and expires_at>now()"
        )
        > 0
    )
    total = await cloud.fetchval("select count(*) from " + queue)
    assert total == received + 1
    if issuer:
        assert await issuer.fetchval("select count(*) from identity_inbox") == total
    else:
        assert await db.fetchval(
            "select received=head and not blocked from write_registrations"
        )
        assert not await cloud.fetchval(
            "select count(*) from direct_events where delivered_at is null or blocked"
        )
        assert await cloud.fetchval(
            "select count(*) from direct_events"
        ) == await db.fetchval("select count(*) from direct_events")
        # The legacy queue is also maintained for 046 rollback but has no central recipient.
        assert not await cloud.fetchval(
            "select count(*) from identity_outbox where attempts>0"
        )
    note(
        f"logout while Yaji paused: durable backlog then {total} sent/received; no pending active-route jobs; tickets revoked before reads in {time.monotonic() - start:.1f}s"
    )


async def reader(stack, r, factory):
    # The paired test fixture starts the read listener only. Run its production sender too.
    worker = asyncio.create_task(internal.worker(r.settings, factory))

    async def stop():
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await worker

    stack.push_async_callback(stop)


async def interrupted(i, monkeypatch, note):
    """Pause the local request before issue, then interrupt only the second step."""
    from app.reviewed import decisions, gateway

    ready, resume = asyncio.Event(), asyncio.Event()
    facts = decisions.facts
    db = i.lab.db
    before = await db.fetchval("select count(*) from reviewed_steps")

    async def wait_at_review(*args, **kwargs):
        ready.set()
        await resume.wait()
        return await facts(*args, **kwargs)

    args = dict(action="doc", title="周报待核对", path="report.md")
    click, view = await i.card(**args)
    with monkeypatch.context() as fault:
        fault.setattr(decisions, "facts", wait_at_review)
        request = asyncio.create_task(click("confirm", version=view["version"]))
        try:
            await asyncio.wait_for(ready.wait(), 5)
            result = await click("withdraw", version=view["version"])
            assert result.json()["status"] == "withdrawn"
        finally:
            resume.set()
            finished = await asyncio.wait_for(request, 10)
        assert finished.json()["status"] == "cancelled"
    assert await db.fetchval("select count(*) from reviewed_steps") == before
    note("withdraw during confirmation via HTTP, no business step executed")

    execute = gateway.execute
    calls = []

    async def stop_version(db, s, row):
        calls.append(row.progress["constraints"]["operation"])
        if calls[-1] == "draft.version":
            raise ConnectionError
        return await execute(db, s, row)

    with monkeypatch.context() as fault:
        fault.setattr(gateway, "execute", stop_version)
        partial = await i.review(status="partial", **args)
    assert calls == ["draft.create", "draft.version"]
    assert partial == {"status": "partial"}
    recovered = await i.prepare(action="result")
    assert recovered.status_code == 200
    partial = recovered.json()
    assert set(partial) == {"status", "work_id"} and partial["status"] == "partial"
    assert (await i.prepare(action="result")).json() == partial
    assert (await i.prepare(**args)).status_code == 403
    assert await db.fetchval("select count(*) from reviewed_steps") == before + 1
    assert (
        await db.fetchval(
            """select count(*) from works w where id=$1 and visibility='private'
        and not exists(select from work_versions where work_id=w.id)""",
            partial["work_id"],
        )
        == 1
    )
    note(
        "draft.version interrupted before issue, one empty private draft kept, original receipt verified, repeat refused"
    )
