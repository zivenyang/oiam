"""Consume an actual manual share request as an independent Yaji administrator."""

import asyncio
import secrets
import ssl
import subprocess
from urllib.parse import urlsplit

import httpx


async def approve(*, db, site, ca_file, bins, rp, work, target, shared):
    """Use only the isolated local acceptance instance and its Web APIs."""
    if (
        urlsplit(site).hostname != "127.0.0.1"
        or not site.startswith("https://")
        or rp["YAJI_PUBLIC_ORIGIN"] != site
        or rp["YAJI_LOCAL_LOGIN"] != "true"
        or rp["YAJI_PUBLISH_REVIEW"] != "manual"
        or rp["YAJI_DATABASE_URL"]
        != f"postgres://test@localhost/rp?host={work}&sslmode=disable"
    ):
        raise ValueError("Expected the disposable manual approval environment")

    assert shared["status"] == "waiting_approval"
    approval = shared["approval_id"]
    wid, vid = target["work_id"], target["version_id"]
    owner = await db.fetchval(
        "select owner_id from works where id=$1 and visibility='private'", wid
    )
    assert owner
    username = "reviewer-" + secrets.token_hex(5)
    password = secrets.token_hex(24)
    await asyncio.to_thread(
        subprocess.run,
        [bins / "yaji-admin", "local-bootstrap", "-username", username],
        input=(password + "\n").encode(),
        cwd=work,
        env=rp,
        timeout=10,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    options = dict(
        base_url=site,
        verify=ssl.create_default_context(cafile=ca_file),
        trust_env=False,
    )
    async with (
        httpx.AsyncClient(**options) as anon,
        httpx.AsyncClient(**options) as admin,
    ):
        version = f"/api/works/{wid}?version=v1.0.0"
        assert (await anon.get(version)).status_code == 404
        admin.headers["Origin"] = site
        login = await admin.post(
            "/api/auth/local/login", json=dict(username=username, password=password)
        )
        assert login.status_code == 200
        session = (await admin.get("/api/auth/session")).json()
        reviewer = session["user"]["id"]
        assert session["user"]["role"] == "admin" and reviewer != owner
        admin.headers["X-CSRF-Token"] = session["csrfToken"]
        try:
            path = f"/api/approvals/{approval}"
            pending = (await admin.get(path)).json()
            assert pending["id"] == approval and pending["status"] == "pending"
            assert pending["requester"]["id"] == owner and pending["targetId"] == wid
            assert pending["action"] == "work.publish"
            reason = {"reason": "核对固定版本与公开范围"}
            decision = await admin.post(path + "/approve", json=reason)
            assert decision.status_code == 200
            assert decision.json()["approval"]["status"] == "consumed"
            assert (await admin.post(path + "/approve", json=reason)).status_code == 409
            assert (
                await db.fetchval(
                    """select count(*) from approvals a join works w on w.id=a.target_id
                   where a.id=$1 and a.requester_id=w.owner_id and w.id=$2 and a.decided_by=$3
                   and a.status='consumed' and a.consumed_at is not null and w.visibility='public'""",
                    approval,
                    wid,
                    reviewer,
                )
                == 1
            )
            public = await anon.get(version)
            assert public.status_code == 200 and public.json()["version"]["id"] == vid
        finally:
            assert (await admin.post("/api/auth/logout", json={})).status_code == 200
