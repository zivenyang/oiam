"""Exercise two actual enterprise RPs, with one loopback OP and real Yaji OAuth.

Use enterprise35.sh. Only the OP, artifact storage startup probe and the
process/model side of the chat harness are simulated.
"""

import asyncio
import base64
import json
import logging
import os
import secrets
import ssl
import subprocess
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from unittest.mock import AsyncMock, patch

import asyncpg
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jose import jwt
from sqlalchemy import select

from app.auth.jwt import decode_access_token
from app.auth.password import hash_password
from app.database import get_session
from app.direct import internal, provider
from app.direct.config import Enterprise
from app.main import app
from app.models.user_identity import UserIdentity
from app.services import yaji_gateway, yaji_proposals
from app.services.oauth_state import pkce_challenge
from tests import test_direct_identity as direct
from tests import verify_direct_yaji as dual
from tests import verify_yaji_joint as joint
from tests.verify_independent_browser import live, pin

runtime, signing, work = dual.runtime, dual.signing, dual.work
test_session_factory, test_session = dual.test_session_factory, dual.test_session
B = Path(os.environ["M3_BIN_DIR"])
pytestmark = [pytest.mark.integration, pytest.mark.timeout(105)]
CLOUD_SUB = "cloud:User-A"
RP_SUB = "works:User-A"


def note(label):
    print("\nENTERPRISE35 " + label, flush=True)


class Directory:
    """The same directory identity receives a distinct, non-UUID subject per RP."""

    def __init__(self, folder, issuer, cloud, site):
        self.issuer = issuer
        self.password = {key: secrets.token_urlsafe(32) for key in ("cloud", "works")}
        self.redirect = {
            "cloud": cloud + "/api/v1/auth/enterprise/callback",
            "works": site + "/api/auth/oidc/callback",
        }
        self.secret = {}
        for name, value in self.password.items():
            path = folder / ("secret-" + name)
            path.write_text(value)
            self.secret[name] = str(path)
        self.sub = {"cloud": CLOUD_SUB, "works": RP_SUB}
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = direct.write_key(folder / "company.pem", key)
        self.signins = 0
        self.exchanges = []
        self.app = FastAPI()
        pending, codes = {}, {}
        cookie = secrets.token_urlsafe()
        prefix = urlsplit(issuer).path

        @self.app.get(prefix + "/.well-known/openid-configuration")
        async def metadata():
            return dict(
                issuer=issuer,
                authorization_endpoint=issuer + "/authorize",
                token_endpoint=issuer + "/token",
                jwks_uri=issuer + "/jwks",
                response_types_supported=["code"],
                subject_types_supported=["pairwise"],
                id_token_signing_alg_values_supported=["RS256"],
                code_challenge_methods_supported=["S256"],
                token_endpoint_auth_methods_supported=["client_secret_basic"],
                authorization_response_iss_parameter_supported=True,
            )

        @self.app.get(prefix + "/jwks")
        async def keys():
            return dict(keys=[provider.public_key(pem, "test-company")])

        def approved(params):
            code = secrets.token_urlsafe()
            codes[code] = params
            return RedirectResponse(
                params["redirect_uri"]
                + "?"
                + urlencode(dict(code=code, state=params["state"], iss=issuer)),
                303,
            )

        @self.app.get(prefix + "/authorize")
        async def authorize(request: Request):
            q = dict(request.query_params)
            assert q["redirect_uri"] == self.redirect[q["client_id"]]
            assert (
                q["response_type"] == "code"
                and q["scope"] == "openid"
                and q["code_challenge_method"] == "S256"
            )
            assert q["code_challenge"] and q["state"] and q["nonce"]
            if request.cookies.get("__Host-directory") == cookie:
                return approved(q)
            handle = secrets.token_urlsafe()
            pending[handle] = q
            return HTMLResponse(
                f'<form method="post" action="{prefix}/signin"><input type="hidden" name="handle" value="{handle}"><button>Synthetic enterprise sign-in</button></form>'
            )

        @self.app.post(prefix + "/signin")
        async def signin(request: Request):
            result = approved(pending.pop((await request.form())["handle"]))
            result.set_cookie(
                "__Host-directory", cookie, secure=True, httponly=True, samesite="lax"
            )
            self.signins += 1
            return result

        @self.app.post(prefix + "/token")
        async def token(request: Request):
            form = await request.form()
            q = codes.pop(form["code"])
            client = q["client_id"]
            basic = base64.b64encode(f"{client}:{self.password[client]}".encode()).decode()
            assert request.headers.get("authorization") == "Basic " + basic
            assert (
                form["grant_type"] == "authorization_code"
                and form["redirect_uri"] == self.redirect[client]
            )
            assert pkce_challenge(form["code_verifier"]) == q["code_challenge"]
            now = int(time.time())
            claims = dict(
                iss=issuer,
                sub=self.sub[client],
                aud=client,
                nonce=q["nonce"],
                iat=now,
                exp=now + 60,
            )
            self.exchanges.append(client)
            return dict(
                access_token=secrets.token_urlsafe(),
                token_type="Bearer",
                id_token=jwt.encode(
                    claims, key, algorithm="RS256", headers={"kid": "test-company"}
                ),
            )

    async def login(self, c, owner=None):
        import re

        origin = self.redirect["cloud"].split("/api/")[0]
        headers = {"Origin": origin}
        if owner:
            headers["Authorization"] = "Bearer " + owner
        base = origin + "/api/v1/auth/enterprise"
        res = await c.post(
            base + "/start", json={"intent": "bind" if owner else "login"}, headers=headers
        )
        assert res.status_code == 200
        approval = await c.get(res.json()["authorize_url"])
        if approval.status_code == 200:
            handle = re.search('name="handle" value="([^"]+)"', approval.text)[1]
            approval = await c.post(self.issuer + "/signin", data={"handle": handle})
        assert approval.status_code == 303
        query = urlsplit(approval.headers["location"]).query
        return await c.post(base + "/finish", headers=headers, json={"params": "?" + query})


async def chrome(cloud, site, op, *certs):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR")}
    options = dict(
        cloud=cloud,
        site=site,
        op=op,
        pins=",".join(map(pin, certs)),
        playwright=str(B / "ai-cloud/frontend/node_modules/playwright-core"),
    )
    child = await asyncio.create_subprocess_exec(
        "node",
        Path(__file__).with_suffix(".cjs"),
        env=env,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(55):
            _, err = await child.communicate(json.dumps(options).encode())
        if child.returncode and err.strip() in {
            b"launch",
            b"cloud-login",
            b"yaji-sso",
            b"oauth-register",
            b"oauth-approve",
            b"oauth-deny",
            b"oauth-exchange",
        }:
            note("FAIL Chrome " + err.decode().strip())
        assert child.returncode == 0
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()


async def run(r, work, signing, client, monkeypatch, factory):
    s = r.settings
    assert not s.oiam_bridge_enabled and not s.oiam_issuer
    r.password = secrets.token_urlsafe(24)
    r.user.password_hash = hash_password(r.password)
    await r.db.commit()
    cert = direct.certificate_factory(work / "public")
    webcert, rpcert, opcert = cert("localhost"), cert("127.0.0.1"), cert("enterprise.localhost")
    wc, backend, op_port = joint.port(), joint.port(), joint.port()
    cloud = f"https://localhost:{wc}"
    company = f"https://enterprise.localhost:{op_port}"

    async def proxy(reader, writer):
        other, send = await asyncio.open_connection("127.0.0.1", backend)
        await asyncio.gather(joint.relay(reader, send), joint.relay(other, writer))

    async def sessions():
        async with factory() as db:
            yield db

    app.dependency_overrides[get_session] = sessions

    def write(name, data):
        path = work / name
        path.write_text(json.dumps(data))
        return str(path)

    async with (
        await asyncio.start_server(proxy, "127.0.0.1", 0, ssl=direct.public_server(rpcert)) as edge,
        await asyncio.start_server(joint.bucket, "127.0.0.1", 0) as storage,
    ):
        site = joint.origin(edge)
        op = Directory(work, company + "/tenant/blue", cloud, site)
        ent = Enterprise(
            issuer=op.issuer,
            public_origin=cloud,
            client_id="cloud",
            secret_file=op.secret["cloud"],
            ca_file=opcert.ca_file,
        )
        monkeypatch.setattr(s, "enterprise_oidc", ent)
        monkeypatch.setattr(s, "yaji_mcp_mode", "oauth")
        monkeypatch.setattr(s, "yaji_base_url", site)
        monkeypatch.setattr(s, "yaji_public_origin", site)
        monkeypatch.setattr(s, "yaji_web_provider", "company")
        monkeypatch.setattr(s, "yaji_public_ca_file", rpcert.ca_file)
        assert not s.yaji_direct
        settings = dict(
            id="company",
            label="Company",
            issuer=op.issuer,
            web_client="works",
            secret_file=op.secret["works"],
            public_ca_file=opcert.ca_file,
            subjects=[RP_SUB],
            provision=True,
            authorization_endpoint=op.issuer + "/authorize",
            oidc_token_endpoint=op.issuer + "/token",
            oidc_jwks=op.issuer + "/jwks",
        )
        env = dict(
            YAJI_DATABASE_URL=f"postgres://test@localhost/rp?host={work}&sslmode=disable",
            YAJI_PUBLIC_ORIGIN=site,
            YAJI_ADDR=f"127.0.0.1:{backend}",
            YAJI_COOKIE_SECURE="true",
            YAJI_S3_ENDPOINT=joint.origin(storage).replace("https:", "http:"),
            YAJI_S3_ACCESS_KEY=secrets.token_hex(12),
            YAJI_S3_SECRET_KEY=secrets.token_hex(32),
            YAJI_PREVIEW_ADDR=f"127.0.0.1:{joint.port()}",
            YAJI_PREVIEW_ENABLED="false",
            YAJI_SESSION_SECRET=secrets.token_hex(32),
            YAJI_LOCAL_LOGIN="true",
            YAJI_PROVIDERS_FILE=write("providers", [settings]),
            YAJI_WEB_DIST=str(B / "web-dist"),
        )
        assert all("OIAM" not in k for k in env)

        async def start():
            child = subprocess.Popen(
                [B / "yajid"],
                env=env,
                cwd=work,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                async with asyncio.timeout(12):
                    while True:
                        assert child.poll() is None
                        try:
                            _, writer = await asyncio.open_connection("127.0.0.1", backend)
                            writer.close()
                            return child
                        except OSError:
                            await asyncio.sleep(0.06)
            except BaseException:
                child.terminate()
                child.wait(timeout=10)
                raise

        def admin(*args, stdin=None):
            return subprocess.run(
                [joint.ROOT / "yaji-admin", *args],
                env=env,
                cwd=work,
                input=stdin,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            ).returncode

        @app.get("/login")
        @app.get("/console")
        async def frontend():
            return FileResponse(B / "frontend-dist/index.html")

        app.mount("/", StaticFiles(directory=B / "frontend-dist"))
        async with (
            live(app, wc, webcert),
            live(op.app, op_port, opcert),
            httpx.AsyncClient(
                verify=ssl.create_default_context(cafile=opcert.ca_file), trust_env=False
            ) as c,
        ):
            local = await joint.sign_in(r, client, "local", monkeypatch)
            assert (await op.login(c, local)).json() == dict(bound=True)
            login = (await op.login(c)).json()["access_token"]
            claims = decode_access_token(login)
            assert claims.user_id == r.user.id
            assert (await r.db.get(direct.AuthSession, claims.sid)).method == "oidc"
            assert (
                await r.db.scalar(
                    select(UserIdentity.user_id).where(
                        UserIdentity.issuer == op.issuer, UserIdentity.subject == CLOUD_SUB
                    )
                )
                == r.user.id
            )
            await r.db.commit()
            note("PASS explicit enterprise binding retains cloud UUID and logs in using oidc")
            db = await asyncpg.connect(user="test", database="rp", host=str(work))
            child = await start()
            try:
                assert await db.fetchval("select max(version) from schema_migrations") == 44
                assert not await db.fetchval("select count(*) from users")
                previous = op.signins
                op.exchanges.clear()
                await chrome(cloud, site, company, webcert, rpcert, opcert)
                assert op.signins == previous + 1 and op.exchanges == ["cloud", "works"]
                member = await db.fetchval(
                    "select user_id from user_identities where issuer=$1 and subject=$2 and source='oidc'",
                    op.issuer,
                    RP_SUB,
                )
                assert (
                    member
                    and CLOUD_SUB != RP_SUB
                    and await db.fetchval("select count(*) from users") == 1
                )
                note(
                    "PASS Chrome: one OP login, two real RPs, path issuer, pairwise non-UUID sub, standard claims only"
                )
                note(
                    "PASS independent Yaji OAuth consent: denial no code, approval code + PKCE, MCP whoami matches Web"
                )
                assert not await db.fetchval("select count(*) from trusted_clients where enabled")
                async with r.connect(login):
                    assert (await r.lookup()).json()["detail"]["code"] == "authorize"
                    await r.coordinator.project(dict(type="done", turn_id=r.turn))

                assert not await db.fetchval("select count(*) from delegation_tokens")
                note("PASS enterprise Web alone gives no delegated read")
                child.terminate()
                await asyncio.to_thread(child.wait, timeout=10)

                monkeypatch.setitem(direct.CLOUD, "issuer", cloud + "/api/id")

                receiver = direct.registration(
                    work, signing, s, r.user.id, site, rpcert, monkeypatch
                )
                reg = s.yaji_direct
                subjects = list(reg.subjects.values())
                reader = dict(
                    client_id=reg.client_id,
                    subjects=subjects,
                    resource=site + "/mcp",
                    token_endpoint=site + "/oauth/token",
                    client_jwks_file=write(
                        "reader",
                        dict(keys=[provider.public_key(s.yaji_client_key_file, s.yaji_client_kid)]),
                    ),
                )
                status = f"https://localhost:{reg.listen_port}" + internal.BASE
                pair = dict(
                    listen="127.0.0.1:" + str(urlsplit(reg.events_origin).port),
                    source_dns=reg.source_dns,
                    receiver_dns=reg.receiver_dns,
                    status=status + "access-status",
                    reconcile=status + "reconcile",
                    events=reg.events_origin + internal.BASE + "identity-events",
                    **vars(receiver),
                    clients=[reader],
                    user_jwks_file=write(
                        "user", dict(keys=[provider.public_key(reg.user_key_file, reg.user_kid)])
                    ),
                )
                linked = dict(
                    id=s.yaji_web_provider,
                    label="Cloud",
                    issuer=reg.issuer,
                    web_client=reg.web_client,
                    secret_file=reg.web_secret_file,
                    public_ca_file=webcert.ca_file,
                    subjects=subjects,
                    provision=False,
                    authorization_endpoint=reg.issuer + "/authorize",
                    oidc_token_endpoint=reg.issuer + "/token",
                    oidc_jwks=reg.issuer + "/jwks",
                    direct=pair,
                )
                env.update(
                    YAJI_DIRECT_ENABLED="true",
                    YAJI_PROVIDERS_FILE=write("providers", [settings, linked]),
                )
                async with await internal.activate(s, factory):
                    child = await start()
                    async with r.connect(login):
                        with (
                            patch.object(
                                yaji_gateway, "_access_token", new_callable=AsyncMock
                            ) as prior,
                            patch.object(
                                yaji_proposals, "yaji_connection", new_callable=AsyncMock
                            ) as connection,
                        ):
                            denied = await r.lookup()
                            assert denied.status_code == 403
                            assert denied.json()["detail"]["code"] == "access_denied"
                            note("PASS unbound direct lookup returns 403 access_denied")
                            prior.assert_not_called()
                            connection.assert_not_called()
                        assert not await db.fetchval("select count(*) from delegation_tokens")
                        assert (
                            admin(
                                "bind",
                                "-member",
                                member,
                                "-provider",
                                s.yaji_web_provider,
                                "-subject",
                                subjects[0],
                            )
                            == 0
                        )
                        assert (
                            admin(
                                "local-create",
                                "-username",
                                "unrelated",
                                stdin=secrets.token_urlsafe(32).encode(),
                            )
                            == 0
                        )
                        other = await db.fetchval("select id from users where username='unrelated'")
                        assert other and other != member
                        assert (
                            admin(
                                "bind",
                                "-member",
                                other,
                                "-provider",
                                s.yaji_web_provider,
                                "-subject",
                                subjects[0],
                            )
                            != 0
                        )
                        assert (
                            await db.fetchval(
                                "select user_id from user_identities where issuer=$1 and subject=$2 and enabled",
                                reg.issuer,
                                subjects[0],
                            )
                            == member
                        )
                        page = await r.lookup()
                        assert page.status_code == 200
                        assert page.json() == dict(collection="works", items=[], next_cursor=None)
                        assert (
                            await db.fetchval(
                                "select user_id from delegation_tokens where revoked_at is null"
                            )
                            == member
                        )
                        note(
                            "PASS registered direct read denied before binding, no old OAuth fallback, conflicting member denied"
                        )
                        await db.execute(
                            "insert into works(id,owner_id,title,slug,kind,created_at,updated_at) values('wk_ent',$1,'private','demo','doc',now(),now())",
                            member,
                        )
                        assert (await r.lookup()).json()["items"] == [
                            dict(
                                work_id="wk_ent",
                                visibility="private",
                                drafts=0,
                                default_version_id=None,
                            )
                        ]
                        assert (
                            await db.fetchval(
                                "select count(*) from user_identities where user_id=$1 and enabled",
                                member,
                            )
                            == 2
                        )
                        note(
                            "PASS explicit Yaji administrator binding, verified cloud OIDC login and direct MCP share original Web member and private work"
                        )
                        assert (
                            admin(
                                "unbind",
                                "-member",
                                member,
                                "-provider",
                                s.yaji_web_provider,
                                "-subject",
                                subjects[0],
                            )
                            == 0
                        )
                        assert not await db.fetchval(
                            "select count(*) from delegation_tokens where revoked_at is null"
                        )
                        assert (await r.lookup()).status_code == 403
                        assert (
                            await db.fetchval(
                                "select count(*) from sessions s join user_identities i on s.identity_id=i.id where i.source='oidc' and s.user_id=$1 and s.revoked_at is null",
                                member,
                            )
                            == 1
                        )
                        assert (
                            await db.fetchval(
                                "select count(*) from oauth_tokens t join user_identities i on t.identity_id=i.id where i.source='oidc' and t.user_id=$1 and t.revoked_at is null",
                                member,
                            )
                            == 2
                        )
                        await r.coordinator.project(dict(type="done", turn_id=r.turn))
                        note(
                            "PASS direct unbind invalidates delegated tokens; enterprise Web and independent OAuth rows remain active"
                        )
                assert not await db.fetchval("select exists(select from write_registrations)")
                assert not await db.fetchval("select exists(select from reviewed_steps)")
            finally:
                if child.poll() is None:
                    child.terminate()
                    await asyncio.to_thread(child.wait, timeout=10)
                await db.close()


async def test_enterprise(runtime, work, signing, client, monkeypatch, test_session_factory):
    logging.disable(logging.CRITICAL)
    try:
        await run(runtime, work, signing, client, monkeypatch, test_session_factory)
    except Exception as error:
        tb = error.__traceback__
        while tb:
            if tb.tb_frame.f_code.co_filename == __file__:
                note(
                    f"FAIL {type(error).__name__} {tb.tb_frame.f_code.co_name} line {tb.tb_lineno}"
                )
            tb = tb.tb_next
        raise
