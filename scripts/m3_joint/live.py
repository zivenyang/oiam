"""Synthetic end-to-end checks for the three sibling working trees. Run via m3-joint.sh."""

import asyncio
import contextlib
import json
import logging
import os
import secrets
import ssl
import subprocess as sp
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import asyncpg
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from jose import jwk
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.auth.password import hash_password
from app.database import get_session
from app.main import app
from app.models.user import User
from app.oiam import internal, outbox
from tests import verify_yaji_joint as base
import chat
import checks
import directory
import matrix
import ui

runtime, keys, test_session = base.runtime, base.keys, base.test_session
ROOT = Path(os.environ["M3_ROOT"])
BIN = Path(os.environ["M3_BIN_DIR"])
SUITE = ROOT / "oiam/scripts/m3_joint"
PG = os.environ["M3_PG"]
assert urlsplit(PG).hostname == "127.0.0.1"
EMPTY = dict(collection="works", items=[], next_cursor=None)


def note(label):
    print("\nM3 | " + label, flush=True)


@pytest.fixture
async def test_session_factory():
    sp.run(
        [sys.executable, "-B", "-m", "alembic", "upgrade", "head"],
        check=True,
        env=dict(PATH=os.environ["PATH"], DATABASE_URL_SYNC=PG + "/cloud"),
        stdout=sp.DEVNULL,
    )
    engine = create_async_engine(os.environ["DATABASE_URL"])
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


class Lab:
    def __init__(self, path, r, keys, factory, client, patch):
        self.path, self.r, self.keys, self.factory, self.client = path, r, keys, factory, client
        self.patch = patch
        self.config = r.settings
        self.children = {}
        self.envs = {}
        self.key_index = 0
        self.people = {}
        self.tls = path / "certs"
        self.site = f"https://yaji.localhost:{base.port()}"
        self.issuer = f"https://oiam.localhost:{base.port()}"
        self.cloud = f"https://ai-cloud-auth.localhost:{base.port()}"
        self.api = base.port()
        self.backend = base.port()
        self.private = base.port()
        self.rp_private = base.port()

    def signer(self, index):
        return self.tls / f"client-{index}.pem"

    def public_keys(self, indexes):
        keys = []
        for i in indexes:
            public = jwk.construct(self.keys[i].public_key(), "RS256").to_dict()
            keys.append(dict(public, kid=f"pilot-{i}", use="sig"))
        (self.tls / "gateway.json").write_text(json.dumps(dict(keys=keys)))

    def configure(self, **kwargs):
        for key, value in kwargs.items():
            self.patch.setattr(self.config, key, value)

    async def setup(self, stack):
        c = self.tls
        sp.run([BIN / "oiam/scripts/m2-certs.sh", c], check=True)
        for i, key in enumerate(self.keys):
            self.signer(i).write_bytes(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
        self.public_keys([0])
        for name in ("oiam", "yaji", "ai-cloud-auth", "ai-cloud-yaji"):
            cert = x509.load_pem_x509_certificate((c / f"{name}.pem").read_bytes())
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            assert san.get_values_for_type(x509.UniformResourceIdentifier) == [
                "spiffe://oiam.local/" + name
            ]
        assert (c / "ca.pem").read_bytes() != (c / "public-ca.pem").read_bytes()
        self.trust = ssl.create_default_context(cafile=c / "public-ca.pem")
        self.configure(
            oiam_bridge_enabled=True,
            oiam_issuer=self.issuer,
            oiam_internal_origin=f"https://127.0.0.1:{self.private}",
            oiam_public_origin=self.cloud,
            oiam_listen_host="127.0.0.1",
            oiam_listen_port=0,
            oiam_ca_file=str(c / "ca.pem"),
            oiam_cert_file=str(c / "ai-cloud-auth.pem"),
            oiam_key_file=str(c / "ai-cloud-auth-key.pem"),
            yaji_gateway_cert_file=str(c / "ai-cloud-yaji.pem"),
            yaji_gateway_key_file=str(c / "ai-cloud-yaji-key.pem"),
            yaji_client_key_file=str(self.signer(0)),
            yaji_client_kid="pilot-0",
            yaji_web_sso_enabled=True,
            yaji_base_url=self.site,
            yaji_public_origin=self.site,
            yaji_public_ca_file=str(c / "public-ca.pem"),
        )
        auth = await stack.enter_async_context(await internal.listen(self.config, self.factory))
        self.envs["oiamd"] = dict(
            OIAM_DATABASE_URL=PG + "/issuer?sslmode=disable",
            OIAM_ISSUER=self.issuer,
            OIAM_LISTEN_ADDR=f"127.0.0.1:{urlsplit(self.issuer).port}",
            OIAM_INTERNAL_LISTEN_ADDR=f"127.0.0.1:{self.private}",
            OIAM_AI_CLOUD_ORIGIN=self.cloud,
            OIAM_AI_CLOUD_INTERNAL_ORIGIN=base.origin(auth),
            OIAM_YAJI_INTERNAL_ORIGIN=f"https://127.0.0.1:{self.rp_private}",
            OIAM_DELEGATION_ORIGIN=self.site,
            OIAM_TLS_CERT_FILE=c / "oiam-public.pem",
            OIAM_TLS_KEY_FILE=c / "oiam-public-key.pem",
            OIAM_INTERNAL_CA_FILE=c / "ca.pem",
            OIAM_INTERNAL_CERT_FILE=c / "oiam.pem",
            OIAM_INTERNAL_KEY_FILE=c / "oiam-key.pem",
            OIAM_MASTER_KEY_FILE=c / "master-key",
        )
        self.envs["yajid"] = dict(
            YAJI_DATABASE_URL=PG + "/rp?sslmode=disable",
            YAJI_PUBLIC_ORIGIN=self.site,
            YAJI_ADDR=f"127.0.0.1:{self.backend}",
            YAJI_INTERNAL_ADDR=f"127.0.0.1:{self.rp_private}",
            YAJI_COOKIE_SECURE="true",
            YAJI_OIAM_ISSUER=self.issuer,
            YAJI_OIAM_INTERNAL_ORIGIN=self.config.oiam_internal_origin,
            YAJI_OIAM_SECRET_FILE=c / "client-secret",
            YAJI_OIAM_PUBLIC_CA_FILE=c / "public-ca.pem",
            YAJI_INTERNAL_CA_FILE=c / "ca.pem",
            YAJI_INTERNAL_CERT_FILE=c / "yaji.pem",
            YAJI_INTERNAL_KEY_FILE=c / "yaji-key.pem",
            YAJI_S3_ENDPOINT="http://" + os.environ["MINIO_ENDPOINT"],
            YAJI_S3_ACCESS_KEY=os.environ["MINIO_ACCESS_KEY"],
            YAJI_S3_SECRET_KEY=os.environ["MINIO_SECRET_KEY"],
            YAJI_PREVIEW_ADDR=f"127.0.0.1:{base.port()}",
            YAJI_PREVIEW_ENABLED="false",
            YAJI_SESSION_SECRET=secrets.token_hex(32),
            YAJI_DEV_SEED="false",
            YAJI_WEB_DIST=BIN / "web-dist",
            YAJI_DELEGATION_ENABLED="true",
            YAJI_GATEWAY_JWKS_FILE=c / "gateway.json",
        )
        self.admin("migrate")
        self.admin("register", "yaji", "yaji-web", self.site + "/api/auth/oidc/callback")
        for name in ("issuer", "rp", "cloud"):
            connection = await asyncpg.connect(PG + "/" + name)
            stack.push_async_callback(connection.close)
            setattr(self, name + "_db", connection)
        stack.callback(self.close)
        await self.start("oiamd")
        await self.start("yajid")
        self.spawn(
            "proxy",
            [
                "node",
                SUITE / "edge.cjs",
                c,
                BIN / "frontend-dist",
                self.cloud,
                str(self.api),
                self.site,
                str(self.backend),
            ],
        )
        await self.ready("proxy", urlsplit(self.site).port)
        assert (
            await self.issuer_db.fetchval("select delegation_resource from issuer_config")
            == self.site + "/mcp"
        )
        assert (
            await self.issuer_db.fetchval(
                "select uri from redirect_uris where client_id='yaji-web'"
            )
            == self.site + "/api/auth/oidc/callback"
        )
        assert not await self.issuer_db.fetchval(
            "select count(*) from oauth_clients where id='ai-cloud-yaji'"
        )
        current = await self.issuer_db.fetch(
            "select purpose,public_der from signing_keys where verify_until is null"
        )
        assert {k["purpose"] for k in current} == {"oidc", "delegation"}
        gateway = {
            k.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.PKCS1
            )
            for k in self.keys
        }
        assert len(gateway | {k["public_der"] for k in current}) == 4
        note(
            "PASS callback, four internal URI identities, separate OIDC, delegation and two gateway keys"
        )
        assert await self.issuer_db.fetchval("select count(*) from schema_migrations") == 11
        assert await self.rp_db.fetchval("select max(version) from schema_migrations") == 43
        assert await self.cloud_db.fetchval("select version_num from alembic_version") == "045"
        assert await self.cloud_db.fetchval("select count(*) from alembic_version") == 1
        await matrix.verify_sql(self.issuer_db, ROOT / "oiam/migrations")
        await matrix.verify_sql(self.rp_db, ROOT / "yaji/backend/migrations")
        await self.check_read_only()
        assert self.config.yaji_mcp_mode == "delegated_read" and self.config.auth_session_tracking
        note("PASS 045 / 011 / 0043, delegated_read, web SSO, fixed resource, dual CA, pilot-0")

        async def session():
            async with self.factory() as db:
                yield db

        app.dependency_overrides[get_session] = session
        sender = asyncio.create_task(outbox.deliver_forever(self.config, self.factory))
        stack.push_async_callback(cancel, sender)
        self.ws = await stack.enter_async_context(chat.transport(self.r, self.factory, self.patch))

    async def check_read_only(self):
        assert not await self.issuer_db.fetchval(
            "select exists(select from write_policies where enabled) "
            "or exists(select from write_reviews) "
            "or exists(select from delegation_requests where decision_hash is not null)"
        )

    def admin(self, *args):
        env = dict(self.envs["oiamd"])
        if args[0] == "register":
            env["OIAM_CLIENT_SECRET_FILE"] = self.tls / "client-secret"
        sp.run([BIN / "oiam-admin", *args], env=env, cwd=self.path, check=True, stdout=sp.DEVNULL)

    def spawn(self, name, command, env=None):
        self.children[name] = sp.Popen(
            command, cwd=self.path, env=env or dict(PATH=os.environ["PATH"]), stdout=sp.DEVNULL
        )

    async def ready(self, name, port):
        async with asyncio.timeout(16):
            while True:
                assert self.children[name].poll() is None, name
                try:
                    _, writer = await asyncio.open_connection("127.0.0.1", port)
                except OSError:
                    await asyncio.sleep(0.1)
                    continue
                writer.close()
                return

    async def start(self, name):
        self.stop(name)
        self.spawn(name, [BIN / name], self.envs[name])
        await self.ready(name, self.private if name == "oiamd" else self.backend)

    def stop(self, name):
        proc = self.children.pop(name, None)
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()

    def close(self):
        for name in list(self.children):
            self.stop(name)

    async def local(self, name, admin=False):
        pwd = secrets.token_hex(16) + "Xy9!"
        user = (
            self.r.user
            if name == "pilot"
            else User(username=name, email=name + "@example.com", role="admin" if admin else "user")
        )
        user.password_hash = hash_password(pwd)
        self.r.db.add(user)
        await self.r.db.commit()
        self.people[name] = dict(username=name, password=pwd)
        if not admin:
            self.allow(user.id)
        return user.id, await self.login(name)

    def allow(self, uid):
        self.admin("grant", "yaji", str(uid))
        self.config.yaji_mcp_pilot_users = (*self.config.yaji_mcp_pilot_users, uid)

    async def login(self, name):
        resp = await self.client.post(
            "/api/v1/auth/login", json=dict(**self.people[name], auth_type="local")
        )
        assert resp.status_code == 200
        return resp.json()["access_token"]

    def browser(self):
        return httpx.AsyncClient(verify=self.trust, trust_env=False)

    async def web(self, browser, login):
        return await base.webpage(browser, self.client, self.site, self.issuer, self.cloud, login)


async def cancel(task):
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def first(lab):
    db = lab.rp_db
    uid, login = await lab.local("pilot")
    assert await db.fetchval("select count(*) from users") == 0
    assert await db.fetchval("select count(*) from sessions") == 0
    assert await lab.cloud_db.fetchval("select count(*) from asset_bindings") == 0
    note("START WebSocket: 我在雅集有哪些作品？ users=0 Web=0 bindings=0")
    async with lab.ws.connect(login):
        assert await lab.ws.lookup() == EMPTY
        assert await db.fetchval("select count(*) from sessions") == 0
        assert await db.fetchval("select count(*) from oauth_tokens") == 0
        member = await db.fetchval("select id from users where subject=$1 and role='member'", uid)
        assert member and await db.fetchval("select count(*) from users") == 1
        assert (
            await db.fetchval("select count(*) from delegation_tokens where user_id=$1", member)
            == 1
        )
        assert (
            await lab.issuer_db.fetchval(
                "select count(*) from delegation_requests where issued and subject=$1", uid
            )
            == 1
        )
        await lab.ws.finish()
        note(
            "PASS Agent yaji_lookup -> real gateway -> oiam -> Yaji: empty items, users=1 Web=0 OAuth=0"
        )
        await db.execute(
            "insert into works(id,owner_id,title,slug,kind,created_at,updated_at) values('wk_local',$1,'私稿','demo','doc',now(),now())",
            member,
        )
        await db.execute(
            "insert into work_versions(id,work_id,semver,status,digest,created_at) values('ver_local','wk_local','1.0.0','ready','test',now())"
        )
    async with lab.ws.connect(login):
        assert (await lab.ws.lookup())["items"] == [
            dict(work_id="wk_local", visibility="private", drafts=1, default_version_id=None)
        ]
        async with lab.browser() as b:
            assert await lab.web(b, login) == member
        await checks.same(lab, uid, member)
        note("PASS new chat turn: owner private card, no title or body, MCP first then Web matches")
    await lab.ws.check_reconnect(login, await lab.login("pilot"))
    note("PASS detach/reconnect, secondary device, finished turn, automation denied")


@pytest.mark.timeout(540)
async def test_live(runtime, keys, client, test_session_factory, monkeypatch):
    logging.disable(logging.CRITICAL)
    with tempfile.TemporaryDirectory(dir=BIN) as temp:
        lab = Lab(Path(temp), runtime, keys, test_session_factory, client, monkeypatch)
        async with contextlib.AsyncExitStack() as stack:
            try:
                await run(lab, stack)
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


async def run(lab, stack):
    await lab.setup(stack)
    await first(lab)
    deadline = await checks.deadline_start(lab)
    await checks.ordering(lab)
    await checks.pagination(lab)
    await checks.protocol(lab)
    await checks.lifecycle(lab)
    await directory.verify(lab)
    await ui.verify(lab)
    await checks.drained(lab)
    await checks.outages(lab)
    await checks.deadline_end(lab, deadline)
    await checks.flags(lab)
    await checks.summary(lab)
    # 0042 adds credential provenance. An oiam-only run must not mint local or direct grants.
    for table in ("sessions", "delegation_tokens", "oauth_tokens"):
        total, bound = await lab.rp_db.fetchrow(
            "select count(*), count(*) filter (where i.source='oiam' and i.issuer=$1 "
            "and i.user_id=t.user_id and i.retired_at is null) "
            f"from {table} t left join user_identities i on i.id=t.identity_id",
            lab.issuer,
        )
        assert total == bound and total > 0, table
    assert not await lab.rp_db.fetchval("select exists(select from direct_events)")
    assert not await lab.cloud_db.fetchval("select exists(select from direct_events)")
    note(
        "PASS Web, independent OAuth and delegated tokens bound to oiam identities, direct queues empty"
    )
    await lab.check_read_only()
    note("PASS migration checksums, M4 disabled at start and finish, no write decisions")
