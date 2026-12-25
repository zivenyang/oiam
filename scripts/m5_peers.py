"""Isolated M5 acceptance. The identity source and art adapter are synthetic."""

import concurrent.futures
import contextlib
import importlib.util
import json
import os
import pty
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))
import common as wire


def module(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "examples" / ("example-" + name + ".py")
    )
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


assistant = module("assistant")
knowledge = module("knowledge")
USER = "00000000-0000-4000-8000-000000000001"
SECOND = USER[:-1] + "2"
A = "ai-cloud"
B = "example-assistant"
SOURCE = "spiffe://oiam.local/ai-cloud-auth"


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "https://127.0.0.1:" + str(sock.getsockname()[1])


def put(name, data):
    if type(data) is dict:
        data = wire.dump(data).encode()
    Path(name).write_bytes(data)
    return str(Path(name).resolve())


def private(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def certificate(name, uri=None, ca=None):
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    stamp = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(who)
        .issuer_name(ca[0].subject if ca else who)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(stamp - timedelta(minutes=1))
        .not_valid_after(stamp + timedelta(hours=2))
        .add_extension(
            x509.BasicConstraints(ca=not ca, path_length=None), critical=True
        )
    )
    if ca:
        import ipaddress

        names = [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        usages = [ExtendedKeyUsageOID.SERVER_AUTH]
        if uri:
            names.append(x509.UniformResourceIdentifier(uri))
            usages.append(ExtendedKeyUsageOID.CLIENT_AUTH)
        cert = cert.add_extension(
            x509.SubjectAlternativeName(names), False
        ).add_extension(x509.ExtendedKeyUsage(usages), False)
    else:
        cert = cert.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            True,
        )
    cert = cert.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
    )
    cert = cert.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(
            (ca[1] if ca else key).public_key()
        ),
        False,
    )
    cert = cert.sign(ca[1] if ca else key, hashes.SHA256())
    file = put(name + ".pem", cert.public_bytes(serialization.Encoding.PEM))
    if not ca:
        return cert, key, file
    return dict(cert=file, key=put(name + ".key", private(key)), ca=ca[2])


def signing(name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.pop("key_ops", None)
    return put(name + ".key", private(key)), put(
        name + ".json", dict(keys=[dict(jwk, kid=name, alg="RS256", use="sig")])
    )


def wait_for(check):
    limit = time.monotonic() + 12
    while time.monotonic() < limit:
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError("timeout waiting for peer or event")


def reject(fn, *codes):
    try:
        fn()
    except wire.Failure as exc:
        assert exc.code in codes, exc.code
        return
    raise AssertionError("unexpected authorization")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=12)


class Art(knowledge.Resource):
    """Synthetic projection only. No Yaji business logic."""

    profile = "yaji-read-1"
    identity_tool = "yaji_whoami"
    tools = {"yaji:read": "yaji_list_my_works"}


class Lab:
    def __init__(self, stack, mode):
        self.stack = stack
        self.mode = mode
        self.pub = certificate("public")
        self.ca = certificate(mode)
        self.issuer = port()
        self.oa = port()
        self.peers = {}
        self.origins = {}
        self.private = {}
        self.issuer_proc = None

    def setup(self, folder):
        self.folder = folder
        self.source = certificate("source", SOURCE, self.ca)
        self.auth = certificate("issuer", wire.CENTRAL, self.ca)
        public = certificate("issuer-public", None, self.pub)
        source_origin = port()
        stamp = wire.now() - 2

        def session(path, obj, peer, h):
            assert path == "/internal/v1/session-status" and peer == wire.CENTRAL
            ref = obj["login_sid"]
            if ref not in ("first", "second", "other"):
                return dict(active=False, checked_at=wire.now())
            return dict(
                active=True,
                sub=SECOND if ref == "other" else USER,
                login_sid=ref,
                auth_time=stamp,
                expires_at=stamp + 3600,
                subject_version=1,
                method="local",
                checked_at=wire.now(),
            )

        self.stack.callback(
            wire.serve(self.source, source_origin, session, True).shutdown
        )
        self.env = dict(
            OIAM_DATABASE_URL=os.environ.pop("OIAM_DATABASE_URL"),
            OIAM_ISSUER=self.issuer,
            OIAM_MASTER_KEY_FILE=put("master", os.urandom(32).hex().encode()),
            OIAM_M5="1",
            OIAM_TLS_CERT_FILE=public["cert"],
            OIAM_TLS_KEY_FILE=public["key"],
            OIAM_LISTEN_ADDR=self.issuer[8:],
            OIAM_INTERNAL_LISTEN_ADDR=self.oa[8:],
            OIAM_INTERNAL_CA_FILE=self.ca[2],
            OIAM_INTERNAL_CERT_FILE=self.auth["cert"],
            OIAM_INTERNAL_KEY_FILE=self.auth["key"],
            OIAM_AI_CLOUD_ORIGIN=port(),
            OIAM_AI_CLOUD_INTERNAL_ORIGIN=source_origin,
        )
        self.admin("migrate")
        for client in (A, B):
            self.admin("m5-client", client)
            self.admin("m5-client-state", client, "on")
        self.restart(True)

    def restart(self, enabled):
        if self.issuer_proc:
            stop(self.issuer_proc)
        env = dict(self.env, OIAM_M5=str(int(enabled)))
        if not enabled:
            env["OIAM_YAJI_INTERNAL_ORIGIN"] = port()
        p = subprocess.Popen(
            [self.folder / "oiamd"], env=env, stderr=subprocess.DEVNULL
        )
        self.stack.callback(stop, p)
        self.issuer_proc = p

        def ready():
            assert p.poll() is None, "daemon stopped"
            with socket.create_connection(wire.address(self.issuer), 0.3):
                return True

        wait_for(ready)

    def admin(self, *args):
        proc = subprocess.run(
            [self.folder / "oiam-admin", *args], env=self.env, capture_output=True
        )
        assert proc.returncode == 0, (args[0], proc.stderr)
        if proc.stdout:
            return json.loads(proc.stdout)

    def resource(self, i, clients, *, prepare_only=False):
        art = i == "art"
        profile, scope = (
            ("yaji-read-1", "yaji:read")
            if art
            else ("knowledge-read-1", "knowledge:list")
        )
        service = "yaji" if art else "knowledge"
        origin = port()
        self.origins[i] = origin
        internal = port()
        self.private[i] = internal
        if self.mode == "central":
            self.admin("m5-instance", i, service, service, origin, internal)
            self.admin("m5-instance-state", i, "on")
            self.admin("m5-capability", i, profile, scope)
            if not art:
                self.admin("m5-capability", i, profile, "knowledge:search")
            for sub in (USER, SECOND):
                self.admin("grant", service, sub)
        regs = []
        for client in clients:
            t = dict(
                version=wire.VERSION,
                mode=self.mode,
                iss=self.issuer,
                client_id=client,
                instance_id=i,
                resource=origin + "/mcp",
                profile=profile,
                scope=scope,
            )
            name = i + "-" + client
            key, pub = signing(name)
            cfg = dict(
                target=t,
                authority=self.oa,
                public_ca=self.pub[2],
                client_key=key,
                client_kid=name,
                password_file=put(name + ".pass", os.urandom(32).hex().encode()),
            )
            if self.mode == "central":
                cfg.update(
                    certificate(
                        name + "-tls",
                        "spiffe://oiam.local/m5/client/" + client,
                        self.ca,
                    )
                )
                self.admin("m5-edge", client, i)
                self.admin("m5-edge-state", client, i, "on")
                self.admin("m5-policy", USER, client, i, profile, scope, "on")
            else:
                cfg.update(certificate(name + "-tls", wire.DIRECT, self.ca))
                cfg.update(
                    sub="local-user",
                    internal=internal,
                    database=name + ".db",
                    user_key=signing(name + "-user")[0],
                    user_kid=name + "-user",
                )
            self.peers[client, i] = cfg
            members = (
                {USER: i + "-01", SECOND: i + "-02"}
                if self.mode == "central"
                else {"local-user": i + "-01"}
            )
            reg = dict(
                target=t.copy(), authority=self.oa, client_jwks=pub, members=members
            )
            regs.append(reg)
            if not art:
                regs.append(dict(reg, target=dict(t, scope="knowledge:search")))
        tls = certificate(i + "-public", None, self.pub)
        cfg = dict(
            certificate(i, wire.resource_peer(t), self.ca),
            resource=origin + "/mcp",
            instance_id=i,
            internal=internal,
            public_cert=tls["cert"],
            public_key=tls["key"],
            database=i + ".db",
            registrations=regs,
            documents=[
                dict(id="d1", title="Alpha", body="MCP", members=[i + "-01"]),
                dict(id="d2", title="Beta", body="MCP", members=[i + "-02"]),
            ],
        )
        if prepare_only:
            return cfg
        if art:
            self.art = Art(cfg)
            self.art.start()
            self.stack.callback(self.art.private.shutdown)
            self.stack.callback(self.art.public.shutdown)
        else:
            self.start_kb(i, cfg)
        return cfg

    def start_kb(self, i, cfg):
        path = put(i + ".json", cfg)
        p = subprocess.Popen(
            [sys.executable, "-B", "example-knowledge.py", path],
            stdout=subprocess.PIPE,
            text=True,
        )
        self.stack.callback(stop, p)
        assert (
            select.select([p.stdout], [], [], 8)[0]
            and p.stdout.readline().strip() == "ready"
        )
        if i == "kb":
            self.kb = p

    def context(self, cfg, interaction, login="first"):
        return wire.post(
            self.source,
            self.oa,
            wire.PREFIX + "contexts",
            dict(cfg["target"], interaction_id=interaction, login_sid=login),
            wire.CENTRAL,
            {"Idempotency-Key": wire.random_id()},
        )["context_code"]

    def issue(self, cfg, login="first"):
        interaction = wire.random_id()
        return assistant.issue(cfg, interaction, self.context(cfg, interaction, login))

    def read(self, cfg, login="first", args=None):
        token, end = assistant.exchange(cfg, self.issue(cfg, login))
        return assistant.query(cfg, token, end, args or {}), token, end

    def terminal(self, cfg, tool="yaji_list_my_works", member=b"art-01"):
        name = put("cli.json", cfg)
        master, slave = pty.openpty()
        p = subprocess.Popen(
            [sys.executable, "-B", "example-assistant.py", name],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        )
        os.close(slave)

        def until(marker):
            buf = b""
            while marker not in buf:
                assert select.select([master], [], [], 10)[0], "CLI prompt timeout"
                buf += os.read(master, 4096)
            return buf

        def send(text):
            os.write(master, text.encode() + b"\n")

        try:
            until(b"Password: ")
            send(Path(cfg["password_file"]).read_text())
            until(b"to confirm: ")
            send(tool)
            if self.mode == "central":
                out = until(b"Context code: ")
                interaction = re.search(rb"interaction_id ([a-zA-Z0-9_-]+)", out)[
                    1
                ].decode()
                send(self.context(cfg, interaction))
                page = until(b"Alpha")
            else:
                page = until(b"Enter to revoke")
                send("")
            assert member in page and b"Alpha" in page and b"Beta" not in page
            assert p.wait(timeout=8) == 0
        finally:
            stop(p)
            os.close(master)


def direct(lab, client):
    lab.resource("art", [client])
    lab.terminal(lab.peers[client, "art"])
    print(
        f"PASS direct interactive {client} -> synthetic art, without issuer service",
        flush=True,
    )


def direct_kb(lab):
    kb = lab.resource("kb", [A])
    cfg = lab.peers[A, "kb"]
    reject(
        lambda: wire.post(
            cfg,
            cfg["internal"],
            wire.PREFIX + "capabilities",
            dict(cfg["target"], client_id=B),
            wire.resource_peer(cfg["target"]),
        ),
        "forbidden",
    )
    local = assistant.LocalAuthority(cfg)
    lab.stack.callback(local.server.shutdown)
    for scope, args in [
        ("knowledge:list", {}),
        ("knowledge:search", dict(query="mcp")),
    ]:
        cfg["target"]["scope"] = scope
        issued = local.issue(wire.random_id())
        token, end = assistant.exchange(cfg, issued)
        result = assistant.query(cfg, token, end, args)
        assert result == dict(member_id="kb-01", items=[dict(id="d1", title="Alpha")])
        reject(lambda: assistant.exchange(cfg, issued), "invalid_grant")
        local.revoke()
        reject(lambda: assistant.query(cfg, token, end, args), "invalid_token")

        def drained():
            with wire.db(cfg) as c:
                return not c.execute(
                    "select 1 from issued where not delivered"
                ).fetchone()

        wait_for(drained)
    with wire.db(cfg) as c:
        jti, seq, eid = c.execute(
            "select jti,seq,event from issued order by seq limit 1"
        ).fetchone()
    event = dict(
        wire.stream(cfg["target"]), seq=seq, event_id=eid, jti=jti, type="grant.revoked"
    )

    def send(evt):
        return wire.post(
            cfg,
            cfg["internal"],
            wire.PREFIX + "events",
            evt,
            wire.resource_peer(cfg["target"]),
        )

    assert send(event)["result"] == "duplicate"
    reject(lambda: send(dict(event, jti=wire.random_id())), "idempotency_conflict")
    stop(lab.kb)
    lab.start_kb("kb", kb)
    issued = local.issue(wire.random_id())
    reject(lambda: assistant.exchange(cfg, issued), "temporarily_unavailable")
    local.revoke()
    print(
        "PASS direct real knowledge list + search, replay, immediate revoke and event receipt",
        flush=True,
    )


def central(lab, folder):
    lab.setup(folder)
    art_cfg = lab.resource("art", [A, B])
    reg1, reg2 = art_cfg["registrations"]
    for conflict in (
        dict(reg2, client_jwks=reg1["client_jwks"]),
        dict(reg2, members={USER: "wrong"}),
    ):
        reject(
            lambda: Art(dict(art_cfg, registrations=[reg1, conflict])),
            "invalid_request",
        )
    kb = lab.resource("kb", [A])
    art, b, k = lab.peers[A, "art"], lab.peers[B, "art"], lab.peers[A, "kb"]
    lab.terminal(b)
    a_page, at, ae = lab.read(art)
    b_page, bt, be = lab.read(b)
    k_page, kt, ke = lab.read(k)
    assert a_page == b_page and a_page["member_id"] != k_page["member_id"]
    assert k_page["items"] == [dict(id="d1", title="Alpha")]
    bad = dict(b, target=dict(k["target"], client_id=B))
    reject(lambda: lab.issue(bad), "forbidden")
    reject(lambda: lab.issue(k, "other"), "access_denied")
    lab.admin("m5-policy", SECOND, A, "kb", "knowledge-read-1", "knowledge:list", "on")
    assert lab.read(k, "other")[0]["items"] == [dict(id="d2", title="Beta")]
    print(
        "PASS central A -> art + knowledge, B -> art, B -> knowledge denied, identity and document isolation",
        flush=True,
    )

    def active(cfg, tok, end):
        return assistant.query(cfg, tok, end, {})

    def pending(i):
        return next(
            x for x in lab.admin("m5-status")["streams"] if x["instance_id"] == i
        )

    def settled():
        return all(not x["pending"] for x in lab.admin("m5-status")["streams"])

    interaction = wire.random_id()
    key = wire.random_id()
    source_req = dict(k["target"], interaction_id=interaction, login_sid="first")

    def reserve(req):
        return wire.post(
            lab.source,
            lab.oa,
            wire.PREFIX + "contexts",
            req,
            wire.CENTRAL,
            {"Idempotency-Key": key},
        )

    code = reserve(source_req)["context_code"]
    reject(lambda: reserve(source_req), "already_used")
    reject(lambda: reserve(dict(source_req, login_sid="other")), "idempotency_conflict")
    reject(lambda: assistant.issue(b, interaction, code), "expired")
    reject(
        lambda: assistant.issue(
            dict(k, cert=b["cert"], key=b["key"]), interaction, code
        ),
        "forbidden",
    )

    def parallel(_):
        try:
            return assistant.issue(k, interaction, code)
        except wire.Failure as exc:
            assert exc.code == "expired"

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        winners = [x for x in ex.map(parallel, range(4)) if x]
    assert len(winners) == 1
    assistant.exchange(k, winners[0])
    reject(lambda: assistant.exchange(k, winners[0]), "invalid_grant")
    print(
        "PASS context idempotency, certificate and target binding, four simultaneous redemptions, proof consumption",
        flush=True,
    )
    search = dict(k, target=dict(k["target"], scope="knowledge:search"))
    reject(lambda: lab.issue(search), "access_denied")

    def policy(state):
        lab.admin(
            "m5-policy", USER, A, "kb", "knowledge-read-1", "knowledge:search", state
        )

    policy("on")
    page, st, se = lab.read(search, args={"query": "mcp"})
    assert page == k_page
    policy("off")
    wait_for(settled)
    reject(lambda: assistant.query(search, st, se, {"query": "MCP"}), "invalid_token")
    assert active(k, kt, ke) == k_page
    policy("on")
    reject(lambda: assistant.query(search, st, se, {"query": "MCP"}), "invalid_token")
    lab.admin("m5-edge-state", A, "art", "off")
    wait_for(settled)
    reject(lambda: active(art, at, ae), "invalid_token")
    assert active(b, bt, be) == b_page and active(k, kt, ke) == k_page
    lab.admin("m5-edge-state", A, "art", "on")
    reject(lambda: active(art, at, ae), "invalid_token")
    _, at, ae = lab.read(art)
    lab.admin("m5-client-state", B, "off")
    wait_for(settled)
    reject(lambda: active(b, bt, be), "invalid_token")
    assert active(art, at, ae) == a_page
    lab.admin("m5-client-state", B, "on")
    reject(lambda: active(b, bt, be), "invalid_token")
    lab.admin("m5-instance-state", "art", "off")
    wait_for(settled)
    reject(lambda: active(art, at, ae), "invalid_token")
    assert active(k, kt, ke) == k_page
    lab.admin("m5-instance-state", "art", "on")
    reject(lambda: active(art, at, ae), "invalid_token")
    print(
        "PASS one capability, one edge, one client, one resource disabled then restored without reviving credentials",
        flush=True,
    )
    east = lab.resource("east", [A])
    keast = lab.peers[A, "east"]

    def keys(peer, cfg):
        return wire.post(
            peer, lab.oa, wire.PREFIX + "jwks", wire.stream(cfg["target"]), wire.CENTRAL
        )["keys"]

    before = keys(kb, k)
    old = keys(east, keast)
    assert len(old) == len(before) == 1 and old != before
    inflight = lab.issue(keast)
    lab.admin("m5-rotate", "east")
    assert len(keys(east, keast)) == 2 and before == keys(kb, k)
    assistant.exchange(keast, inflight)
    assert lab.read(keast)[0]["member_id"] == "east-01"
    reject(lambda: keys(east, k), "forbidden")
    print(
        "PASS distinct instances, targeted JWKS rotation, overlapping verification and certificate isolation",
        flush=True,
    )
    _, at, ae = lab.read(art)
    _, bt, be = lab.read(b, "second")
    _, kt, ke = lab.read(k)
    stop(lab.kb)
    reject(lambda: lab.issue(k), "temporarily_unavailable")
    assert lab.read(keast)[0]["member_id"] == "east-01"
    assert lab.read(art)[0] == a_page
    evt = dict(
        event_id=wire.random_id(),
        type="login.revoked",
        occurred_at=wire.now(),
        iss=lab.issuer,
        sub=USER,
        subject_version=1,
        login_sid="first",
        reason="logout",
    )
    ack = wire.post(
        lab.source, lab.oa, "/internal/v1/identity-events", evt, wire.CENTRAL
    )
    assert ack["result"] == "applied"
    wait_for(
        lambda: (
            pending("kb")["retries"]
            and not pending("art")["pending"]
            and not pending("east")["pending"]
        )
    )
    assert pending("kb")["pending"] > 0 and pending("east")["head"] > 0
    reject(lambda: active(art, at, ae), "invalid_token")
    reject(lambda: lab.issue(art), "login_required")
    assert active(b, bt, be) == b_page
    lab.start_kb("kb", kb)
    wait_for(settled)
    assert lab.read(k, "second")[0] == k_page
    after = pending("kb")["head"]

    def reconcile(seq):
        return wire.post(
            kb,
            lab.oa,
            wire.PREFIX + "reconcile",
            dict(wire.stream(k["target"]), after_seq=seq),
            wire.CENTRAL,
        )

    reject(lambda: reconcile(after + 1), "idempotency_conflict")
    assert reconcile(0)["head_seq"] == after
    wait_for(settled)
    print(
        "PASS source logout across targets, another device retained, outage isolated, retry and duplicate reconciliation",
        flush=True,
    )
    _, kt, ke = lab.read(k, "second")
    lab.admin("remove-grant", "knowledge", USER)
    lab.admin("grant", "knowledge", USER)
    wait_for(settled)
    reject(lambda: active(k, kt, ke), "invalid_token")
    assert active(b, bt, be) == b_page
    _, kt, ke = lab.read(k, "second")
    _, other, oe = lab.read(k, "other")
    lab.admin("disable", USER)
    lab.admin("enable", USER)
    wait_for(settled)
    reject(lambda: active(k, kt, ke), "invalid_token")
    reject(lambda: active(b, bt, be), "invalid_token")
    assert active(k, other, oe)["member_id"] == "kb-02"
    lab.restart(False)
    reject(lambda: lab.issue(k, "other"), "forbidden")
    lab.restart(True)
    wait_for(settled)
    reject(lambda: active(k, other, oe), "invalid_token")
    assert lab.read(k, "other")[0]["member_id"] == "kb-02"
    print(
        "PASS app admission, global subject disable, another subject retained, 012 feature-off rollback and restart",
        flush=True,
    )


def prepare_demo(out):
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as tmp, contextlib.chdir(tmp):
        lab = Lab(None, "direct")
        kb = lab.resource("kb", [B], prepare_only=True)
        gateway = lab.peers[B, "kb"]
        for role, cfg in (("assistant", gateway), ("knowledge", kb)):
            folder = out / role
            folder.mkdir(mode=0o700)
            for name in ("common.py", "example-" + role + ".py"):
                shutil.copyfile(ROOT / "examples" / name, folder / name)
            for part in [cfg, *cfg.get("registrations", [])]:
                for field in (
                    "public_ca",
                    "ca",
                    "cert",
                    "key",
                    "public_cert",
                    "public_key",
                    "client_jwks",
                    "client_key",
                    "user_key",
                    "password_file",
                ):
                    if field in part:
                        src = Path(part[field])
                        shutil.copyfile(src, folder / src.name)
                        part[field] = src.name
            put(folder / (role + ".json"), cfg)


def demo_test(lab):
    root = Path.cwd() / "demo"
    prepare_demo(root)
    with contextlib.chdir(root / "knowledge"):
        lab.start_kb("kb", wire.config("knowledge.json"))
    with contextlib.chdir(root / "assistant"):
        lab.terminal(wire.config("assistant.json"), "knowledge_list", b"kb-01")
    print(
        "PASS independent direct example directories, explicitly enabled B -> demo knowledge",
        flush=True,
    )


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == "--demo":
        prepare_demo(Path(sys.argv[2]).resolve())
        sys.exit(0)
    folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
    if not folder:
        for name in list(os.environ):
            if name.startswith("OIAM_"):
                del os.environ[name]
    for mode in ["central"] if folder else ["direct", "direct-a", "direct-kb", "demo"]:
        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.chdir(tmp),
            contextlib.ExitStack() as stack,
        ):
            for f in (ROOT / "examples").glob("*.py"):
                shutil.copyfile(f, f.name)
            lab = Lab(stack, "central" if folder else "direct")
            if folder:
                central(lab, folder)
            elif mode == "demo":
                demo_test(lab)
            elif mode == "direct-kb":
                direct_kb(lab)
            else:
                direct(lab, A if mode == "direct-a" else B)
