"""Standalone Yaji smoke test. Set NODE_PATH for playwright-core and @modelcontextprotocol/sdk.

Only Yaji sources are used. All service credentials and certificate files are ephemeral.
"""

import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import socketserver
import ssl
import subprocess as sp
import tempfile
import threading
import time

YAJI = Path(__file__).resolve().parents[3] / "yaji"
LOOP = "127.0.0.1"
STAGE = "prerequisites"


def note(label):
    print("M3.5 | PASS Yaji standalone " + label, flush=True)


def run(*args, **options):
    return sp.check_output(args, stderr=sp.DEVNULL, **options)


def docker(*args, **options):
    return run("docker", *args, timeout=30, **options).decode().strip()


def resource(stack, name, image, port, mount, **env):
    def cleanup():
        for cid in docker("ps", "-aq", "--filter", "label=m35-yaji=" + name).splitlines():
            docker("rm", "-fv", cid)

    stack.callback(cleanup)
    docker(
        "run",
        "--pull=never",
        "-d",
        "--name",
        name,
        "--label",
        "m35-yaji=" + name,
        "--tmpfs",
        mount,
        "-p",
        f"{LOOP}::{port}",
        *(a for key in env for a in ("-e", key)),
        image,
        env={**os.environ, **env},
    )
    address = docker("port", name, str(port))
    assert address.startswith(LOOP + ":") and address.split(":")[1].isdigit()
    return address


class Relay(socketserver.BaseRequestHandler):
    """Only forward browser TLS to the freshly built local backend."""

    def handle(self):
        with (
            contextlib.suppress(OSError),
            self.server.tls.wrap_socket(self.request, server_side=True) as front,
            socket.create_connection(self.server.backend) as back,
        ):
            while True:
                readable, _, _ = select.select([front, back], [], [], 20)
                if not readable:
                    return
                for source in readable:
                    target = front if source == back else back
                    data = source.recv(65536)
                    if not data:
                        return
                    target.sendall(data)


class Browser:
    def __init__(self, port, trust):
        self.port = port
        self.trust = trust
        self.cookie = ""
        self.csrf = ""

    def check(self, method, path, data=None, want=200, content_type="application/json"):
        headers = {"Origin": f"https://{LOOP}:{self.port}", "Content-Type": content_type}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        with contextlib.closing(
            http.client.HTTPSConnection(LOOP, self.port, context=self.trust, timeout=15)
        ) as conn:
            conn.request(method, path, data, headers)
            response = conn.getresponse()
            if response.status != want:
                print("HTTP response", response.status, "expected", want, flush=True)
                raise AssertionError()
            cookies = response.headers.get_all("Set-Cookie")
            if cookies:
                self.cookie = "; ".join(c.split(";")[0] for c in cookies)
            body = response.read()
            return json.loads(body) if body and want < 400 else {}

    def signin(self, name, password, action="login", role="member"):
        self.check("POST", "/api/auth/local/" + action, dict(username=name, password=password))
        session = self.check("GET", "/api/auth/session")
        self.csrf = session["csrfToken"]
        self.uid = session["user"]["id"]
        assert self.uid and session["user"]["role"] == role
        return self


def publish(owner, anonymous):
    work = owner.check("POST", "/api/works", {"title": "Local demo", "kind": "site"}, 201)
    path = "/api/works/" + work["id"]
    anonymous.check("GET", path, want=404)
    boundary = secrets.token_hex(16)
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="semver"\r\n\r\nv1.0.0\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="notes"\r\n\r\nlocal test\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="artifact"; filename="index.html"\r\n'
        "Content-Type: text/html\r\n\r\n<!doctype html><html><body>Local smoke</body></html>\r\n"
        f"--{boundary}--\r\n"
    )
    result = owner.check(
        "POST", path + "/versions", body.encode(), 201, "multipart/form-data; boundary=" + boundary
    )
    version = result["version"]
    assert version["status"] == "ready"
    target = path + "/versions/" + version["id"]
    published = owner.check("POST", target + "/publish", {})["version"]
    assert published["status"] == "published"
    if published.get("licenseConfirmationRequired") and not published.get("licenseConfirmation"):
        owner.check("POST", target + "/license-confirmation", {"reason": "local check"}, 201)
    public = owner.check("PATCH", path, {"visibility": "public"})
    assert public["visibility"] == "public"
    assert anonymous.check("GET", path + "?version=v1.0.0")["version"]["id"] == version["id"]


def build(work, env):
    source = YAJI / "web"
    web = work / "web"
    web.mkdir()
    files = run(
        "git", "ls-files", "-co", "--exclude-standard", "-z", "--", ".", ":!.env*", cwd=source
    )
    run(
        "rsync",
        "-r",
        "--files-from=-",
        "--from0",
        "--exclude=.env*",
        "./",
        web,
        input=files,
        cwd=source,
    )
    (web / "node_modules").symlink_to(source / "node_modules")
    run("node_modules/.bin/vite", "build", cwd=web, env=env)
    run(
        "go",
        "build",
        "-mod=vendor",
        "-o",
        str(work) + "/",
        "./cmd/yajid",
        "./cmd/yaji-admin",
        cwd=YAJI / "backend",
        env=dict(
            PATH=env["PATH"],
            HOME=os.environ["HOME"],
            GOWORK="off",
            GOPROXY="off",
            GOTOOLCHAIN="local",
        ),
    )


def tls(work):
    cert, key = work / "site.crt", work / "site.key"
    run(
        "openssl",
        "req",
        "-new",
        "-x509",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=IP:" + LOOP,
        "-keyout",
        key,
        "-out",
        cert,
    )
    spki = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")
    trust = ssl.create_default_context(cafile=str(cert))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return trust, context, cert, base64.b64encode(hashlib.sha256(spki).digest()).decode()


def main(work, stack):
    global STAGE
    assert __debug__
    host = os.environ.get("DOCKER_HOST") or docker(
        "context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}'
    )
    if not host.startswith("unix:///"):
        raise RuntimeError()
    env = dict(PATH=os.environ["PATH"], HOME=str(work), TMPDIR=str(work), LC_ALL="C")
    script = YAJI / "scripts/agent-client-e2e/m35.cjs"
    node_env = dict(env, NODE_PATH=os.environ.get("NODE_PATH", ""))
    run(
        "node",
        "-e",
        "require('playwright-core');require('@modelcontextprotocol/sdk/client/index.js')",
        cwd=script.parent,
        env=node_env,
    )
    STAGE = "build"
    build(work, env)
    trust, context, cert, pin = tls(work)
    label = "m35-yaji-" + secrets.token_hex(8)
    pw, access, secret = (secrets.token_hex(20) for _ in range(3))
    STAGE = "PostgreSQL 16 and RustFS"
    pg = resource(
        stack,
        label + "-pg",
        "postgres:16-alpine",
        5432,
        "/var/lib/postgresql/data:rw,size=512m",
        POSTGRES_PASSWORD=pw,
        POSTGRES_DB="local",
        POSTGRES_USER="test",
    )
    s3 = resource(
        stack,
        label + "-s3",
        "rustfs/rustfs:1.0.7",
        9000,
        "/data:rw,mode=1777,size=256m",
        RUSTFS_ACCESS_KEY=access,
        RUSTFS_SECRET_KEY=secret,
        RUSTFS_CONSOLE_ENABLE="false",
        RUSTFS_VOLUMES="/data",
    )
    for _ in range(120):
        try:
            docker("exec", label + "-pg", "pg_isready", "-h", LOOP, "-U", "test", "-d", "local")
            run("curl", "--noproxy", "*", "--max-time", "2", "-fs", f"http://{s3}/health")
            break
        except sp.CalledProcessError:
            time.sleep(0.25)
    else:
        raise TimeoutError()

    def sql(statement):
        return docker(
            "exec",
            label + "-pg",
            "psql",
            "-XAt",
            "-U",
            "test",
            "-d",
            "local",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            statement,
        )

    relay = stack.enter_context(socketserver.ThreadingTCPServer((LOOP, 0), Relay))
    relay.daemon_threads = True
    relay.tls = context
    port = relay.server_address[1]
    origin = f"https://{LOOP}:{port}"
    with socket.socket() as api, socket.socket() as preview:
        api.bind((LOOP, 0))
        preview.bind((LOOP, 0))
        relay.backend = api.getsockname()
        cfg = dict(
            env,
            YAJI_ADDR=LOOP + ":" + str(api.getsockname()[1]),
            YAJI_PREVIEW_ADDR=LOOP + ":" + str(preview.getsockname()[1]),
            YAJI_PREVIEW_ENABLED="false",
            YAJI_PUBLIC_ORIGIN=origin,
            YAJI_DATABASE_URL=f"postgresql://test:{pw}@{pg}/local?sslmode=disable",
            YAJI_S3_ENDPOINT="http://" + s3,
            YAJI_S3_ACCESS_KEY=access,
            YAJI_S3_SECRET_KEY=secret,
            YAJI_SESSION_SECRET=secrets.token_hex(32),
            YAJI_COOKIE_SECURE="true",
            YAJI_DEV_SEED="false",
            YAJI_LOCAL_LOGIN="true",
            YAJI_LOCAL_REGISTRATION="true",
            YAJI_PUBLISH_REVIEW="auto",
            YAJI_WEB_DIST=str(work / "web/dist"),
        )

    def admin(*args, password=None):
        return run(
            work / "yaji-admin",
            *args,
            input=(password + "\n").encode() if password else None,
            env=cfg,
            cwd=work,
            timeout=30,
        )

    def user():
        return Browser(port, trust)

    root, password, fresh = (secrets.token_hex(18) for _ in range(3))
    STAGE = "first administrator and migrations"
    admin("local-bootstrap", "-username", "curator", password=root)
    admin("migrate-status", "-require-current")
    assert sql("select max(version) from schema_migrations") == "45"
    assert sql("select count(*) from users") == "1"
    STAGE = "local-only startup"
    proc = sp.Popen([work / "yajid"], cwd=work, env=cfg, stdout=sp.DEVNULL, stderr=sp.DEVNULL)

    def stop():
        proc.terminate()
        try:
            proc.wait(timeout=12)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()

    stack.callback(stop)
    for _ in range(100):
        assert proc.poll() is None
        try:
            with socket.create_connection(relay.backend):
                break
        except OSError:
            time.sleep(0.1)
    else:
        raise TimeoutError()
    threading.Thread(target=relay.serve_forever, daemon=True).start()
    stack.callback(relay.shutdown)
    manager = user().signin("curator", root, role="admin")
    assert sql("select count(*) from platform_subjects") == "0"
    note("fresh 0045, PostgreSQL 16 + RustFS, local admin login, no upstream identity config")
    STAGE = "admin guard and registration"
    management = "/api/admin/members/"
    manager.check("POST", management + manager.uid + "/disable", {"reason": "guard"}, 409)
    member = user().signin("browser", password, action="register")
    assert member.uid != manager.uid
    assert sql("select count(*) from user_identities where source='local'") == "2"
    member.check("GET", "/api/admin/members", want=403)
    note("self-registration yields member; member admin access 403; last-admin guard 409")
    STAGE = "publish and verify storage"
    publish(member, user())
    storage = json.loads(admin("verify-storage", "-json"))
    assert (
        storage["verdict"] == "OK"
        and storage["totalVersions"] == 1
        and storage["objectsChecked"] > 0
    )
    note(
        f"private 404, publish, anonymous fixed version 200, RustFS objects verified={storage['objectsChecked']}"
    )
    STAGE = "Chrome and MCP SDK"
    run(
        "node",
        script,
        env=dict(node_env, NODE_EXTRA_CA_CERTS=str(cert)),
        cwd=work,
        input=json.dumps(dict(origin=origin, pin=pin, password=password)).encode(),
        timeout=70,
    )
    assert sql("select count(*) from oauth_codes where consumed_at is not null") == "1"
    assert sql("select count(*) from oauth_tokens where revoked_at is null") == "0"
    assert int(sql("select count(*) from oauth_tokens")) >= 4
    note(
        "Chrome login, OAuth denial and consent, PKCE exchange, refresh, MCP SDK whoami, revocation"
    )
    STAGE = "password reset and membership"
    admin("local-reset", "-username", "browser", password=fresh)
    member.check("GET", "/api/me", want=401)
    renewed = user().signin("browser", fresh)
    assert renewed.uid == member.uid
    for action in ["disable", "enable"]:
        manager.check("POST", management + member.uid + "/" + action, {"reason": "test"})
        renewed.check("GET", "/api/me", want=401)
    assert user().signin("browser", fresh).uid == member.uid
    assert sql("select count(*) from write_registrations") == "0"
    assert sql("select count(*) from reviewed_steps") == "0"
    note("reset and disable/enable invalidate previous sessions and preserve member ID")


if __name__ == "__main__":

    def interrupt(*_):
        raise KeyboardInterrupt()

    if not __debug__:
        raise SystemExit("Please run with assertions enabled")
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    os.umask(0o077)
    try:
        with (
            tempfile.TemporaryDirectory(prefix="m35-yaji-") as path,
            contextlib.ExitStack() as resources,
        ):
            main(Path(path), resources)
    except Exception as exc:
        tb = exc.__traceback__
        lines = []
        while tb:
            if tb.tb_frame.f_code.co_filename == __file__:
                lines.append(str(tb.tb_lineno))
            tb = tb.tb_next
        raise SystemExit(
            f"FAIL Yaji local: {STAGE}, {type(exc).__name__} lines {','.join(lines)}"
        ) from None
    print("PASS Yaji standalone suite (temporary resources released)")
