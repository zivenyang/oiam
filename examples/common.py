"""Loopback-only HTTP transport and strict wire helpers for both examples."""

import contextlib
import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import sqlite3
import ssl
import threading
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qsl

import jwt
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

PREFIX = "/internal/m5/"
VERSION = "m5-read-1"
MCP = "2025-06-18"
FORM = "application/x-www-form-urlencoded"
JSON = "application/json"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
CLIENT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
CENTRAL = "spiffe://oiam.local/oiam"
DIRECT = "spiffe://direct.local/authority"
TARGET = "version mode iss instance_id resource client_id profile scope"
USER = TARGET + " sub jti iat exp aud"
PROOF = "version mode iss sub jti iat exp aud user_jti"


class Failure(Exception):
    def __init__(self, status=400, code="invalid_request"):
        self.status, self.code = status, code
        super().__init__(code)


def require(ok, status=400, code="invalid_request"):
    if not ok:
        raise Failure(status, code)


def ref(value, minimum=1):
    return (
        isinstance(value, str)
        and len(value) >= minimum
        and re.fullmatch(r"[a-zA-Z0-9._~-]{1,128}", value)
    )


def number(n, low=1):
    return type(n) is int and low <= n < 2**53


def exact(obj, keys):
    return type(obj) is dict and set(obj) == set(keys.split())


def unique(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def dump(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def parse(raw):
    def invalid(_):
        raise Failure()

    obj = json.loads(
        raw.decode("utf8"),
        object_pairs_hook=unique,
        parse_int=lambda raw: invalid(raw) if raw == "-0" else int(raw),
        parse_float=invalid,
        parse_constant=invalid,
    )

    def check(v):
        if isinstance(v, dict):
            for k, item in v.items():
                check(k)
                check(item)
        elif isinstance(v, list):
            for item in v:
                check(item)
        elif type(v) is str:
            v.encode("utf8")
        else:
            require(type(v) is bool or number(v, 0))

    check(obj)
    require(type(obj) is dict)
    return obj


def config(path):
    os.umask(0o077)
    require(os.stat(path).st_mode & 0o077 == 0)
    cfg = parse(Path(path).read_bytes())
    for field in ("key", "public_key", "client_key", "user_key", "password_file"):
        if field in cfg:
            require(os.stat(cfg[field]).st_mode & 0o077 == 0)
    return cfg


def now():
    return int(time.time())


def random_id():
    return secrets.token_urlsafe(32)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def stream(t):
    return {k: t[k] for k in "version mode iss instance_id resource".split()}


def address(origin):
    u = urlsplit(origin)
    require(
        u.hostname == "127.0.0.1"
        and u.port
        and u.port >= 1024
        and origin == f"https://127.0.0.1:{u.port}"
    )
    return u.hostname, u.port


def target(t):
    require(
        exact(t, TARGET)
        and t["version"] == VERSION
        and t["mode"] in ("central", "direct")
    )
    require(t["resource"].endswith("/mcp"))
    address(t["resource"][:-4])
    address(t["iss"])
    for key in ("client_id", "profile", "instance_id"):
        require(re.fullmatch("[a-z][a-z0-9.-]{0,62}", t[key]))
    require(re.fullmatch("[a-z][a-z0-9.:-]{0,62}", t["scope"]))
    return t


def authority(t):
    return CENTRAL if t["mode"] == "central" else DIRECT


def resource_peer(t):
    return (
        "spiffe://oiam.local/m5/resource/"
        if t["mode"] == "central"
        else "spiffe://direct.local/resource/"
    ) + t["instance_id"]


def identity(sock):
    cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = sans.get_values_for_type(x509.UniformResourceIdentifier)
    require(
        len(uris) == 1
        and ExtendedKeyUsageOID.CLIENT_AUTH in eku
        and ExtendedKeyUsageOID.SERVER_AUTH in eku,
        403,
        "forbidden",
    )
    return uris[0]


@contextlib.contextmanager
def db(cfg):
    with contextlib.closing(
        sqlite3.connect(cfg["database"], timeout=1, isolation_level=None)
    ) as conn:
        conn.execute("begin immediate")
        yield conn
        conn.commit()


def post(cfg, origin, path, obj, peer=None, headers=None, timeout=3):
    host, port = address(origin)
    ctx = ssl.create_default_context(cafile=cfg["ca" if peer else "public_ca"])
    h = {"Content-Type": FORM if path == "/oauth/token" else JSON}
    if peer:
        ctx.load_cert_chain(cfg["cert"], cfg["key"])
        h["X-Request-ID"] = random_id()
    h.update(headers or {})
    body = (urlencode(obj) if h["Content-Type"] == FORM else dump(obj)).encode()
    require(len(body) <= 16384)
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    start = time.monotonic()
    try:
        conn.connect()
        if peer:
            require(identity(conn.sock) == peer, 403, "forbidden")
        conn.request("POST", path, body, headers=h)
        r = conn.getresponse()
        limit = 1048576 if path == "/mcp" else 16384
        raw = r.read(limit + 1)
        require(
            len(raw) <= limit
            and time.monotonic() - start <= timeout
            and r.getheader("Cache-Control") == "no-store"
            and r.getheader("Set-Cookie") is None
            and r.getheader("Content-Encoding") is None,
            503,
            "temporarily_unavailable",
        )
        if (
            r.status == 202
            and not raw
            and obj.get("method") == "notifications/initialized"
        ):
            return None
        require(r.getheader("Content-Type") == JSON, 503, "temporarily_unavailable")
        result = parse(raw)
        if r.status != 200:
            raise Failure(r.status, result.get("error", "temporarily_unavailable"))
        return result
    finally:
        conn.close()


def single(h, key):
    require(len(h.get_all(key, [])) == 1)
    return h[key]


def serve(cfg, origin, handler, internal):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            rid = random_id()
            status = 200
            try:
                h = self.headers
                require(
                    single(h, "Host") == origin[8:]
                    and not any(
                        k in h
                        for k in (
                            "Transfer-Encoding",
                            "Cookie",
                            "Origin",
                            "Content-Encoding",
                        )
                    )
                )
                require("?" not in self.path and "%" not in self.path)
                if self.path != "/mcp":
                    require("Authorization" not in h)
                peer = identity(self.connection) if internal else None
                if internal:
                    require(ref(single(h, "X-Request-ID")))
                    rid = h["X-Request-ID"]
                n = int(single(h, "Content-Length"))
                require(0 < n <= 16384, 413)
                raw = self.rfile.read(n)
                require(len(raw) == n)
                if self.path == "/oauth/token":
                    require(single(h, "Content-Type") == FORM)
                    obj = unique(
                        parse_qsl(
                            raw.decode("ascii"),
                            keep_blank_values=True,
                            strict_parsing=True,
                            errors="strict",
                        )
                    )
                else:
                    require(single(h, "Content-Type") == JSON)
                    obj = parse(raw)
                result = handler(self.path, obj, peer, h)
                if result is None:
                    status = 202
            except Exception as exc:
                if isinstance(exc, Failure):
                    status, code = exc.status, exc.code
                elif isinstance(exc, (ValueError, KeyError, TypeError)):
                    status, code = 400, "invalid_request"
                else:
                    status, code = 503, "temporarily_unavailable"
                result = {"error": code}
                if internal:
                    result["request_id"] = rid
            data = b"" if result is None else dump(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", JSON)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    class Server(http.server.ThreadingHTTPServer):
        def get_request(self):
            sock, addr = super().get_request()
            sock.settimeout(5)
            return ctx.wrap_socket(sock, server_side=True), addr

        def handle_error(self, *args):
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if internal:
        ctx.load_verify_locations(cfg["ca"])
        ctx.verify_mode = ssl.CERT_REQUIRED
    prefix = "" if internal else "public_"
    ctx.load_cert_chain(cfg[prefix + "cert"], cfg[prefix + "key"])
    srv = Server(address(origin), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def sign(cfg, role, claims):
    return jwt.encode(
        claims,
        Path(cfg[role + "_key"]).read_bytes(),
        algorithm="RS256",
        headers={"kid": cfg[role + "_kid"]},
    )


def public_keys(doc):
    require(exact(doc, "keys") and type(doc["keys"]) is list and doc["keys"])
    keys = {}
    for k in doc["keys"]:
        require(
            exact(k, "kty alg use kid n e")
            and k["kty"] == "RSA"
            and k["alg"] == "RS256"
            and k["use"] == "sig"
            and ref(k["kid"])
            and k["kid"] not in keys
        )
        key = jwt.PyJWK.from_dict(k).key
        require(key.key_size >= 2048)
        keys[k["kid"]] = key
    return keys


def verify(token, keys, t, client=False):
    try:
        header, body, _ = token.split(".")
        header = parse(jwt.utils.base64url_decode(header))
        require(
            exact(header, "alg typ kid")
            and header["alg"] == "RS256"
            and header["typ"] == "JWT"
        )
        key = keys[header["kid"]]
        aud = t["resource"][:-4] + "/oauth/token"
        issuer = t["client_id"] if client else t["iss"]
        u = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            audience=aud,
            issuer=issuer,
            leeway=2,
            options={"strict_aud": True},
        )
        require(
            u == parse(jwt.utils.base64url_decode(body))
            and exact(u, PROOF if client else USER)
        )
        require(
            number(u["iat"])
            and number(u["exp"])
            and u["iat"] <= now() + 2
            and u["iat"] < u["exp"] <= u["iat"] + 60
            and u["exp"] > now()
            and ref(u["jti"], 22)
        )
        require(u["version"] == VERSION and u["mode"] == t["mode"])
        if client:
            require(u["sub"] == issuer and ref(u["user_jti"], 22))
        else:
            require(
                all(u[k] == v for k, v in t.items())
                and re.fullmatch("[!-~]{1,255}", u["sub"])
            )
        return u, key.public_numbers()
    except Exception:
        raise Failure(400, "invalid_client" if client else "invalid_grant") from None
