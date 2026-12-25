"""Interactive test gateway. No shared service database or background grants."""

import getpass
import hmac
import json
import sys
import threading
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common import (
    CENTRAL,
    CLIENT,
    GRANT,
    MCP,
    PREFIX,
    Failure,
    config,
    db,
    digest,
    dump,
    exact,
    now,
    number,
    post,
    random_id,
    ref,
    require,
    resource_peer,
    serve,
    sign,
    stream,
    target,
)

TOOLS = {
    ("yaji-read-1", "yaji:read"): ("yaji_whoami", "yaji_list_my_works"),
    ("knowledge-read-1", "knowledge:list"): ("knowledge_whoami", "knowledge_list"),
    ("knowledge-read-1", "knowledge:search"): ("knowledge_whoami", "knowledge_search"),
}


class LocalAuthority:
    """One local test identity and one dedicated SQLite outbox per registration."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.t = target(cfg["target"])
        self.q = stream(self.t)
        self.active = None
        self.lock = threading.Lock()
        self.wake = threading.Event()
        require(self.t["mode"] == "direct")
        user = load_pem_private_key(Path(cfg["user_key"]).read_bytes(), None)
        client = load_pem_private_key(Path(cfg["client_key"]).read_bytes(), None)
        require(
            user.key_size >= 2048
            and client.key_size >= 2048
            and user.public_key().public_numbers()
            != client.public_key().public_numbers()
        )
        pub = jwt.algorithms.RSAAlgorithm.to_jwk(user.public_key(), as_dict=True)
        pub.pop("key_ops", None)
        self.keys = {"keys": [dict(pub, kid=cfg["user_kid"], use="sig", alg="RS256")]}
        with db(cfg) as c:
            c.execute("create table if not exists binding(q text primary key)")
            c.execute("insert or ignore into binding values(?)", (dump(self.q),))
            require(c.execute("select count(*) from binding").fetchone() == (1,))
            c.execute(
                "create table if not exists issued(jti text primary key,interaction text unique,seq integer unique,event text unique,delivered integer default 0)"
            )
            self.invalidate(c)
        self.server = serve(cfg, cfg["authority"], self.receive, True)
        threading.Thread(target=self.drain, daemon=True).start()

    def invalidate(self, c):
        for (jti,) in c.execute("select jti from issued where seq is null").fetchall():
            c.execute(
                "update issued set event=?,seq=(select coalesce(max(seq),0)+1 from issued) where jti=?",
                (random_id(), jti),
            )
        self.active = None

    def revoke(self):
        with self.lock, db(self.cfg) as c:
            self.invalidate(c)
        self.wake.set()

    def issue(self, interaction):
        t = self.t
        require(
            post(
                self.cfg,
                self.cfg["internal"],
                PREFIX + "capabilities",
                t,
                resource_peer(t),
                timeout=1,
            )
            == t,
            403,
            "access_denied",
        )
        stamp = now()
        u = dict(
            t,
            sub=self.cfg["sub"],
            jti=random_id(),
            iat=stamp,
            exp=stamp + 60,
            aud=t["resource"][:-4] + "/oauth/token",
        )
        assertion = sign(self.cfg, "user", u)
        with self.lock, db(self.cfg) as c:
            require(self.active is None)
            c.execute(
                "insert into issued(jti,interaction) values(?,?)",
                (u["jti"], digest(interaction)),
            )
            self.active = u
        return dict(assertion=assertion, expires_at=u["exp"], jti=u["jti"])

    def receive(self, path, obj, peer, h):
        require(peer == resource_peer(self.t), 403, "forbidden")
        require("Idempotency-Key" not in h)
        if path == PREFIX + "jwks" and obj == self.q:
            return self.keys
        if path == PREFIX + "access-status":
            require(exact(obj, "stage claims") and obj["stage"] in ("exchange", "use"))
            with self.lock:
                stamp = now()
                if (
                    self.active
                    and dump(obj["claims"]) == dump(self.active)
                    and stamp < self.active["exp"]
                ):
                    return dict(
                        obj,
                        active=True,
                        checked_at=stamp,
                        expires_at=self.active["exp"],
                    )
                return dict(active=False, checked_at=stamp)
        if path == PREFIX + "reconcile":
            after = obj.get("after_seq")
            require(number(after, 0) and obj == dict(self.q, after_seq=after))
            with db(self.cfg) as c:
                head, count = c.execute(
                    "select coalesce(max(seq),0),count(seq) from issued"
                ).fetchone()
                require(head == count and after <= head, 409, "idempotency_conflict")
                c.execute("update issued set delivered=0 where seq>?", (after,))
            self.wake.set()
            return dict(obj, head_seq=head)
        raise Failure()

    def drain(self):
        while True:
            try:
                if self.send_one():
                    continue
            except Exception:
                pass
            self.wake.wait(1)
            self.wake.clear()

    def send_one(self):
        with db(self.cfg) as c:
            row = c.execute(
                "select jti,seq,event from issued where not delivered and seq is not null order by seq limit 1"
            ).fetchone()
        if not row:
            return False
        jti, seq, eid = row
        event = dict(self.q, jti=jti, seq=seq, event_id=eid, type="grant.revoked")
        ack = post(
            self.cfg,
            self.cfg["internal"],
            PREFIX + "events",
            event,
            resource_peer(self.t),
            timeout=2,
        )
        require(
            ack
            in [dict(event_id=eid, seq=seq, result=x) for x in ("applied", "duplicate")]
        )
        with db(self.cfg) as c:
            c.execute("update issued set delivered=1 where seq=?", (seq,))
        return True


def issue(cfg, interaction, code):
    return post(
        cfg,
        cfg["authority"],
        PREFIX + "delegations",
        dict(cfg["target"], interaction_id=interaction, context_code=code),
        CENTRAL,
        {"Idempotency-Key": random_id()},
    )


def exchange(cfg, issued):
    t = cfg["target"]
    stamp = now()
    require(
        exact(issued, "jti expires_at assertion")
        and ref(issued["jti"], 22)
        and number(issued["expires_at"])
        and stamp < issued["expires_at"] <= stamp + 62
    )
    origin = t["resource"][:-4]
    cid = t["client_id"]
    exp = min(stamp + 60, issued["expires_at"])
    proof = dict(
        iss=cid,
        sub=cid,
        aud=origin + "/oauth/token",
        iat=stamp,
        exp=exp,
        jti=random_id(),
        user_jti=issued["jti"],
        mode=t["mode"],
        version=t["version"],
    )
    form = dict(
        grant_type=GRANT,
        client_id=cid,
        resource=t["resource"],
        scope=t["scope"],
        assertion=issued["assertion"],
        client_assertion_type=CLIENT,
        client_assertion=sign(cfg, "client", proof),
    )
    token = post(cfg, origin, "/oauth/token", form, timeout=5)
    require(
        exact(token, "token_type access_token member_id expires_in resource scope")
        and token["token_type"] == "Bearer"
        and ref(token["access_token"], 22)
        and ref(token["member_id"])
        and token["resource"] == t["resource"]
        and token["scope"] == t["scope"]
        and number(token["expires_in"])
        and token["expires_in"] <= exp - stamp
    )
    return token, stamp + token["expires_in"]


def query(cfg, token, deadline, args, interactive=lambda: True):
    t = cfg["target"]
    me, tool = TOOLS[t["profile"], t["scope"]]
    headers = {
        "Authorization": "Bearer " + token["access_token"],
        "MCP-Protocol-Version": MCP,
        "Accept": "application/json, text/event-stream",
    }

    def rpc(idx, method, params):
        req = dict(jsonrpc="2.0", method=method, params=params)
        if idx:
            req["id"] = idx
        require(interactive() and now() < deadline)
        reply = post(cfg, t["resource"][:-4], "/mcp", req, headers=headers, timeout=5)
        require(interactive() and now() < deadline)
        if idx:
            require(
                exact(reply, "jsonrpc id result")
                and reply["jsonrpc"] == "2.0"
                and number(reply["id"])
                and reply["id"] == idx
            )
            return reply["result"]
        require(reply is None)

    def call(idx, name, arguments):
        result = rpc(idx, "tools/call", dict(name=name, arguments=arguments))
        require(
            exact(result, "content isError structuredContent")
            and result["isError"] is False
            and result["content"] == []
        )
        data = result["structuredContent"]
        require(exact(data, "status object") and data["status"] == "succeeded")
        return data["object"]

    hello = rpc(
        1,
        "initialize",
        dict(
            protocolVersion=MCP,
            capabilities={},
            clientInfo=dict(name=t["client_id"], version="1"),
        ),
    )
    require(hello["protocolVersion"] == MCP and hello["capabilities"] == {"tools": {}})
    rpc(None, "notifications/initialized", {})
    found = rpc(2, "tools/list", {})
    require(
        exact(found, "tools")
        and len(found["tools"]) == 2
        and {d["name"] for d in found["tools"]} == {me, tool}
    )
    for d in found["tools"]:
        require(
            exact(d, "name description inputSchema")
            and d["inputSchema"]["additionalProperties"] is False
            and d["inputSchema"]["type"] == "object"
        )
    member = token["member_id"]
    require(call(3, me, {}) == {"user": {"id": member}})
    page = call(4, tool, args)
    require(
        exact(page, "items")
        and type(page["items"]) is list
        and len(page["items"]) <= 50
    )
    for item in page["items"]:
        require(
            exact(item, "id title")
            and ref(item["id"])
            and type(item["title"]) is str
            and item["title"]
        )
    return dict(member_id=member, items=page["items"])


def main(cfg):
    require(sys.stdin.isatty() and sys.stdout.isatty(), 403, "interactive_only")
    t = target(cfg["target"])
    expected = Path(cfg["password_file"]).read_bytes().strip()
    require(
        len(expected) >= 32
        and hmac.compare_digest(expected, getpass.getpass("Password: ").encode()),
        403,
        "login_required",
    )
    local = LocalAuthority(cfg) if t["mode"] == "direct" else None
    interaction = random_id()
    _, tool = TOOLS[t["profile"], t["scope"]]
    print(t["mode"], t["resource"], t["client_id"], t["scope"])
    require(input("Type " + tool + " to confirm: ") == tool)
    args = {"query": input("Query: ")} if tool == "knowledge_search" else {}
    print("interaction_id", interaction, flush=True)
    try:
        issued = (
            local.issue(interaction)
            if local
            else issue(cfg, interaction, getpass.getpass("Context code: "))
        )
        token, end = exchange(cfg, issued)
        print(
            json.dumps(
                query(cfg, token, end, args, sys.stdin.isatty), ensure_ascii=False
            ),
            flush=True,
        )
        if local:
            input("Enter to revoke and exit: ")
    finally:
        if local:
            local.revoke()
            for _ in range(30):
                with db(cfg) as c:
                    if not c.execute(
                        "select 1 from issued where not delivered"
                    ).fetchone():
                        break
                threading.Event().wait(0.1)


if __name__ == "__main__":
    try:
        main(config(sys.argv[1]))
    except Exception:
        sys.exit("Request failed or denied")
