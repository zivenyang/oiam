"""Read-only MCP resource. Run in its own private directory."""

import json
import signal
import sqlite3
import sys
import threading
import unicodedata
from pathlib import Path

from common import (
    CLIENT,
    GRANT,
    MCP,
    PREFIX,
    Failure,
    authority,
    config,
    db,
    digest,
    dump,
    exact,
    now,
    number,
    parse,
    post,
    public_keys,
    random_id,
    ref,
    require,
    serve,
    single,
    stream,
    target,
    verify,
)


class Resource:
    profile = "knowledge-read-1"
    identity_tool = "knowledge_whoami"
    tools = {"knowledge:list": "knowledge_list", "knowledge:search": "knowledge_search"}

    def __init__(self, cfg):
        self.cfg = cfg
        self.regs = {}
        self.keys = {}
        self.streams = {}
        self.gaps = set()
        self.lock = threading.Lock()
        identities = {}
        owners = {}
        for reg in cfg["registrations"]:
            t = target(reg["target"])
            require(
                t["instance_id"] == cfg["instance_id"]
                and t["resource"] == cfg["resource"]
            )
            require(t["profile"] == self.profile and t["scope"] in self.tools)
            k = (t["client_id"], t["scope"])
            require(k not in self.regs)
            self.regs[k] = reg
            self.keys[k] = public_keys(parse(Path(reg["client_jwks"]).read_bytes()))
            for key in self.keys[k].values():
                numbers = key.public_numbers()
                require(owners.setdefault(numbers, t["client_id"]) == t["client_id"])
            for sub, member in reg["members"].items():
                require(
                    ref(member)
                    and identities.setdefault((t["iss"], sub), member) == member
                )
            q = dump(stream(t))
            require(self.streams.get(q, reg)["authority"] == reg["authority"])
            self.streams[q] = reg
        require(len(self.streams) == 1)  # one private trust domain per demo process
        with db(cfg) as c:
            c.execute("create table if not exists quarantine(q text primary key)")
            c.execute("create table if not exists proofs(k text primary key)")
            c.execute(
                "create table if not exists tickets(id text primary key,claims text,member text,expiry integer)"
            )
            c.execute(
                "create table if not exists inbox(q text,seq integer,event text,jti text,primary key(q,seq),unique(q,event))"
            )
            c.execute(
                "delete from tickets"
            )  # do not reuse credentials across a local restart

    def start(self):
        self.private = serve(self.cfg, self.cfg["internal"], self.receive, True)
        self.public = serve(self.cfg, self.cfg["resource"][:-4], self.dispatch, False)
        threading.Thread(target=self.periodic, daemon=True).start()

    def periodic(self):
        while True:
            for reg in self.streams.values():
                try:
                    self.sync(reg)
                except Exception:
                    pass  # every use also requires a fresh successful check
            threading.Event().wait(15)

    def call(self, reg, path, obj):
        try:
            return post(
                self.cfg,
                reg["authority"],
                PREFIX + path,
                obj,
                authority(reg["target"]),
                timeout=3 if path == "access-status" else 2,
            )
        except Exception:
            raise Failure(503, "temporarily_unavailable") from None

    def sync(self, reg):
        q = stream(reg["target"])
        key = dump(q)
        with self.lock:
            with db(self.cfg) as c:
                after = c.execute(
                    "select count(*) from inbox where q=?", (key,)
                ).fetchone()[0]
            req = dict(q, after_seq=after)
            reply = self.call(reg, "reconcile", req)
            head = reply.get("head_seq")
            if (
                not number(head, 0)
                or reply != dict(req, head_seq=head)
                or head != after
            ):
                self.gaps.add(key)
                raise Failure(503, "temporarily_unavailable")
            self.gaps.discard(key)

    def receive(self, path, obj, peer, h):
        require("Idempotency-Key" not in h)
        if path == PREFIX + "capabilities":
            reg = self.regs.get((obj.get("client_id"), obj.get("scope")))
            require(
                reg and obj == reg["target"] and peer == authority(obj),
                403,
                "forbidden",
            )
            return obj
        require(
            path == PREFIX + "events"
            and exact(
                obj, "version mode iss instance_id resource type jti seq event_id"
            )
        )
        key = dump(stream(obj))
        reg = self.streams.get(key)
        require(reg and peer == authority(obj), 403, "forbidden")
        seq, eid, jti = obj["seq"], obj["event_id"], obj["jti"]
        require(
            obj["type"] == "grant.revoked"
            and ref(eid, 22)
            and ref(jti, 22)
            and number(seq)
        )
        result = "duplicate"
        with db(self.cfg) as c:
            rows = c.execute(
                "select seq,event,jti from inbox where q=? and (seq=? or event=?)",
                (key, seq, eid),
            ).fetchall()
            if rows:
                if rows != [(seq, eid, jti)]:
                    c.execute("insert or ignore into quarantine values(?)", (key,))
                    c.commit()
                    raise Failure(409, "idempotency_conflict")
            else:
                if (
                    seq
                    != 1
                    + c.execute(
                        "select count(*) from inbox where q=?", (key,)
                    ).fetchone()[0]
                ):
                    self.gaps.add(key)
                    threading.Thread(
                        target=self.sync_safely, args=(reg,), daemon=True
                    ).start()
                    raise Failure(409, "idempotency_conflict")
                c.execute("insert into inbox values(?,?,?,?)", (key, seq, eid, jti))
                result = "applied"
        return dict(event_id=eid, seq=seq, result=result)

    def sync_safely(self, reg):
        try:
            self.sync(reg)
        except Exception:
            pass

    def check(self, reg, u, stage):
        start = now()
        req = dict(stage=stage, claims=u)
        out = self.call(reg, "access-status", req)
        if out.get("active") is False:
            raise (
                Failure(400, "invalid_grant")
                if stage == "exchange"
                else Failure(401, "invalid_token")
            )
        stamp, end = out.get("checked_at"), out.get("expires_at")
        require(
            out.get("active") is True
            and number(stamp)
            and number(end)
            and dump(out)
            == dump(dict(req, active=True, checked_at=stamp, expires_at=end))
            and start - 2 <= stamp <= now() + 2
            and now() < end <= u["exp"],
            503,
            "temporarily_unavailable",
        )
        return end

    def live(self, c, u, expiry, member, stage):
        key = dump(stream(u))
        require(
            key not in self.gaps
            and not c.execute("select 1 from quarantine where q=?", (key,)).fetchone(),
            503,
            "temporarily_unavailable",
        )
        reg = self.regs[(u["client_id"], u["scope"])]
        ok = (
            reg["members"].get(u["sub"]) == member
            and ref(member)
            and expiry > now()
            and not c.execute(
                "select 1 from inbox where q=? and jti=?", (key, u["jti"])
            ).fetchone()
        )
        if not ok:
            raise (
                Failure(400, "invalid_grant")
                if stage == "exchange"
                else Failure(401, "invalid_token")
            )

    def exchange(self, f):
        require(
            exact(
                f,
                "grant_type assertion client_id client_assertion_type client_assertion resource scope",
            )
            and f["grant_type"] == GRANT
            and f["client_assertion_type"] == CLIENT
        )
        require(f["resource"] == self.cfg["resource"], 400, "invalid_target")
        k = (f["client_id"], f["scope"])
        require(any(client == k[0] for client, _ in self.regs), 400, "invalid_client")
        require(k in self.regs, 400, "invalid_scope")
        reg = self.regs[k]
        t = reg["target"]
        p, pk = verify(f["client_assertion"], self.keys[k], t, True)
        q = stream(t)
        try:
            keys = public_keys(self.call(reg, "jwks", q))
        except Exception:
            raise Failure(503, "temporarily_unavailable") from None
        u, uk = verify(f["assertion"], keys, t)
        require(
            pk != uk and p["exp"] <= u["exp"] and p["user_jti"] == u["jti"] != p["jti"],
            400,
            "invalid_client",
        )
        with db(self.cfg) as c:
            for proof, role, err in (
                (p, "client", "invalid_client"),
                (u, "user", "invalid_grant"),
            ):
                try:
                    c.execute(
                        "insert into proofs values(?)",
                        (digest(dump([q, role, proof["iss"], proof["jti"]])),),
                    )
                except sqlite3.IntegrityError:
                    raise Failure(400, err) from None
        self.sync(reg)
        expiry = min(p["exp"], self.check(reg, u, "exchange"))
        member = reg["members"].get(u["sub"])
        token = random_id()
        with db(self.cfg) as c:
            self.live(c, u, expiry, member, "exchange")
            c.execute(
                "insert into tickets values(?,?,?,?)",
                (digest(token), dump(u), member, expiry),
            )
            duration = expiry - now()
            require(duration > 0, 400, "invalid_grant")
        return dict(
            access_token=token,
            token_type="Bearer",
            member_id=member,
            scope=k[1],
            resource=t["resource"],
            expires_in=duration,
        )

    def dispatch(self, path, obj, peer, h):
        if path == "/oauth/token":
            return self.exchange(obj)
        require(path == "/mcp" and single(h, "MCP-Protocol-Version") == MCP)
        require(
            len(h.get_all("Authorization", [])) == 1
            and h["Authorization"].startswith("Bearer "),
            401,
            "invalid_token",
        )
        token = h["Authorization"][7:]
        with db(self.cfg) as c:
            row = c.execute(
                "select claims,member,expiry from tickets where id=?", (digest(token),)
            ).fetchone()
            require(row and row[2] > now(), 401, "invalid_token")
            u, member, expiry = json.loads(row[0]), row[1], row[2]
            self.live(c, u, expiry, member, "use")
        expiry = min(
            expiry, self.check(self.regs[(u["client_id"], u["scope"])], u, "use")
        )
        with db(self.cfg) as c:
            self.live(c, u, expiry, member, "use")
            return self.rpc(obj, member, u["scope"])

    def rpc(self, r, member, scope):
        method = r.get("method")
        require(r.get("jsonrpc") == "2.0" and type(r.get("params")) is dict)
        p = r["params"]
        if method == "notifications/initialized":
            require(exact(r, "jsonrpc method params") and not p)
            return None
        require(exact(r, "jsonrpc method id params") and number(r["id"]))
        reply = dict(jsonrpc="2.0", id=r["id"])
        names = [self.identity_tool, self.tools[scope]]
        if method == "initialize":
            require(
                exact(p, "protocolVersion capabilities clientInfo")
                and p["protocolVersion"] == MCP
                and p["capabilities"] == {}
                and exact(p["clientInfo"], "name version")
            )
            result = dict(
                protocolVersion=MCP,
                capabilities={"tools": {}},
                serverInfo=dict(name=self.profile, version="1"),
            )
        elif method == "ping" and not p:
            result = {}
        elif method == "tools/list" and not p:
            tools = []
            for name in names:
                props = (
                    {"query": {"type": "string", "minLength": 1, "maxLength": 80}}
                    if name == "knowledge_search"
                    else {}
                )
                tools.append(
                    dict(
                        name=name,
                        description=name,
                        inputSchema=dict(
                            type="object",
                            properties=props,
                            required=list(props),
                            additionalProperties=False,
                        ),
                    )
                )
            result = {"tools": tools}
        elif method == "tools/call":
            require(p.get("name") in names, 403, "access_denied")
            obj = self.project(p["name"], p.get("arguments"), member)
            if obj is None or not exact(p, "name arguments"):
                return dict(reply, error=dict(code=-32602, message="Invalid params"))
            result = dict(
                content=[],
                isError=False,
                structuredContent=dict(status="succeeded", object=obj),
            )
        else:
            raise Failure(403, "access_denied")
        return dict(reply, result=result)

    def project(self, name, args, member):
        if name == self.identity_tool:
            return {"user": {"id": member}} if args == {} else None
        query = ""
        if name == "knowledge_search":
            if not exact(args, "query"):
                return None
            query = args["query"]
            if (
                not isinstance(query, str)
                or not 1 <= len(query) <= 80
                or query.strip() != query
                or any(unicodedata.category(c) == "Cc" for c in query)
            ):
                return None
        elif args != {}:
            return None
        docs = sorted(self.cfg["documents"], key=lambda d: d["id"])
        return {
            "items": [
                dict(id=d["id"], title=d["title"])
                for d in docs
                if member in d["members"]
                and any(query.casefold() in d[k].casefold() for k in ("title", "body"))
            ][:50]
        }


if __name__ == "__main__":
    service = Resource(config(sys.argv[1]))
    service.start()
    print("ready", flush=True)
    signal.pause()
