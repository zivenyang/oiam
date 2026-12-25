"""Offline decoded-message and state checks, without product dependencies."""
import json
from pathlib import Path

def unique(items):
    assert len(dict(items)) == len(items)
    return dict(items)

def read(name):
    return json.loads(Path(__file__).with_name(name + ".json").read_bytes(), object_pairs_hook=unique)

def verify(f):
    t, u, c, x = (f[k] for k in ("capabilities", "user", "client", "exchange"))
    aud = t["resource"].removesuffix("/mcp") + "/oauth/token"
    if x["resource"] != t["resource"]:
        return "invalid_target"
    if x["scope"] != t["scope"]:
        return "invalid_scope"
    if (u != dict(t, aud=aud, sub=u["sub"], iat=u["iat"], exp=u["exp"], jti=u["jti"])
            or not u["iat"] < u["exp"] <= u["iat"] + 60):
        return "invalid_grant"
    if (c != dict(iss=t["client_id"], sub=t["client_id"], version=t["version"], mode=t["mode"],
                  user_jti=u["jti"], aud=aud, iat=c["iat"], exp=c["exp"], jti=c["jti"])
            or c["jti"] == u["jti"] or not c["iat"] < c["exp"] <= min(u["exp"], c["iat"] + 60)):
        return "invalid_client"
    return "ok"

if __name__ == "__main__":
    data, regs = read("vectors"), read("registrations")["central"]
    for mode in ("central", "direct"):
        f = data[mode]
        assert verify(f) == "ok" and f["user"]["mode"] == mode
        assert f["active"] == dict(f["status"], active=True, checked_at=1800000001, expires_at=f["user"]["exp"])
        assert f["status"]["claims"] == f["use"]["claims"] == f["user"]
        for n in data["negative"]:
            p = n["part"]
            assert verify(f | {p: f[p] | n["patch"]}) == n["error"]
        seen, revoked, head = {}, set(), 0
        for action, expected in data["state"]:
            if action in ("first", "repeat", "changed"):
                value = "different" if action == "changed" else f["user"]
                got = "accepted" if not seen else "already_used" if seen["key"] == value else "idempotency_conflict"
                seen.setdefault("key", value)
            elif action == "restore":
                got = "inactive" if f["user"]["jti"] in revoked else "active"
            else:
                seq = f["event"]["seq"] + (action == "gap")
                got = "duplicate" if seq <= head else "reconcile" if seq != head + 1 else "applied"
                if got == "applied":
                    head = seq
                    revoked.add(f["event"]["jti"])
            assert got == expected
    assert len(regs["allow"]) == 3 and not any(t in regs["allow"] for t in regs["deny"])
    print("PASS M5 central + direct:", 2 * len(data["negative"]), "rejections and two state traces")
