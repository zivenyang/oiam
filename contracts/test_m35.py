"""Offline semantic vectors. Never accepts or emits credentials."""
import copy
import json
import re
import unittest
from pathlib import Path

VERSION = "yaji-direct-read-v1"
SCOPE = "yaji:read"


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def same(a, b):
    # Python otherwise compares True equal to 1 and 60.0 equal to 60.
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def positive(n):
    return type(n) is int and 0 < n < 2**53


def proof(d, role, expected):
    jwt, reg, now = d[role], d["yaji"], d["now"]
    if d[role + "_header"] != dict(alg="RS256", typ="JWT", kid=reg[role + "_kid"]):
        return False
    iat, exp, jti = (jwt.get(k) for k in ("iat", "exp", "jti"))
    return (positive(iat) and positive(exp) and iat <= now + 2 and
            max(iat, now) < exp <= iat + 60 and isinstance(jti, str) and
            re.fullmatch(r"[A-Za-z0-9._~-]{22,128}", jti) and
            jti not in d["state"]["consumed"] and
            same(jwt, dict(expected, iat=iat, exp=exp, jti=jti, aud=reg["token_endpoint"])))


def check(d):
    r, s, f = d["yaji"], d["state"], d["form"]
    now, cid, rp = d["now"], r["client_id"], r["as_issuer"]
    public = {k: v for k, v in r.items() if k != "local"}
    if (public != {k: v for k, v in d["cloud"].items() if k != "local"} or
            r["profile"] != VERSION or r["resource"] != rp + "/mcp" or
            r["token_endpoint"] != rp + "/oauth/token" or
            r["redirect_uri"] != rp + "/api/auth/oidc/callback" or
            not s["registered"] or not s["interaction"] or s["method"] not in r["methods"]):
        return "forbidden"
    if (set(f) != set("grant_type assertion client_id resource scope client_assertion_type client_assertion".split())
            or f["grant_type"] != "urn:ietf:params:oauth:grant-type:jwt-bearer"
            or f["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            or f["assertion"] != "$user" or f["client_assertion"] != "$client"):
        return "invalid_request"
    if f["client_id"] != cid or not proof(d, "client", dict(iss=cid, sub=cid)):
        return "invalid_client"
    if f["resource"] != r["resource"]:
        return "invalid_target"
    if f["scope"] != SCOPE:
        return "invalid_scope"

    base = dict(profile=VERSION, iss=r["issuer"], sub=s["sub"])
    login = dict(base, login_sid=s["login_sid"], subject_version=s["subject_version"],
                 policy_version=s["policy_version"])
    user = dict(login, generation=s["generation"], client_id=cid, resource=r["resource"],
                purpose="read", scope=SCOPE)
    if (not s["active"] or s["conflict"] or s["sub"] not in r["subjects"] or
            not all(positive(s[k]) for k in ("generation", "subject_version", "policy_version")) or
            not same(user, {k: s[k] for k in user}) or not proof(d, "user", user) or
            d["user"]["exp"] > s["expires_at"] or d["user"]["jti"] != s["issued_jti"] or
            d["user"]["jti"] == d["client"]["jti"]):
        return "invalid_grant"

    exchange = dict(user, stage="exchange", assertion_jti=s["issued_jti"])
    checked = d["positive"].get("checked_at")
    if (not positive(checked) or abs(checked - now) > 2 or
            not same(d["exchange"], exchange) or not same(d["use"], dict(exchange, stage="use")) or
            not same(d["web"], dict(login, stage="web", client_id=r["web_client"], resource=rp)) or
            not same(d["positive"], dict(exchange, active=True, checked_at=checked, expires_at=s["expires_at"])) or
            not same(d["negative"], dict(active=False, checked_at=now))):
        return "status_error"
    ttl, member = d["token"].get("expires_in"), s["member_id"]
    if (not positive(ttl) or ttl > min(s["expires_at"] - now, 300) or
            not same(d["token"], dict(access_token="$opaque", token_type="Bearer", expires_in=ttl,
                                      resource=r["resource"], scope=SCOPE, member_id=member)) or
            d["whoami"] != dict(user=dict(id=member), auth=dict(resource=r["resource"], scopes=[SCOPE]))):
        return "bad_response"
    event = d["event"]
    after = dict(profile=VERSION, iss=r["issuer"], after_seq=7)
    if (not same(event, dict(base, type="delegation.changed", client_id=cid, resource=r["resource"],
                             occurred_at=now+1, generation=6, event_id="event-8", seq=8)) or
            not same(d["receipt"], dict(event_id=event["event_id"], seq=event["seq"], result="applied")) or
            not same(d["reconcile"], after) or not same(d["watermark"], dict(after, head_seq=8))):
        return "event_error"
    call = d["call"]
    if call == dict(name="yaji_whoami", arguments={}):
        return "ok"
    a = call.get("arguments")
    if (call.get("name") != "yaji_list_my_works" or set(call) != {"name", "arguments"} or
            not isinstance(a, dict) or set(a) - {"limit", "cursor"} or
            not positive(a.get("limit", 50)) or a.get("limit", 50) > 100):
        return "denied"
    if "cursor" in a and (a["cursor"] != s["previous_cursor"] or
                          not re.fullmatch("[A-Za-z0-9_-]{1,1024}", a["cursor"])):
        return "denied"
    return "ok"


class Contract(unittest.TestCase):
    def test_vectors(self):
        data = json.loads(Path(__file__).with_name("m3.5.json").read_text(), object_pairs_hook=unique)
        self.assertEqual(data["version"], VERSION)
        cases = data.pop("cases")
        self.assertGreaterEqual(len(cases), 50)
        self.assertEqual(len({c["name"] for c in cases}), len(cases))
        for case in cases:
            with self.subTest(case=case["name"]):
                d = copy.deepcopy(data)
                for path, value in case["patch"].items():
                    obj, *keys = d, *path.split(".")
                    for key in keys[:-1]:
                        obj = obj[key]
                    if value is None:
                        del obj[keys[-1]]
                    else:
                        obj[keys[-1]] = value
                self.assertEqual(check(d), case["expect"])
        print("M3.5 vectors:", len(cases))

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            json.loads('{"a":{"sub":"a","sub":"a"}}', object_pairs_hook=unique)


if __name__ == "__main__":
    unittest.main()
