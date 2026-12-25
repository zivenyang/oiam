"""Offline direct write transcript. Only the standard library and m4-direct.json."""
import copy
import hashlib
import json
import re
from pathlib import Path

PROFILE = 'yaji-direct-reviewed-write-v1'
DENIED = 'access_denied'
UNAVAILABLE = 'temporarily_unavailable'
INVALID = 'invalid_request'
ROUTES = ('review-context review-status delegation-capabilities review-facts review-receipt '
          'delegations access-status identity-events reconcile').split()


def unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError('duplicate key')
    return record


def digest(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(raw.encode()).hexdigest()


def select(record, keys):
    return {k: record[k] for k in keys.split()}


def patch(base, changes):
    doc = copy.deepcopy(base)
    for path, value in changes.items():
        obj = doc
        *parents, key = path.split('.')
        for name in parents:
            obj = obj[int(name)] if isinstance(obj, list) else obj[name]
        if value is None:
            del obj[key]
        else:
            obj[key] = value
    return doc


def timestamp(value):
    return type(value) is int and 0 < value < 2**53


def proof(jwt, kid, claims, now, limit, spent):
    c = jwt['claims']
    return (jwt['header'] == dict(alg='RS256', typ='JWT', kid=kid)
            and timestamp(c['iat']) and timestamp(c['exp'])
            and c['iat'] <= now + 2 and max(now, c['iat']) < c['exp'] <= min(c['iat'] + 60, limit)
            and re.fullmatch(r'[\w.~-]{22,128}', c['jti'], re.ASCII) and c['jti'] not in spent
            and digest(c) == digest({**claims, **select(c, 'iat exp jti')}))


def check(doc):
    """Evaluate a two-step draft against synthetic source and RP state, never the case label."""
    reg, rp, state = doc['cloud'], doc['yaji'], doc['state']
    now, actor, chat = state['now'], state['actor'], state['interaction']
    if ({k: v for k, v in reg.items() if k != 'local'} != {k: v for k, v in rp.items() if k != 'local'}
            or reg['profile'] != PROFILE or reg['purpose'] != 'reviewed_write'
            or reg['issuer'] != actor['iss'] or reg['user_kid'] == reg['client_kid']
            or reg['token_endpoint'] != reg['as_issuer'] + '/oauth/token'
            or reg['resource'] != reg['as_issuer'] + '/mcp'):
        return 'forbidden'
    route = select(reg, 'profile client_id resource')
    versions = select(state, 'generation family_generation issuer_epoch decision_expires_at')
    root, step = doc['draft']['steps']
    c = step['constraints']
    issue = doc['delegations']['request']
    header = doc['headers']['Idempotency-Key']
    if not re.fullmatch(r'[\w.~-]{1,128}', header, re.ASCII) or header == c['idempotency_key']:
        return INVALID
    if state['issue_key_used']:
        return 'already_used'
    if not state['available']:
        return UNAVAILABLE
    if now >= state['decision_expires_at']:
        return 'expired'
    if (any(state[k] is not True for k in ('admitted', 'bound', 'active', 'interactive', 'confirmed',
                                           'delegated', 'family_enabled', 'private'))
            or state['withdrawn'] or state['blocked'] or state['versions'] != 0
            or actor['sub'] not in reg['subjects'] or actor['login_sid'] != chat['login_sid']
            or state['method'] not in reg['methods'] or 'draft' not in reg['families']
            or now >= state['session_expires_at'] or state['parent_state'] != 'committed'):
        return DENIED
    decision = state['decision_id']
    review = dict(actor, **versions, decision_id=decision)
    preview = doc['review-context']
    selection = select(root['constraints'], 'operation target')
    lookup = dict(route, **selection, decision_id=decision)
    if (preview['request'] != dict(route, **chat, **selection) or preview['response'] != review
            or doc['review-status']['request'] != lookup or doc['review-facts']['request'] != dict(lookup, kind='preview')
            or doc['review-facts']['response']['basis'] != doc['draft']['basis']):
        return DENIED
    status = doc['review-status']['response']
    issued = doc['assertion']['claims']['iat']
    if status != dict(review, active=True, checked_at=issued):
        return UNAVAILABLE
    scope = 'yaji:publish'
    cap = dict(route, iss=actor['iss'], scope=scope, operation='draft.version')
    if doc['delegation-capabilities'] != dict(request=cap, response=cap):
        return UNAVAILABLE
    payload = doc['draft']['payload']
    intent = digest(payload['work'])
    snapshot = dict(basis=digest(doc['draft']['basis']), payload=digest(payload))
    work = root['receipt']['work_id']
    parent_key = 'm4-' + digest([decision, 'draft.create'])
    key = 'm4-' + digest([decision, 'draft.version'])
    if (state['approved_snapshot'] != snapshot or doc['draft']['basis'] != dict(intent=intent, visibility='private')
            or root['constraints'] != dict(decision_id=decision, operation='draft.create', target=dict(intent=intent),
                                           snapshot=snapshot, idempotency_key=parent_key)
            or c != dict(decision_id=decision, operation='draft.version', snapshot=snapshot, idempotency_key=key,
                         target=dict(intent=intent, work_id=work, operation_id=root['receipt']['operationId']))):
        return DENIED
    receipt = dict(route, iss=actor['iss'], sub=actor['sub'], previous_key=parent_key, constraints=c)
    if doc['review-receipt']['request'] != receipt:
        return DENIED
    if doc['review-receipt']['response'] != dict(active=True, checked_at=issued, request_hash=digest(receipt)):
        return UNAVAILABLE
    ih = digest([chat[k] for k in ('login_sid', 'workspace_id', 'conversation_id', 'turn_id')])
    binding = dict(route, **versions, constraints=c, interaction_hash=ih, purpose=reg['purpose'], scope=scope)
    if digest(issue) != digest(dict(binding, **chat)):
        return DENIED
    user, client = doc['assertion'], doc['client_assertion']
    aud = reg['token_endpoint']
    u, g = user['claims'], client['claims']
    cutoff = min(state['decision_expires_at'], state['session_expires_at'])
    if (not proof(user, reg['user_kid'], {**actor, **binding, 'aud': aud}, now, cutoff, state['consumed'])
            or state['assertion_jti'] != u['jti']
            or doc['delegations']['response'] != dict(review, assertion='USER_JWT', expires_at=u['exp'])):
        return 'invalid_grant'
    cid = reg['client_id']
    caller = dict(profile=PROFILE, iss=cid, sub=cid, aud=aud, user_jti=u['jti'])
    if g['jti'] == u['jti'] or not proof(client, reg['client_kid'], caller, now, u['exp'], state['consumed']):
        return 'invalid_client'
    form = doc['exchange']['request']
    if form['resource'] != reg['resource']:
        return 'invalid_target'
    if form['scope'] != scope:
        return 'invalid_scope'
    if form != dict(client_id=cid, scope=scope, resource=reg['resource'], assertion='USER_JWT',
                    client_assertion='CLIENT_JWT', grant_type='urn:ietf:params:oauth:grant-type:jwt-bearer',
                    client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer'):
        return INVALID
    for endpoint, stage in [('access-status', 'exchange'), ('use', 'use')]:
        req, res = doc[endpoint]['request'], doc[endpoint]['response']
        expected = {**actor, **binding, 'stage': stage, 'assertion_jti': u['jti']}
        if (req.keys() != expected.keys() or req['stage'] != stage
                or not all(timestamp(req[k]) for k in (*versions, 'subject_version', 'policy_version'))):
            return INVALID
        if stage == 'use':
            live = dict(state, **state['before_use'])
            if not live['available']:
                return UNAVAILABLE
            if (live['now'] >= min(cutoff, u['exp'], g['exp']) or live['withdrawn']
                    or not live['interactive'] or not live['active'] or live['approved_snapshot'] != snapshot
                    or any(live[k] != v for k, v in versions.items())):
                return 'inactive'
        if res == dict(active=False, checked_at=now):
            return 'inactive'
        if digest(req) != digest(expected):
            return 'inactive'
        if (not timestamp(res['checked_at']) or abs(res['checked_at'] - now) > 2
                or not timestamp(res['expires_at']) or not max(now, res['checked_at']) < res['expires_at'] <= u['exp']
                or digest(res) != digest(dict(req, active=True, **select(res, 'checked_at expires_at')))):
            return UNAVAILABLE
        cutoff = min(cutoff, res['expires_at'])
    grant = doc['exchange']['response']
    if (not timestamp(grant['expires_in']) or grant['expires_in'] + now > min(cutoff, g['exp'])
            or grant != dict(access_token='OPAQUE_TOKEN', token_type='Bearer', expires_in=grant['expires_in'],
                             scope=scope, resource=reg['resource'], member_id=state['member_id'])):
        return DENIED
    if (root['call'] != dict(name='yaji_create_work', arguments=dict(payload['work'], idempotency_key=parent_key))
            or step['call'] != dict(name='yaji_create_version', arguments=dict(payload['version'], workId=work, idempotency_key=key))
            or payload['version']['publish'] is not False or payload['work']['allowFork'] is not False
            or payload['work']['kind'] != 'doc' or len(payload['version']['files']) != 1):
        return DENIED
    query, result = doc['result']['request'], doc['result']['response']
    if query != dict(lookup, kind='result', idempotency_key=key) or result['member_id'] != state['member_id']:
        return DENIED
    if result['state'] in ('unknown', 'pending', 'failed') and 'receipt' not in result:
        return 'stop'
    if result != dict(state='committed', receipt=step['receipt'], member_id=state['member_id']):
        return DENIED
    # The RP may commit after final use. Suppress delivery on a now-revoked relationship.
    return 'audit_only' if state['after_final_revoke'] else 'ok'


def run():
    doc = json.loads(Path(__file__).with_name('m4-direct.json').read_text(), object_pairs_hook=unique)
    cases = doc.pop('cases')
    assert doc['profile'] == PROFILE and doc['paths'] == {k: '/internal/direct/write/v1/' + k for k in ROUTES}
    assert len({case['name'] for case in cases}) == len(cases)
    for case in cases:
        got = check(patch(doc, case['patch']))
        if got != case['expect']:
            raise AssertionError((case['name'], got, case['expect']))
    print(f'M4 direct vectors OK ({len(cases)} cases)')


if __name__ == '__main__':
    run()
