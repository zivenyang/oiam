"""Offline cross-service vectors. Run with python3 contracts/test_m4.py."""
import hashlib
import json
import re
from pathlib import Path


def digest(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


def patched(original, patch):
    result = original.copy()
    for k, v in patch.items():
        if v is None:
            result.pop(k)
        else:
            result[k] = v
    return result


def check_negative(fixture, vectors, case, m3):
    """Apply each patch to its documented base, using the fixed example clock."""
    name = case['target']
    path = name.split('.')
    if path[0] == 'flows':
        value = vectors['.'.join(path[:3])]
        path = path[3:]
    elif path[0] == 'm3':
        value, path = m3, path[1:]
    else:
        value = fixture
    for key in path:
        value = value[key]
    changed = patched(value, case['patch'])
    expected = case['status'], case['error']
    invalid = (400, 'invalid_request')
    denied = (403, 'access_denied')
    if name.startswith('flows.'):
        if path == ['constraints']:
            rev = changed.get('revision')
            assert expected == invalid and (type(rev) is not int or rev < 1)
        else:
            # Each vector has a single, exact reviewed argument set.
            assert expected == denied and digest(changed) != digest(value)
    elif name.startswith('m3.'):
        assert 'constraints' in changed and expected == invalid
    elif name == 'delegations.request':
        c = changed.get('constraints', {})
        schema = fixture['operations'].get(c.get('operation'), {})
        if schema.get('status') != 'supported':
            assert expected == invalid
        elif (set(c['target']) != set(schema['target'])
              or ('revision' in c) != schema['revision']
              or not all(re.fullmatch(fixture['types']['digest'], v) for v in c['snapshot'].values())
              or c['idempotency_key'] != 'm4-' + digest([c['decision_id'], c['operation']])):
            assert expected == invalid
        elif changed['decision_expires_at'] <= fixture['assertion']['claims']['iat']:
            assert expected == (410, 'expired')
        elif changed['write_generation'] != fixture['review-context']['response']['write_generation']:
            assert expected == denied
        else:
            assert any(changed[k] != value[k] for k in ('scope', 'purpose', 'resource', 'client_id'))
            assert expected == (403, 'forbidden')
    elif name == 'access-status.request':
        assert expected == invalid and 'constraints' not in changed
    elif name == 'use':
        assert expected == (200, 'inactive') and any(changed[k] != value[k] for k in ('write_epoch', 'assertion_jti'))
    elif name == 'decision-status.response':
        assert changed['request_hash'] != digest(fixture['decision-status']['request'])
        assert expected == (503, 'temporarily_unavailable')
    elif name == 'delegation-capabilities.response':
        assert changed['profile'] != fixture['profile'] and expected == (503, 'temporarily_unavailable')
    elif name == 'review-receipt.response':
        assert changed['active'] is False and 'request_hash' not in changed and expected == denied
    elif name == 'assertion.claims':
        assert 'constraints' not in changed and expected == (400, 'invalid_grant')
    elif name == 'client_assertion.claims':
        assert changed.get('user_jti') != fixture['assertion']['claims']['jti'] and expected == (400, 'invalid_client')
    elif name == 'exchange.request':
        assert changed['scope'] != fixture['assertion']['claims']['scope'] and expected == (400, 'invalid_scope')
    else:
        raise AssertionError(name)


def check(fixture):
    ops = fixture['operations']
    vectors = {}
    for flow in fixture['flows']:
        previous = None
        for step in flow['steps']:
            c, call = step['constraints'], step['call']
            name = c['operation']
            schema = ops[name]
            assert schema['status'] == 'supported' and schema['tool'] == call['name']
            args = call['arguments'].copy()
            assert set(args) == set(schema['arguments'])
            assert args.pop('idempotency_key') == c['idempotency_key'] == 'm4-' + digest([c['decision_id'], name])
            assert set(c['snapshot']) == set(schema['snapshot'])
            for k in ('basis', 'payload'):
                assert c['snapshot'][k] == digest(flow[k])
            assert set(c['target']) == {k.rstrip('?') for k in schema['target']}
            assert set(schema['receipt']) <= step['receipt'].keys()
            assert ('revision' in c) == schema['revision']
            if previous:
                assert c['target']['operation_id'] == previous['receipt']['operationId']
                assert c['snapshot'] == previous['constraints']['snapshot']
                assert c['decision_id'] == previous['constraints']['decision_id']
            if name == 'draft.create':
                assert args == flow['payload']['work'] and digest(args) == c['target']['intent']
            elif name == 'draft.version':
                assert args.pop('workId') == previous['receipt']['work_id'] == c['target']['work_id']
                assert args == flow['payload']['version'] and args['publish'] is False
            elif name.endswith('.start'):
                assert args['goal'] == schema['action'] and args.items() <= flow['payload'].items()
            elif name.endswith('.advance'):
                assert args['action'] == schema['action'] == flow['payload']['action']
                assert args['expectedSnapshot'] == c['snapshot']['expectedSnapshot'] == flow['basis']['expectedSnapshot']
                assert args['taskId'] == previous['receipt']['task_id'] == c['target']['task_id']
                assert args['revision'] == c['revision'] == previous['receipt']['revision']
            else:
                assert args == flow['payload']
            vectors['flows.' + flow['name'] + '.' + name.split('.')[1]] = step
            previous = step
    for key in ['decision-status', 'review-receipt']:
        assert fixture[key]['response']['request_hash'] == digest(fixture[key]['request'])
    q = fixture['delegations']['request']
    assert fixture['decision-status']['request']['interaction_hash'] == digest([
        q[k] for k in ('login_sid', 'workspace_id', 'conversation_id', 'turn_id')])
    for key in ['assertion', 'decision-status', 'access-status']:
        obj = fixture[key]['claims' if key == 'assertion' else 'request']
        assert all(q[k] == obj[k] for k in ('constraints', 'purpose', 'resource', 'scope', 'client_id', 'decision_expires_at', 'delegation_generation', 'write_generation', 'write_epoch'))
    assert fixture['client_assertion']['claims']['user_jti'] == fixture['assertion']['claims']['jti']
    m3 = json.loads(Path(__file__).with_name('m3.json').read_text())
    for case in fixture['negative']:
        check_negative(fixture, vectors, case, m3)
    print('M4 vectors OK (%d flows, %d negative cases)' % (len(fixture['flows']), len(fixture['negative'])))


if __name__ == '__main__':
    check(json.loads(Path(__file__).with_name('m4.json').read_text()))
