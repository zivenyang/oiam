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
        elif path == ['basis']:
            assert expected == denied and digest(changed) != vectors['.'.join(name.split('.')[:3])]['constraints']['snapshot']['basis']
        elif path == ['receipt']:
            step = vectors['.'.join(name.split('.')[:3])]
            waiting = step['basis']['approvalRequired']
            assert expected == denied and (
                changed['revision'] != step['constraints']['revision'] + 1
                or changed['status'] != ('waiting' if waiting else 'active')
                or ('approval_id' in changed) != waiting)
        else:
            # Each vector has a single, exact reviewed argument set.
            assert expected == denied and digest(changed) != digest(value)
    elif name.startswith('m3.'):
        assert 'constraints' in changed and expected == invalid
    elif name == 'delegations.request':
        c = changed.get('constraints', {})
        schema = fixture['operations'].get(c.get('operation'), {})
        if (schema.get('status') != 'supported'
                or not all(changed.get(k) for k in ('scope', 'purpose', 'client_id', 'resource'))):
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
    exercised = set()
    operation_ids = set()
    for flow in fixture['flows']:
        previous = None
        for step in flow['steps']:
            c, call = step['constraints'], step['call']
            name = c['operation']
            schema = ops[name]
            exercised.add(name)
            family, action = name.split('.')
            assert family == schema['family']
            assert schema['scope'] == ('yaji:feedback' if family == 'community' else 'yaji:publish')
            target, basis, payload = c['target'], flow['basis'], flow['payload']
            receipt = step['receipt']
            assert receipt['operationId'] not in operation_ids
            operation_ids.add(receipt['operationId'])
            assert schema['status'] == 'supported' and schema['tool'] == call['name']
            args = call['arguments'].copy()
            assert set(args) == set(schema['arguments'])
            assert args.pop('idempotency_key') == c['idempotency_key'] == 'm4-' + digest([c['decision_id'], name])
            assert set(c['snapshot']) == set(schema['snapshot'])
            for k in ('basis', 'payload'):
                assert c['snapshot'][k] == digest(flow[k])
            required = {k for k in schema['target'] if not k.endswith('?')}
            if previous:
                required.add('operation_id')
            assert set(target) == required
            fields = set(schema['receipt']) | {'operationId'}
            if receipt.get('status') == 'waiting':
                fields.add('approval_id')
            assert fields == receipt.keys()
            for field, value in (target | receipt).items():
                prefix = fixture['types']['prefixes'].get('operation_id' if field == 'operationId' else field)
                if prefix:
                    assert re.fullmatch(fixture['types']['id'], value) and value.startswith(prefix) and value != prefix
            if schema['revision']:
                assert type(c['revision']) is int and 0 < c['revision'] < 2**53
                assert args['revision'] == c['revision'] == receipt['revision'] - 1
                assert args['taskId'] == target['task_id'] == receipt['task_id']
            if family in ('publish', 'share'):
                assert (basis['work_id'], basis['version_id']) == (target['work_id'], target['version_id'])
                if action in ('start', 'advance'):
                    assert basis['action'] == payload['action'] == payload['goal'] == family
                    assert basis['expectedSnapshot'] == payload['expectedSnapshot'] == c['snapshot']['expectedSnapshot']
                    assert (payload['workId'], payload['versionId']) == (target['work_id'], target['version_id'])
                    before, after = basis['current'], basis['ifApplied']
                    assert before['visibility'] == 'private' and not before['publicVersionIds']
                    assert after['versionStatus'] == 'published'
                    if family == 'publish':
                        assert before['versionStatus'] == 'ready' and after['visibility'] == 'private'
                        assert not after['publicVersionIds'] and not basis['approvalRequired']
                    else:
                        assert basis['extent'] == 'work' and before['versionStatus'] == 'published'
                        assert after['publicVersionIds'] == [target['version_id']] and after['visibility'] == 'public'
                        issues = basis['affectedIssues']
                        assert isinstance(issues, list)
                        assert [i['number'] for i in issues] == sorted(set(i['number'] for i in issues))
                        for issue in issues:
                            assert issue['publicAfter'] is (issue['visibility'] == after['issuesVisibility'] == 'public')
                            assert re.fullmatch(fixture['types']['digest'], issue['thread_revision'])
                        assert not basis['replacesApprovalId'] or basis['approvalRequired']
                    assert basis['effect'] == ('pending_approval' if basis['approvalRequired'] else 'immediate')
                else:
                    assert basis['goal'] == family and args['action'] == action
                    assert basis['revision'] == c['revision'] and basis['task_id'] == target['task_id']
                    assert receipt['status'] == ('completed' if action == 'finish' else 'cancelled')
                    if action == 'finish':
                        assert basis['nextAction'] == 'finish'
            if family == 'community':
                assert all(basis[k] == v for k, v in target.items())
                assert 1 <= len(args['body']) <= 4000 and args['body'].strip() == args['body']
                if action in ('topic', 'reply'):
                    assert target['visibility'] == 'public'
                if action == 'topic':
                    assert args['workCard'] == {'workId': target['work_id'], 'versionId': target['version_id']}
                    assert args['workId'] == target['work_id']
                elif action == 'issue':
                    assert args['workId'] == target['work_id'] and args['versionContextId'] == target['version_id']
                    assert args['visibility'] == target['visibility'] and 2 <= len(args['title']) <= 120
                elif action == 'comment':
                    assert args['issueId'] == target['issue_id'] == receipt['issue_id']
                else:
                    assert args['topicId'] == target['topic_id'] == receipt['topic_id']
            assert ('revision' in c) == schema['revision']
            if previous:
                assert c['target']['operation_id'] == previous['receipt']['operationId']
                assert c['snapshot'] == previous['constraints']['snapshot']
                assert c['decision_id'] == previous['constraints']['decision_id']
            if name == 'draft.create':
                assert args == payload['work'] and digest(args) == target['intent']
                assert basis == dict(intent=target['intent'], visibility='private')
                assert args['allowFork'] is False and args['kind'] == 'doc' and 1 <= len(args['title']) <= 80
            elif name == 'draft.version':
                assert args.pop('workId') == previous['receipt']['work_id'] == c['target']['work_id']
                assert args == payload['version'] and args['publish'] is False and args['creation'] == {}
                assert args['semver'] == 'v1.0.0' and args['license'] in fixture['constants']['licenses']
                file, = args['files']
                assert file['encoding'] == 'utf8' and len(file['content'].encode()) <= 128 * 1024
                assert not file['path'].startswith('.') and file['path'].lower().endswith('.md')
                assert not re.search(r'[/\\\x00-\x1f]', file['path'])
                assert digest(payload['work']) == target['intent'] and target['work_id'] == receipt['work_id']
            elif name.endswith('.start'):
                assert args['goal'] == schema['action'] and args.items() <= payload.items()
                assert receipt['revision'] == 1
            elif name.endswith('.advance'):
                assert args['action'] == schema['action'] == flow['payload']['action']
                assert args['expectedSnapshot'] == c['snapshot']['expectedSnapshot'] == flow['basis']['expectedSnapshot']
                assert receipt['status'] == ('waiting' if basis['approvalRequired'] else 'active')
                if previous:
                    assert args['taskId'] == previous['receipt']['task_id']
                    assert args['revision'] == previous['receipt']['revision']
                else:
                    for key in ('taskId', 'revision'):
                        assert args[key] == basis[key] == payload[key]
            else:
                assert args == flow['payload']
            vectors['flows.' + flow['name'] + '.' + name.split('.')[1]] = dict(step, basis=basis)
            previous = step
    assert exercised == {name for name, row in ops.items() if row['status'] == 'supported'}
    for key in ['decision-status', 'review-receipt']:
        assert fixture[key]['response']['request_hash'] == digest(fixture[key]['request'])
    q = fixture['delegations']['request']
    assert fixture['decision-status']['request']['interaction_hash'] == digest([
        q[k] for k in ('login_sid', 'workspace_id', 'conversation_id', 'turn_id')])
    for key in ['assertion', 'decision-status', 'access-status']:
        obj = fixture[key]['claims' if key == 'assertion' else 'request']
        assert all(q[k] == obj[k] for k in ('constraints', 'purpose', 'resource', 'scope', 'client_id', 'decision_expires_at', 'delegation_generation', 'write_generation', 'write_epoch'))
    assert fixture['client_assertion']['claims']['user_jti'] == fixture['assertion']['claims']['jti']
    assert fixture['review-status']['response'] == dict(fixture['review-context']['response'],
                                                     active=True, checked_at=fixture['assertion']['claims']['iat'])
    root = fixture['review-status']['request']
    assert fixture['review-facts']['request'] == dict(root, kind='preview')
    assert fixture['review-facts']['response']['basis'] == fixture['flows'][0]['basis']
    assert fixture['result']['request'] == dict(root, kind='result', idempotency_key=q['constraints']['idempotency_key'])
    assert fixture['result']['response']['receipt'] == vectors['flows.draft.create']['receipt']
    assert fixture['review-receipt']['request']['constraints'] == vectors['flows.draft.version']['constraints']
    assert fixture['review-receipt']['request']['previous_key'] == q['constraints']['idempotency_key']
    assert fixture['use'] == dict(fixture['access-status']['request'], stage='use')
    assert fixture['access-status']['response'] == dict(fixture['access-status']['request'], active=True,
                                                      checked_at=fixture['assertion']['claims']['iat'],
                                                      expires_at=fixture['assertion']['claims']['exp'])
    m3 = json.loads(Path(__file__).with_name('m3.json').read_text())
    for case in fixture['negative']:
        check_negative(fixture, vectors, case, m3)
    print('M4 vectors OK (%d flows, %d negative cases)' % (len(fixture['flows']), len(fixture['negative'])))


if __name__ == '__main__':
    check(json.loads(Path(__file__).with_name('m4.json').read_text()))
