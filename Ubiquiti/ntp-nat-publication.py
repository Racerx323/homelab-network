#!/usr/bin/env python3
"""One reviewed NAT/group request, with durable intent and bounded readback.

The runbook owns progression and acceptance. This helper never retries a write
or executes rollback automatically. All payloads come from the sealed bundle.
"""
import argparse
import copy
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import time
import uuid

HOST = 'udmbt.local.theama.co'
IP = '10.1.0.1'
NAT = '/proxy/network/v2/api/site/default/nat'
GROUPS = '/proxy/network/api/s/default/rest/firewallgroup'


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def save(path, value):
    with path.open('xb') as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(directory, expected):
    assert digest(directory / 'manifest.json') == expected, 'manifest digest'
    manifest = json.loads((directory / 'manifest.json').read_text())
    for name, wanted in manifest['files'].items():
        assert Path(name).name == name and not (directory / name).is_symlink(), 'member path'
        assert digest(directory / name) == wanted, 'member digest: ' + name


def state(directory, actual, companion_id=None):
    """Classify complete relevant objects, not names or a subset of fields."""
    load = lambda name: json.loads((directory / name).read_text())
    baseline = load('nat-baseline.json')[0]
    candidate = load('redirect-candidate.json')
    group_base = load('server-group-baseline.json')
    group_new = load('server-group-candidate.json')
    groups = actual['groups']['data']
    assert actual['groups']['meta']['rc'] == 'ok', 'group envelope'
    selected = [g for g in groups if g['_id'] == group_base['_id']]
    assert len(selected) == 1, 'server group identity'
    redirect_group = load('redirect-group-baseline.json')
    assert [g for g in groups if g['_id'] == redirect_group['_id']] == [redirect_group], 'source group drift'
    # Preserve every unrelated group as captured; array ordering is immaterial.
    others = lambda rows: sorted([g for g in rows if g['_id'] != group_base['_id']], key=lambda g: g['_id'])
    assert others(groups) == others(load('groups-baseline.json')), 'unrelated group drift'
    redirects = [n for n in actual['nat'] if n['_id'] == baseline['_id']]
    assert len(redirects) == 1, 'redirect identity'
    r = 'baseline' if redirects[0] == baseline else 'candidate' if redirects[0] == candidate else 'drift'
    g = 'baseline' if selected[0] == group_base else 'candidate' if selected[0] == group_new else 'drift'
    assert 'drift' not in (r, g), 'protected object drift'
    extra = [n for n in actual['nat'] if n['_id'] != baseline['_id']]
    if not extra:
        return r, g, None
    assert len(extra) == 1, 'unexpected NAT object'
    obj = dict(extra[0]); identifier = obj.pop('_id')
    assert str(uuid.UUID(identifier)) == identifier, 'companion ID'
    assert obj == load('snat-candidate.json'), 'companion readback differs; do not coerce defaults'
    assert companion_id in (None, identifier), 'companion ID changed'
    return r, g, identifier


def operation(directory, action, actual, owned_id=None):
    r, g, c = state(directory, actual, owned_id)
    load = lambda n: json.loads((directory / n).read_text())
    redirect = load('nat-baseline.json')[0]
    group = load('server-group-baseline.json')
    if action == 'create':
        assert (r, g, c) == ('baseline', 'baseline', None), 'create admission'
        return 'POST', NAT, load('snat-candidate.json')
    if action == 'udp':
        assert c == owned_id and c and (r, g) == ('baseline', 'baseline'), 'UDP admission'
        return 'PUT', NAT + '/' + redirect['_id'], load('redirect-candidate.json')
    if action == 'group':
        assert c == owned_id and c and (r, g) == ('candidate', 'baseline'), 'group admission'
        return 'PUT', GROUPS + '/' + group['_id'], load('server-group-candidate.json')
    if action == 'restore-group':
        assert g == 'candidate', 'group restore admission'
        return 'PUT', GROUPS + '/' + group['_id'], group
    if action == 'restore-redirect':
        assert r == 'candidate' and g == 'baseline', 'redirect restore admission'
        return 'PUT', NAT + '/' + redirect['_id'], redirect
    if action == 'delete':
        assert (r, g) == ('baseline', 'baseline') and c and c == owned_id, 'delete admission'
        return 'DELETE', NAT + '/' + c, {}
    raise ValueError('unknown action')


PAIR_ACTIONS = ('handover-snat', 'handover-dnat', 'recover-dnat', 'recover-snat')


def pair_inputs(directory):
    """Only the two approved address leaves may differ; rollback is repaired J1."""
    load = lambda name: json.loads((directory / name).read_text())
    baseline, candidate = load('baseline.json'), load('candidate.json')
    assert load('rollback.json') == baseline, 'rollback must preserve repaired baseline'
    assert len(baseline['nat']) == 2, 'exact NAT pair required'
    rows = {r['type']: r for r in baseline['nat']}
    assert set(rows) == {'DNAT', 'SNAT'}, 'NAT pair types'
    d, s = rows['DNAT'], rows['SNAT']
    assert d['_id'] != s['_id'] and (d['rule_index'], s['rule_index']) == (0, 1), 'pair identity/order'
    assert d['ip_address'] == s['destination_filter']['address'] == '10.1.0.50', 'J1 baseline'
    assert s['ip_address'] == '10.1.0.1', 'return translation'
    assert d['protocol'] == s['protocol'] == 'udp', 'UDP only'
    expected = copy.deepcopy(baseline)
    for row in expected['nat']:
        if row['type'] == 'DNAT':
            row['ip_address'] = '10.1.0.51'
        else:
            row['destination_filter']['address'] = '10.1.0.51'
    assert candidate == expected, 'candidate changes outside paired addresses'
    return baseline, candidate


def pair_state(directory, actual):
    baseline, candidate = pair_inputs(directory)
    assert actual['groups'] == baseline['groups'], 'group drift'
    assert len(actual['nat']) == 2, 'unexpected NAT objects'
    result = []
    for kind in ('DNAT', 'SNAT'):
        before = next(r for r in baseline['nat'] if r['type'] == kind)
        after = next(r for r in candidate['nat'] if r['type'] == kind)
        selected = [r for r in actual['nat'] if r['_id'] == before['_id']]
        assert len(selected) == 1, 'pair identity drift'
        assert selected[0] in (before, after), 'protected NAT object drift'
        result.append('j1' if selected[0] == before else 'j2')
    assert tuple(result) != ('j2', 'j1'), 'unreviewed reverse partial state'
    return tuple(result)


def pair_operation(directory, action, actual):
    current = pair_state(directory, actual)
    baseline, candidate = pair_inputs(directory)
    allowed, kind, source, expected = {
        'handover-snat': (('j1', 'j1'), 'SNAT', candidate, ('j1', 'j2')),
        'handover-dnat': (('j1', 'j2'), 'DNAT', candidate, ('j2', 'j2')),
        'recover-dnat': (('j2', 'j2'), 'DNAT', baseline, ('j1', 'j2')),
        'recover-snat': (('j1', 'j2'), 'SNAT', baseline, ('j1', 'j1')),
    }[action]
    assert current == allowed, 'paired action out of order'
    row = next(r for r in source['nat'] if r['type'] == kind)
    return 'PUT', NAT + '/' + row['_id'], row, expected


def pair_time(directory, action):
    """First intent owns the forward deadline, including reconnects/readbacks."""
    if action not in ('handover-snat', 'handover-dnat'):
        return
    intent = directory / 'handover-snat-intent.json'
    assert intent.exists() or action == 'handover-snat', 'missing first intent'
    if intent.exists():
        start = datetime.datetime.fromisoformat(json.loads(intent.read_text())['utc'])
        elapsed = (datetime.datetime.now(datetime.timezone.utc) - start).total_seconds()
        assert 0 <= elapsed < 120, 'pair deadline; read back then recover'


def publish_pair(directory, action, actual, api, log, sha256):
    """One request, evidence before assertions, no automatic replay or recovery."""
    method, path, body, expected = pair_operation(directory, action, actual)
    pair_time(directory, action)
    save(directory / (action + '-intent.json'), {
        'method': method, 'path': path, 'body': body, 'sha256': sha256,
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    })
    # Check again immediately before mutation, and after readback. A timeout or
    # late readback remains uncertain/failed, even if the controller applied it.
    pair_time(directory, action)
    api.request(method, path, body)
    after = api.snapshot()
    save(log / 'after.json', after)
    observed = pair_state(directory, after)
    save(log / 'classification.json', {'state': observed, 'expected': expected})
    assert observed == expected, 'paired write readback mismatch'
    pair_time(directory, action)
    save(log / 'complete.json', {'complete': True, 'state': observed})


class API:
    def __init__(self, log):
        self.key = None
        self.log = log
        self.count = 0
        self.total = 0
        self.deadline = time.monotonic() + 90
        self.context = ssl.create_default_context()

    def request(self, method, path, payload=None):
        self.count += 1
        assert self.count <= 12 and time.monotonic() < self.deadline, 'request/time bound'
        c = http.client.HTTPSConnection(HOST, timeout=10, context=self.context)
        raw = None
        status = None
        try:
            raw = socket.create_connection((IP, 443), timeout=10)
            c.sock = self.context.wrap_socket(raw, server_hostname=HOST)
            headers = {'Accept': 'application/json'}
            if self.key:
                headers['X-Api-Key'] = self.key
            if payload is not None:
                headers['Content-Type'] = 'application/json'
            c.request(method, path, body=None if payload is None else encoded(payload), headers=headers)
            response = c.getresponse(); status = response.status
            body = response.read(2 * 1024 ** 2 + 1); self.total += len(body)
            assert len(body) <= 2 * 1024 ** 2 and self.total <= 16 * 1024 ** 2, 'response bound'
            assert not self.key or self.key.encode() not in body, 'reflected credential'
            if path == '/':
                assert status in (200, 301, 302, 303, 307, 308), 'TLS precheck status'
                value = None
            else:
                assert 200 <= status < 300, 'HTTP status ' + str(status)
                value = json.loads(body) if body else None
            save(self.log / ('response-%02d.json' % self.count), {'method': method, 'path': path, 'status': status, 'body': value})
            return value
        except BaseException as error:
            save(self.log / ('failure-%02d.json' % self.count), {'method': method, 'path': path, 'status': status, 'error_type': type(error).__name__})
            raise
        finally:
            c.close()
            if raw is not None:
                raw.close()

    def login(self):
        assert {x[4][0] for x in socket.getaddrinfo(HOST, 443, socket.AF_INET, socket.SOCK_STREAM)} == {IP}, 'DNS identity'
        self.request('GET', '/')
        result = subprocess.run(['doppler', 'secrets', 'get', 'AUDIT_LOCAL', '--project', 'homelab-dev', '--config', 'prd_unifi', '--plain', '--no-check-version'], capture_output=True, timeout=30)
        assert result.returncode == 0, 'credential unavailable'
        self.key = result.stdout.decode().strip()
        assert self.key and '\n' not in self.key and '\r' not in self.key, 'credential shape'
        assert self.request('GET', '/proxy/network/integration/v1/info') == {'applicationVersion': '11.1.61'}, 'version drift'
        sites = self.request('GET', '/proxy/network/integration/v1/sites?limit=100&offset=0')
        assert sites['offset'] == 0 and sites['totalCount'] == len(sites['data']), 'site completeness'
        assert [x for x in sites['data'] if x['id'] == '88f7af54-98f8-306a-a1c7-c9349722b1f6'] == [{'id': '88f7af54-98f8-306a-a1c7-c9349722b1f6', 'internalReference': 'default', 'name': 'Default'}], 'site identity'

    def snapshot(self):
        return {'nat': self.request('GET', NAT), 'groups': self.request('GET', GROUPS)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['inspect', 'create', 'udp', 'group', 'restore-group', 'restore-redirect', 'delete', 'inspect-pair', *PAIR_ACTIONS])
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--record', required=True, help='new private output directory; action intent is one-use')
    parser.add_argument('--owned-id')
    args = parser.parse_args()
    directory = Path(__file__).resolve().parent
    verify(directory, args.sha256)
    paired = args.action == 'inspect-pair' or args.action in PAIR_ACTIONS
    if paired:
        assert json.loads((directory / 'manifest.json').read_text()).get('execution_ready') is True, 'preparation is not executable'
        pair_inputs(directory)
    assert (directory / 'execution-receipt.json').is_file(), 'operation approval receipt required'
    receipt = json.loads((directory / 'execution-receipt.json').read_text())
    assert receipt['manifest_sha256'] == args.sha256, 'receipt digest'
    deadline = datetime.datetime.fromisoformat(receipt['deadline_utc'])
    assert datetime.datetime.now(datetime.timezone.utc) < deadline, 'operation deadline'
    os.umask(0o077)
    log = Path(args.record); log.mkdir(mode=0o700)
    save(log / 'invocation.json', {'action': args.action, 'sha256': args.sha256, 'utc': datetime.datetime.now(datetime.timezone.utc).isoformat()})
    api = API(log)
    try:
        api.login(); before = api.snapshot(); save(log / 'before.json', before)
        if paired:
            if args.action == 'inspect-pair':
                save(log / 'classification.json', {'state': pair_state(directory, before)})
            else:
                publish_pair(directory, args.action, before, api, log, args.sha256)
            return
        if args.action == 'inspect':
            save(log / 'classification.json', {'state': state(directory, before, args.owned_id)})
            return
        method, path, body = operation(directory, args.action, before, args.owned_id)
        # Global per-action intent prevents retries under a different record name.
        save(directory / (args.action + '-intent.json'), {'method': method, 'path': path, 'body': body, 'sha256': args.sha256})
        api.request(method, path, body)
        after = api.snapshot(); save(log / 'after.json', after)
        classification = state(directory, after, args.owned_id)
        save(log / 'classification.json', {'state': classification})
        expected = {'create': ('baseline', 'baseline', True), 'udp': ('candidate', 'baseline', True), 'group': ('candidate', 'candidate', True), 'restore-group': (classification[0], 'baseline', bool(classification[2])), 'restore-redirect': ('baseline', 'baseline', bool(classification[2])), 'delete': ('baseline', 'baseline', False)}[args.action]
        assert (classification[0], classification[1], bool(classification[2])) == expected, 'write readback mismatch'
        save(log / 'complete.json', {'complete': True, 'owned_id': classification[2]})
    except BaseException as error:
        save(log / 'terminal.json', {'complete': False, 'error_type': type(error).__name__, 'write_may_have_occurred': (directory / (args.action + '-intent.json')).exists()})
        raise SystemExit('STOP: see private records; do not retry') from None
    finally:
        api.key = None


if __name__ == '__main__':
    main()
