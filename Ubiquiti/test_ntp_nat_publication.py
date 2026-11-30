"""Publication transitions; optional retained bundle uses the same cases."""
import copy
import datetime
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location('publication', Path(__file__).with_name('ntp-nat-publication.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Publication(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(os.environ.get('NTP_NAT_TEST_BUNDLE', self.temp.name))
        if 'NTP_NAT_TEST_BUNDLE' not in os.environ:
            baseline = {'_id': 'redirect', 'protocol': 'tcp_udp', 'rule_index': 0, 'logging': False, 'unknown_field': 'preserve'}
            group = {'_id': 'servers', 'group_members': ['10.1.0.50', '10.1.0.51', '10.1.3.1'], 'unknown': False}
            source = {'_id': 'clients', 'group_members': ['10.1.0.48']}
            files = {'nat-baseline.json': [baseline], 'redirect-candidate.json': dict(baseline, protocol='udp'), 'server-group-baseline.json': group, 'server-group-candidate.json': dict(group, group_members=group['group_members'][:2]), 'redirect-group-baseline.json': source, 'groups-baseline.json': [source, group], 'snat-candidate.json': {'description': 'NTP Redirect Return', 'protocol': 'udp', 'enabled': True}}
            for name, value in files.items():
                (self.directory / name).write_text(json.dumps(value))
        self.load = lambda n: json.loads((self.directory / n).read_text())
        self.actual = {'nat': self.load('nat-baseline.json'), 'groups': {'meta': {'rc': 'ok'}, 'data': self.load('groups-baseline.json')}}
        self.identifier = '11111111-1111-4111-8111-111111111111'

    def apply(self, action):
        method, path, value = m.operation(self.directory, action, self.actual, self.identifier)
        if method == 'POST':
            self.actual['nat'].append(dict(value, _id=self.identifier))
        elif method == 'DELETE':
            self.actual['nat'] = [n for n in self.actual['nat'] if n['_id'] != self.identifier]
        else:
            rows = self.actual['groups']['data'] if path.startswith(m.GROUPS) else self.actual['nat']
            rows[:] = [copy.deepcopy(value) if x['_id'] == value['_id'] else x for x in rows]
        return method, path, value

    def test_forward_inverse_exact(self):
        before = copy.deepcopy(self.actual)
        for action in ['create', 'udp', 'group', 'restore-group', 'restore-redirect', 'delete']:
            self.apply(action)
        self.assertEqual(self.actual, before)

    def test_duplicate_create_and_wrong_order(self):
        with self.assertRaises(AssertionError):
            self.apply('group')
        self.apply('create')
        with self.assertRaises(AssertionError):
            self.apply('create')

    def test_unrelated_and_protected_drift(self):
        self.actual['groups']['data'][0]['new'] = 'drift'
        with self.assertRaises(AssertionError):
            self.apply('create')

    def test_unknown_companion_field_and_wrong_id(self):
        self.apply('create')
        with self.assertRaises(AssertionError):
            m.operation(self.directory, 'delete', self.actual, '22222222-2222-4222-8222-222222222222')
        self.actual['nat'][-1]['unexpected'] = True
        with self.assertRaises(AssertionError):
            self.apply('delete')

    def test_uncertain_create_reconciles_without_second_post(self):
        self.apply('create')  # response lost after server mutation
        self.assertEqual(m.state(self.directory, self.actual)[2], self.identifier)
        self.apply('delete')
        self.assertEqual(m.state(self.directory, self.actual), ('baseline', 'baseline', None))

    def test_http_denial_retains_status_without_body_or_retry(self):
        log = Path(self.temp.name) / 'http'; log.mkdir()
        api = m.API(log); api.key = 'private-test-value'
        connection = MagicMock()
        response = connection.getresponse.return_value
        response.status = 403; response.read.return_value = b'private response'
        with patch.object(m.socket, 'create_connection'), patch.object(m.http.client, 'HTTPSConnection', return_value=connection), patch.object(api.context, 'wrap_socket'):
            with self.assertRaises(AssertionError):
                api.request('PUT', m.NAT + '/reviewed-id', {'enabled': False})
        result = json.loads((log / 'failure-01.json').read_text())
        self.assertEqual(result['status'], 403)
        self.assertNotIn('body', result)
        self.assertEqual(connection.request.call_count, 1)

    def test_transport_exception_retains_uncertainty(self):
        log = Path(self.temp.name) / 'http'; log.mkdir()
        api = m.API(log); api.key = 'private-test-value'
        connection = MagicMock(); connection.getresponse.side_effect = TimeoutError('uncertain')
        with patch.object(m.socket, 'create_connection'), patch.object(m.http.client, 'HTTPSConnection', return_value=connection), patch.object(api.context, 'wrap_socket'):
            with self.assertRaises(TimeoutError):
                api.request('POST', m.NAT, {'enabled': False})
        result = json.loads((log / 'failure-01.json').read_text())
        self.assertIsNone(result['status'])
        self.assertEqual(result['error_type'], 'TimeoutError')
        self.assertEqual(connection.request.call_count, 1)

    def test_intent_exclusive(self):
        target = Path(self.temp.name) / 'intent.json'
        m.save(target, {'method': 'POST'})
        with self.assertRaises(FileExistsError):
            m.save(target, {'method': 'POST'})
        self.assertEqual(json.loads(target.read_text()), {'method': 'POST'})


class PairedPublication(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        retained = os.environ.get('NTP_PAIR_TEST_BUNDLE')
        if retained:
            for name in ('baseline.json', 'candidate.json', 'rollback.json'):
                (self.directory / name).write_bytes((Path(retained) / name).read_bytes())
        else:
            baseline = {'groups': {'meta': {'rc': 'ok'}, 'data': [{'_id': 'servers', 'group_members': ['10.1.0.50', '10.1.0.51']}]}, 'nat': [
                {'_id': 'redirect', 'type': 'DNAT', 'rule_index': 0, 'protocol': 'udp', 'ip_address': '10.1.0.50', 'unknown': 'keep'},
                {'_id': 'return', 'type': 'SNAT', 'rule_index': 1, 'protocol': 'udp', 'ip_address': '10.1.0.1', 'destination_filter': {'address': '10.1.0.50'}, 'unknown': 'keep'},
            ]}
            candidate = copy.deepcopy(baseline)
            candidate['nat'][0]['ip_address'] = '10.1.0.51'
            candidate['nat'][1]['destination_filter']['address'] = '10.1.0.51'
            for name, value in [('baseline.json', baseline), ('candidate.json', candidate), ('rollback.json', baseline)]:
                (self.directory / name).write_bytes(m.encoded(value))
        self.baseline, self.candidate = m.pair_inputs(self.directory)
        self.actual = copy.deepcopy(self.baseline)
        self.api = MagicMock()
        self.api.request.side_effect = self.mutate
        self.api.snapshot.side_effect = lambda: copy.deepcopy(self.actual)
        self.sequence = 0

    def mutate(self, method, path, body):
        self.assertEqual(method, 'PUT')
        self.assertEqual(path, m.NAT + '/' + body['_id'])
        self.actual['nat'] = [copy.deepcopy(body) if r['_id'] == body['_id'] else r for r in self.actual['nat']]

    def publish(self, action):
        self.sequence += 1
        log = self.directory / ('log-%d' % self.sequence); log.mkdir()
        m.publish_pair(self.directory, action, copy.deepcopy(self.actual), self.api, log, 'test-digest')
        return log

    def test_complete_pair_and_exact_rollback(self):
        for action in ('handover-snat', 'handover-dnat'):
            self.publish(action)
        self.assertEqual(self.actual, self.candidate)
        for action in ('recover-dnat', 'recover-snat'):
            self.publish(action)
        self.assertEqual(self.actual, self.baseline)
        self.assertEqual(self.api.request.call_count, 4)

    def test_first_save_only_restores_without_redirect_write(self):
        self.publish('handover-snat')
        self.publish('recover-snat')
        self.assertEqual(self.actual, self.baseline)
        self.assertEqual(self.api.request.call_count, 2)

    def test_unknown_save_never_replayed_before_or_after_application(self):
        for action in ('handover-snat', 'handover-dnat'):
            for applied in (False, True):
                with self.subTest(action=action, applied=applied):
                    # Independent attempt workspace for every distinct failure.
                    case = PairedPublication(); case.setUp()
                    try:
                        if action == 'handover-dnat': case.publish('handover-snat')
                        def uncertain(method, path, body):
                            if applied: case.mutate(method, path, body)
                            raise TimeoutError('response lost')
                        case.api.request.side_effect = uncertain
                        with self.assertRaises(TimeoutError): case.publish(action)
                        calls = case.api.request.call_count
                        case.api.request.side_effect = case.mutate
                        with self.assertRaises((AssertionError, FileExistsError)): case.publish(action)
                        self.assertEqual(case.api.request.call_count, calls)
                        current = m.pair_state(case.directory, case.actual)
                        if current == ('j2', 'j2'): case.publish('recover-dnat')
                        if m.pair_state(case.directory, case.actual) == ('j1', 'j2'): case.publish('recover-snat')
                        self.assertEqual(case.actual, case.baseline)
                    finally:
                        case.doCleanups()

    def test_drift_and_wrong_order_block_all_writes(self):
        for action in ('handover-dnat', 'recover-dnat', 'recover-snat'):
            with self.assertRaises(AssertionError): self.publish(action)
        self.actual['nat'][0]['unexpected'] = True
        with self.assertRaises(AssertionError): self.publish('handover-snat')
        self.actual = copy.deepcopy(self.baseline)
        self.actual['groups']['data'][0]['changed'] = True
        with self.assertRaises(AssertionError): self.publish('handover-snat')
        self.assertEqual(self.api.request.call_count, 0)

    def test_candidate_or_rollback_cannot_expand_scope(self):
        self.candidate['groups']['data'][0]['changed'] = True
        (self.directory / 'candidate.json').write_bytes(m.encoded(self.candidate))
        with self.assertRaises(AssertionError): self.publish('handover-snat')
        self.assertEqual(self.api.request.call_count, 0)

    def test_deadline_survives_reconnect_and_allows_recovery(self):
        self.publish('handover-snat')
        p = self.directory / 'handover-snat-intent.json'
        intent = json.loads(p.read_text())
        intent['utc'] = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=121)).isoformat()
        p.write_bytes(m.encoded(intent))
        with self.assertRaisesRegex(AssertionError, 'deadline'): self.publish('handover-dnat')
        self.assertEqual(self.api.request.call_count, 1)
        self.publish('recover-snat')
        self.assertEqual(self.actual, self.baseline)

    def test_readback_mismatch_retains_observed_and_expected(self):
        self.api.request.side_effect = None  # acknowledged but not applied
        with self.assertRaisesRegex(AssertionError, 'readback mismatch'): self.publish('handover-snat')
        log = self.directory / 'log-1'
        self.assertEqual(json.loads((log / 'after.json').read_text()), self.baseline)
        self.assertEqual(json.loads((log / 'classification.json').read_text())['expected'], ['j1', 'j2'])
        self.assertFalse((log / 'complete.json').exists())

    def test_recovery_response_loss_retains_state_without_second_write(self):
        for action in ('recover-dnat', 'recover-snat'):
            for applied in (False, True):
                with self.subTest(action=action, applied=applied):
                    case = PairedPublication(); case.setUp()
                    try:
                        case.publish('handover-snat')
                        if action == 'recover-dnat': case.publish('handover-dnat')
                        before = copy.deepcopy(case.actual)
                        def uncertain(method, path, body):
                            if applied: case.mutate(method, path, body)
                            raise TimeoutError('inverse response lost')
                        case.api.request.side_effect = uncertain
                        with self.assertRaises(TimeoutError): case.publish(action)
                        calls = case.api.request.call_count
                        case.api.request.side_effect = case.mutate
                        with self.assertRaises((AssertionError, FileExistsError)): case.publish(action)
                        self.assertEqual(case.api.request.call_count, calls)
                        observed = m.pair_state(case.directory, case.actual)
                        self.assertEqual(observed, ('j1', 'j2') if applied and action == 'recover-dnat' else ('j1', 'j1') if applied else m.pair_state(case.directory, before))
                    finally:
                        case.doCleanups()

    def test_exact_deadline_and_late_readback_cannot_complete(self):
        self.publish('handover-snat')
        p = self.directory / 'handover-snat-intent.json'
        start = datetime.datetime.fromisoformat(json.loads(p.read_text())['utc'])
        with patch.object(m.datetime, 'datetime') as clock:
            clock.fromisoformat.return_value = start
            clock.now.return_value = start + datetime.timedelta(seconds=120)
            with self.assertRaisesRegex(AssertionError, 'deadline'): self.publish('handover-dnat')
        self.assertEqual(self.api.request.call_count, 1)
        def delayed_snapshot():
            intent = json.loads(p.read_text())
            intent['utc'] = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=121)).isoformat()
            p.write_bytes(m.encoded(intent))
            return copy.deepcopy(self.actual)
        self.api.snapshot.side_effect = delayed_snapshot
        with self.assertRaisesRegex(AssertionError, 'deadline'): self.publish('handover-dnat')
        log = self.directory / ('log-%d' % self.sequence)
        self.assertTrue((log / 'after.json').exists())
        self.assertFalse((log / 'complete.json').exists())
        self.assertEqual(self.actual, self.candidate)

    def test_main_retains_partial_failure_and_requires_executable_seal(self):
        (self.directory / 'manifest.json').write_text('{"execution_ready": false}')
        receipt = {'manifest_sha256': 'test-digest', 'deadline_utc': (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).isoformat()}
        (self.directory / 'execution-receipt.json').write_bytes(m.encoded(receipt))
        log = self.directory / 'main-log'
        args = ['publication', 'handover-snat', '--sha256', 'test-digest', '--record', str(log)]
        def lost(method, path, body):
            self.mutate(method, path, body)
            raise TimeoutError('lost')
        self.api.request.side_effect = lost
        with patch.object(m, '__file__', str(self.directory / 'publication.py')), patch.object(m, 'verify'), patch.object(m, 'API', return_value=self.api), patch.object(sys, 'argv', args):
            with self.assertRaisesRegex(AssertionError, 'not executable'): m.main()
            self.api.login.assert_not_called()
            (self.directory / 'manifest.json').write_text('{"execution_ready": true}')
            with self.assertRaises(SystemExit): m.main()
        self.assertTrue(json.loads((log / 'terminal.json').read_text())['write_may_have_occurred'])
        self.assertEqual(json.loads((log / 'before.json').read_text()), self.baseline)
        self.assertEqual(m.pair_state(self.directory, self.actual), ('j1', 'j2'))
        self.assertEqual(self.api.request.call_count, 1)


if __name__ == '__main__':
    unittest.main()
