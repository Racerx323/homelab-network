#!/usr/bin/env python3
"""Replacement binding: coverage/continuity and partial transport retention."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import time
from test_policy import Fake, baseline, SPEC
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('runner', HERE / 'run.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def sample():
    hosts = ['a.example', 'b.example', 'c.example']
    profile = {'hostname': 'j2-svntp', 'mac': 'dc:a6:32:eb:46:81',
               'protected_sha256': {'/etc/ntp.conf': 'a' * 64},
               'address': '10.1.0.50', 'username': 'ama', 'identity_file': '/private/key',
               'known_hosts': '/private/pins', 'host_key_alias': '10.1.3.21'}
    spec = {'host_profile': profile, 'mac': profile['mac'],
            'probe_recipe': {'upstreams': hosts, 'ntp_uid': 999, 'ntp_gid': 985}}
    identity = {'hostname': profile['hostname'], 'mac': profile['mac'],
                'hashes': profile['protected_sha256'],
                'boot_id': '58d2ab39-a380-4a28-863f-1c9161e6800d'}
    routes, rows = [], []
    for host in hosts:
        for family, address, local in [(4, '162.159.200.1', '10.1.0.50'),
                                       (6, '2606:4700:f1::1', '2600:1702:7370::1')]:
            endpoint = {'hostname': host, 'family': family, 'address': address}
            routes.append({'endpoint': endpoint, 'route': [{'dev': 'eth0'}]})
            for context, uid, gid in [('root', 0, 0), ('ntp', 999, 985)]:
                rows.append(dict(endpoint, context=context, uid=uid, gid=gid,
                                 port=4460, connected=True, local_address=local))
    return spec, {'identity': identity, 'routes': routes, 'probes': rows}


def raw(result):
    return json.dumps({'phase': 'complete', 'value': result}).encode()


class ReplacementTests(unittest.TestCase):
    def test_new_boot_before_admission_allowed_but_mid_operation_stops(self):
        spec, result = sample()
        admitted = copy.deepcopy(result['identity'])
        result['identity']['boot_id'] = '78795782-721d-4b09-85be-78a5250f139c'
        r.replacement_result(raw(result), spec, True)
        with self.assertRaisesRegex(ValueError, 'continuity'):
            r.replacement_result(raw(result), spec, True, admitted)

    def test_wrong_host_mac_config_and_duplicate_coverage_rejected(self):
        for field, value in [('hostname', 'j2-svntp1'), ('mac', 'e4:5f:01:31:fa:d9'), ('hashes', {})]:
            spec, result = sample()
            result['identity'][field] = value
            with self.assertRaises(ValueError):
                r.replacement_result(raw(result), spec, False)
        spec, result = sample()
        result['probes'][-1] = copy.deepcopy(result['probes'][0])
        with self.assertRaises(ValueError):
            r.replacement_result(raw(result), spec, False)

    def test_refusal_valid_before_but_not_after_and_route_must_match(self):
        spec, result = sample()
        result['probes'][0]['connected'] = False
        r.replacement_result(raw(result), spec, False)
        with self.assertRaisesRegex(ValueError, 'acceptance'):
            r.replacement_result(raw(result), spec, True)
        result['routes'][0]['route'][0]['dev'] = 'wlan0'
        with self.assertRaisesRegex(ValueError, 'interface'):
            r.replacement_result(raw(result), spec, False)

    def test_runner_publication_then_refusal_uses_real_replacement_capture_and_recovery(self):
        host_spec, observation = sample()
        for fail_after in (False, True):
            with self.subTest(fail_after=fail_after), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                spec = dict(SPEC | host_spec, capture_mode='host-stdin', execution_inputs={},
                            prepared_epoch=int(time.time()), start_before_epoch=int(time.time()) + 300)
                files = {'spec.json': r.encoded(spec), 'baseline.json': r.encoded(baseline()),
                         'policy.py': (HERE / 'policy.py').read_bytes(),
                         'host_probe.py': (HERE / 'host_probe.py').read_bytes(), 'network.py': b'pass'}
                api = Fake()
                phases = []
                def observed(argv, **kwargs):
                    phase = Path(kwargs['stdout'].name).parent.name
                    phases.append(phase)
                    row = copy.deepcopy(observation)
                    if phase == 'after' and fail_after:
                        row['probes'][0]['connected'] = False
                    kwargs['stdout'].write(raw(row))
                    return SimpleNamespace(returncode=0)
                with patch.object(r, 'unpack', return_value=files), patch.object(r, 'API', return_value=api), \
                        patch.object(r.subprocess, 'run', side_effect=observed):
                    result = r.execute(SimpleNamespace(bundle=root / 'bundle.tar', sha256='test', mode='apply'))
                self.assertEqual(result['state'], 'recovered_after_failure' if fail_after else 'accepted')
                self.assertEqual(phases, ['before', 'after', 'recovery'] if fail_after else ['before', 'after'])
                self.assertTrue((root / 'before/identity.json').exists())
                if fail_after:
                    self.assertEqual(api.snapshot(), baseline())
                    self.assertFalse((root / 'apply/accepted.json').exists())

    def test_recovery_resume_never_accepts_or_replays_incomplete_observation(self):
        spec, observation = sample()
        spec = dict(SPEC | spec, capture_mode='host-stdin', execution_inputs={})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for phase in ('apply', 'before', 'recovery'):
                (root / phase).mkdir()
            r.write(root / 'apply/authorization.json', {})
            r.write(root / 'before/identity.json', observation['identity'])
            r.write(root / 'recovery/stdout.jsonl', b'{"phase":"failed"}\n')
            files = {'spec.json': r.encoded(spec), 'baseline.json': r.encoded(baseline()),
                     'policy.py': (HERE / 'policy.py').read_bytes()}
            with patch.object(r, 'unpack', return_value=files), patch.object(r, 'API', return_value=Fake()), \
                    patch.object(r.subprocess, 'run', side_effect=AssertionError('must not replay')):
                result = r.execute(SimpleNamespace(bundle=root / 'bundle.tar', sha256='test', mode='recover'))
            self.assertEqual(result, {'state': 'held', 'recovery_required': True})

    def test_settling_waits_full_interval_with_bounded_sleeps(self):
        now = [10.0]
        sleeps, events = [], {}
        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds
        with patch.object(r.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(r.time, 'sleep', side_effect=sleep):
            r.wait_for_settling(180, 'after', lambda n, v: events.update({n: v}))
        self.assertEqual(sleeps, [60, 60, 60])
        self.assertEqual(events['after-wait-complete.json']['elapsed_seconds'], 180)

    def test_settled_runner_acceptance_and_recovery_behavior(self):
        host_spec, observation = sample()
        for failure in ('none', 'after-confirmation', 'recovery-mismatch'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                spec = dict(SPEC | host_spec, capture_mode='host-stdin', execution_inputs={},
                            prepared_epoch=int(time.time()), start_before_epoch=int(time.time()) + 3600,
                            settling={'initial_seconds': 180, 'confirmation_seconds': 30, 'rounds': 2})
                files = {'spec.json': r.encoded(spec), 'baseline.json': r.encoded(baseline()),
                         'policy.py': (HERE / 'policy.py').read_bytes(),
                         'host_probe.py': (HERE / 'host_probe.py').read_bytes(), 'network.py': b'pass'}
                api = Fake()
                clock, phases = [0.0], []
                def observed(argv, **kwargs):
                    phase = Path(kwargs['stdout'].name).parent.name
                    phases.append((phase, clock[0]))
                    row = copy.deepcopy(observation)
                    refusing = phase == 'before' or (phase.startswith('recovery') and failure != 'recovery-mismatch')
                    if refusing:
                        for probe in row['probes']:
                            if probe['family'] == 6:
                                probe['connected'] = False
                    if (failure == 'after-confirmation' and phase == 'after-confirmation') or (failure == 'recovery-mismatch' and phase == 'after'):
                        row['probes'][0]['connected'] = False
                    kwargs['stdout'].write(raw(row))
                    return SimpleNamespace(returncode=0)
                def sleep(seconds):
                    self.assertLessEqual(seconds, 60)
                    clock[0] += seconds
                with patch.object(r, 'unpack', return_value=files), patch.object(r, 'API', return_value=api), \
                        patch.object(r.subprocess, 'run', side_effect=observed), \
                        patch.object(r.time, 'sleep', side_effect=sleep), \
                        patch.object(r.time, 'monotonic', side_effect=lambda: clock[0]):
                    result = r.execute(SimpleNamespace(bundle=root / 'bundle.tar', sha256='test', mode='apply'))
                self.assertEqual(phases[0], ('before', 0))
                self.assertEqual(phases[1], ('after', 180))
                if failure != 'recovery-mismatch':
                    self.assertEqual(phases[2], ('after-confirmation', 210))
                if failure == 'none':
                    self.assertEqual(result['state'], 'accepted')
                elif failure == 'after-confirmation':
                    self.assertEqual(phases[-2:], [('recovery', 390), ('recovery-confirmation', 420)])
                    self.assertEqual(result['state'], 'recovered_after_failure')
                    self.assertEqual(api.snapshot(), baseline())
                else:
                    self.assertEqual(phases[-1], ('recovery', 360))
                    self.assertEqual(result['state'], 'held')
                    self.assertEqual(api.snapshot(), baseline())
                    self.assertIn('packet behavior differs', (root / 'automatic-recovery/failure.json').read_text())

    def test_transport_failure_retains_output_status_and_prevents_replay(self):
        spec, unused = sample()
        files = {'host_probe.py': b'pass', 'network.py': b'pass'}
        for timeout in (False, True):
            with self.subTest(timeout=timeout), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                def failed(argv, **kwargs):
                    self.assertIn('StrictHostKeyChecking=yes', argv)
                    kwargs['stdout'].write(b'{"phase":"identity"}\n')
                    kwargs['stderr'].write(b'failure\n')
                    if timeout:
                        raise subprocess.TimeoutExpired(argv, 110)
                    return SimpleNamespace(returncode=1)
                with patch.object(r.subprocess, 'run', side_effect=failed):
                    with self.assertRaises(ValueError):
                        r.replacement_capture(directory, spec, files, 'before', lambda *args: None)
                self.assertTrue((directory / 'before/stdout.jsonl').read_bytes())
                status = json.loads((directory / 'before/status.json').read_text())
                self.assertEqual(status['timed_out'], timeout)
                with self.assertRaises(FileExistsError):
                    r.replacement_capture(directory, spec, files, 'before', lambda *args: None)


if __name__ == '__main__':
    unittest.main()
