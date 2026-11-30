"""Boundary tests; no target capacity or API-schema fidelity claim."""
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('collector', Path(__file__).with_name('inspect-ntp-nat-controller.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Boundaries(unittest.TestCase):
    def test_read_allowlist_before_transport(self):
        helper = m.load_transport()
        client = m.make_client(helper)
        with patch.object(helper.Controller, 'get', return_value={}) as get:
            client.get(m.PREFIX + '/info')
            self.assertEqual(get.call_count, 1)
            for path in ['/proxy/network/api/s/default/rest/routing',
                         m.BASE + '/nat', 'https://other.example/', m.PREFIX + '/info?extra=1']:
                with self.assertRaises(ValueError):
                    client.get(path)
            with self.assertRaises(ValueError):
                client.get('/', True)
            self.assertEqual(get.call_count, 1)

    def test_wrong_site_stops_before_policy_reads(self):
        from unittest.mock import Mock
        client = Mock()
        client.pages.return_value = [{'id': 'different-site'}]
        with self.assertRaises(ValueError):
            m.collect(client)
        client.pages.assert_called_once_with(m.PREFIX + '/sites')

    def test_selection_covers_lan_upstream_return_only(self):
        zones = [{'id': str(i), 'name': 'External' if i == 1 else str(i)} for i in range(6)]
        networks = [{'name': 'Default LAN', 'enabled': True, 'zoneId': '0'}]
        self.assertEqual(m.select_ordering_pairs(networks, zones),
                         [('0', '0'), ('0', '1'), ('1', '0')])
        # Another unrelated zone cannot change this operation's ordering scope.
        zones.append({'id': '6', 'name': 'another'})
        self.assertEqual(len(m.select_ordering_pairs(networks, zones)), 3)

    def test_selection_rejects_ambiguous_or_wrong_zone(self):
        networks = [{'name': 'Default LAN', 'enabled': True, 'zoneId': 'internal'}]
        zones = [{'id': 'internal', 'name': 'Internal'}, {'id': 'external', 'name': 'External'}]
        with self.assertRaises(ValueError):
            m.select_ordering_pairs(networks + networks, zones)
        with self.assertRaises(ValueError):
            m.select_ordering_pairs(networks, zones[1:])
        with self.assertRaises(ValueError):
            m.select_ordering_pairs(networks, zones + [zones[1]])

    def test_followup_closed_sequence_and_site_binding(self):
        from unittest.mock import Mock
        client = Mock()
        sites = {'offset': 0, 'totalCount': 1,
                 'data': [{'id': m.SITE, 'internalReference': 'default'}]}
        client.get.side_effect = [{}, sites, {}, {}, {}, [], {}, {}]
        self.assertTrue(m.collect_followup(client)['reads_complete'])
        self.assertEqual([call.args[0] for call in client.get.call_args_list],
                         list(m.FOLLOWUP_PATHS[1:]))
        client.reset_mock()
        sites['data'][0]['internalReference'] = 'wrong'
        client.get.side_effect = [{}, sites]
        with self.assertRaises(ValueError):
            m.collect_followup(client)
        self.assertEqual(client.get.call_count, 2)

    def test_followup_denies_other_reads_before_transport(self):
        helper = m.load_transport()
        client = m.make_client(helper, followup=True)
        with patch.object(helper.Controller, 'get', return_value={}) as get:
            for path in m.FOLLOWUP_PATHS:
                client.get(path, authenticated=path != '/')
            self.assertEqual(get.call_count, 9)
            for path in [m.BASE + '/firewall/policies?limit=100&offset=0',
                         m.NAT_PATHS[0] + '/id', m.NAT_PATHS[0] + '?extra=1']:
                with self.assertRaises(ValueError):
                    client.get(path)
            self.assertEqual(get.call_count, 9)

    def test_extra_path_transport_get_and_preservation(self):
        from unittest.mock import Mock
        helper = m.load_transport()
        client = m.make_client(helper, followup=True)
        client.key = 'test-secret'
        connection = Mock()
        response = connection.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"_id":"legacy","enabled":false,"unknown":7,"port":"123"}'
        client.context = Mock()
        with patch.object(helper.http.client, 'HTTPSConnection', return_value=connection), \
             patch.object(helper.socket, 'create_connection'):
            value = client.get(m.NAT_PATHS[0])
        self.assertEqual(value, {'_id': 'legacy', 'enabled': False, 'unknown': 7, 'port': '123'})
        self.assertEqual(connection.request.call_args.args[:2], ('GET', m.NAT_PATHS[0]))
        self.assertEqual(client.records[0]['body'], value)
        self.assertEqual(client.context.wrap_socket.call_args.kwargs['server_hostname'],
                         'udmbt.local.theama.co')
        # The base transport still denies legacy endpoints unless explicitly supplied.
        ordinary = helper.Controller(client.r)
        with self.assertRaises(ValueError):
            ordinary.get(m.NAT_PATHS[0])

    def test_http_denial_retains_status_without_body_or_retry(self):
        from unittest.mock import Mock
        helper = m.load_transport()
        client = m.make_client(helper, followup=True)
        client.key = 'test-secret'
        client.context = Mock()
        connection = Mock()
        response = connection.getresponse.return_value
        response.status = 403
        response.read.return_value = b'test-secret denied'
        with patch.object(helper.http.client, 'HTTPSConnection', return_value=connection), \
             patch.object(helper.socket, 'create_connection'):
            with self.assertRaises(ValueError):
                client.get(m.NAT_PATHS[0])
        self.assertEqual(connection.request.call_count, 1)
        self.assertEqual(client.records[0]['status'], 403)
        self.assertNotIn('test-secret', str(client.records))

    def test_redaction_retains_ids_and_removes_secret(self):
        helper = m.load_transport()
        value = helper.redact({'id': 'rule-id', 'token': 'hidden', 'name': 'test-secret'}, 'test-secret')
        self.assertEqual(value, {'id': 'rule-id', 'token': '[REDACTED]', 'name': '[REDACTED]'})


if __name__ == '__main__':
    unittest.main()
