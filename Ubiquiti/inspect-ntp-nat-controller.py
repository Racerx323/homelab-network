#!/usr/bin/env python3
"""GET-only NTP policy baseline using the existing credential-safe transport."""
import importlib.util
import json
import signal
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

PREFIX = '/proxy/network/integration/v1'
SITE = '88f7af54-98f8-306a-a1c7-c9349722b1f6'
BASE = PREFIX + '/sites/' + SITE
COLLECTIONS = (PREFIX + '/sites', BASE + '/networks', BASE + '/firewall/zones',
               BASE + '/traffic-matching-lists', BASE + '/firewall/policies')
NAMES = {'Local Device: NTP DNAT', 'Local Servers: NTP'}
NAT_PATHS = (
    '/proxy/network/v2/api/site/default/nat',
    '/proxy/network/api/s/default/rest/firewallgroup',
    '/proxy/network/api/s/default/rest/networkconf',
)
INTERNAL = '79a582bb-38d1-413f-a820-3b2041a79b38'
EXTERNAL = '26ff15b0-1acc-439a-9c22-f69bdfbe9d26'
ORDER_PATHS = tuple(BASE + '/firewall/policies/ordering?' + urlencode({
    'sourceFirewallZoneId': a, 'destinationFirewallZoneId': b})
    for a, b in ((INTERNAL, INTERNAL), (INTERNAL, EXTERNAL), (EXTERNAL, INTERNAL)))
FOLLOWUP_PATHS = ('/', PREFIX + '/info', PREFIX + '/sites?limit=100&offset=0',
                  *ORDER_PATHS, *NAT_PATHS)


def collect_followup(client):
    client.get(PREFIX + '/info')
    sites = client.get(PREFIX + '/sites?limit=100&offset=0')
    rows = sites['data']
    if sites['offset'] != 0 or len(rows) != sites['totalCount']:
        raise ValueError('incomplete site identity response')
    selected = [x for x in rows if x.get('id') == SITE]
    if len(selected) != 1 or selected[0].get('internalReference') != 'default':
        raise ValueError('reviewed site mapping changed')
    # Capture all six scoped reads before assessing unknown native schema.
    # No schema inference or conversion can discard restoration fields here.
    for path in (*ORDER_PATHS, *NAT_PATHS):
        client.get(path)
    return {'reads_complete': True, 'restoration_assessment': 'pending retained-output review',
            'mutation_authorized': False}



def select_ordering_pairs(networks, zones):
    """Follow the LAN forwarding and upstream/return paths, not every zone pair."""
    lan = [n for n in networks if n.get('name') == 'Default LAN' and n.get('enabled')]
    external = [z for z in zones if z.get('name') == 'External']
    if len(lan) != 1 or len(external) != 1:
        raise ValueError('Default LAN or External zone missing/ambiguous')
    internal_id = lan[0]['zoneId']
    external_id = external[0]['id']
    if sum(z.get('id') == internal_id for z in zones) != 1 or internal_id == external_id:
        raise ValueError('LAN zone identity missing/ambiguous or equals External')
    return sorted({(internal_id, internal_id), (internal_id, external_id),
                   (external_id, internal_id)})


def collect(client):
    """No inferred NAT endpoint: retain what the supported API actually exposes."""
    client.get(PREFIX + '/info')
    sites = client.pages(PREFIX + '/sites')
    if sum(x.get('id') == SITE for x in sites) != 1:
        raise ValueError('reviewed site missing or ambiguous')
    networks = client.pages(BASE + '/networks')
    zones = client.pages(BASE + '/firewall/zones')
    lists = client.pages(BASE + '/traffic-matching-lists')
    policies = client.pages(BASE + '/firewall/policies')
    selected = [x for x in lists if x.get('name') in NAMES]
    if sorted(x.get('name') for x in selected) != sorted(NAMES):
        raise ValueError('named list missing or duplicated')
    list_ids = {x['id'] for x in selected}
    zone_ids = {x['id'] for x in zones}
    # Preserve all policies within each relevant pair, including broad/system
    # controls. Unrelated system pairs cannot exhaust the inspection budget.
    pairs = select_ordering_pairs(networks, zones)
    for source, destination in pairs:
        if source not in zone_ids or destination not in zone_ids:
            raise ValueError('unknown policy zone')
        client.helper.uuid_text(source)
        client.helper.uuid_text(destination)
        path = BASE + '/firewall/policies/ordering?' + urlencode({
            'sourceFirewallZoneId': source, 'destinationFirewallZoneId': destination})
        client.allowed.add(path)
        ordering = client.get(path)
        client.helper.validate_ordering(ordering, [x for x in policies if
            (x['source']['zoneId'], x['destination']['zoneId']) == (source, destination)])
    return {'named_list_ids': sorted(list_ids), 'network_count': len(networks),
            'policy_count': len(policies), 'ordered_zone_pairs': len(pairs),
            'nat_publication_contract': 'unresolved: no documented NAT endpoint bound',
            'live_mutation_tested': False}


def load_transport():
    adjacent = Path(__file__).with_name('inspect-nts-network.py')
    source = adjacent if adjacent.exists() else Path(__file__).resolve().parents[2] / (
        'homelab-ntp/ntpsec/scripts/inspect-nts-network.py')
    spec = importlib.util.spec_from_file_location('nts_transport', source)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def make_client(helper, followup=False):
    class ReadOnlyClient(helper.Controller):
        def __init__(self):
            super().__init__({'controller': 'udmbt.local.theama.co',
                             'controller_ipv4': '10.1.0.1',
                             'controller_request_limit': 9 if followup else 40,
                             'controller_total_bytes': 16777216},
                             extra_get_paths=NAT_PATHS if followup else ())
            self.helper = helper
            self.allowed = {'/', PREFIX + '/info'}
            self.allowed.update(path + '?limit=100&offset=' + str(offset)
                                for path in COLLECTIONS for offset in range(0, 400, 100))

            if followup:
                self.allowed = set(FOLLOWUP_PATHS)

        def get(self, path, authenticated=True):
            if path not in self.allowed or (path == '/') == authenticated:
                raise ValueError('GET outside sealed allowlist')
            return super().get(path, authenticated)
    return ReadOnlyClient()


def main():
    def deadline(*unused):
        raise TimeoutError('300-second API deadline')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(300)
    if sys.argv[1:] not in ([], ['--followup']):
        raise ValueError('only the closed --followup mode is supported')
    followup = sys.argv[1:] == ['--followup']
    client = make_client(load_transport(), followup=followup)
    result = {'complete': False, 'assessment': None}
    try:
        addresses = {a[4][0] for a in socket.getaddrinfo(
            'udmbt.local.theama.co', 443, socket.AF_INET, socket.SOCK_STREAM)}
        if addresses != {'10.1.0.1'}:
            raise ValueError('controller DNS identity mismatch')
        client.get('/', False)
        secret = subprocess.run(['doppler', 'secrets', 'get', 'AUDIT_LOCAL',
                                 '--project', 'homelab-dev', '--config', 'prd_unifi',
                                 '--plain', '--no-check-version'], capture_output=True,
                                timeout=30, check=False)
        if secret.returncode:
            raise ValueError('credential retrieval failed')
        client.key = secret.stdout.decode().strip()
        if not client.key or '\n' in client.key or '\r' in client.key:
            raise ValueError('invalid credential shape')
        result['assessment'] = collect_followup(client) if followup else collect(client)
        result['complete'] = True
    except BaseException as error:
        # Exception type and last path only: never expose credentials or a response body.
        result['error'] = type(error).__name__
        result['reason'] = client.helper.redact(str(error)[:512], client.key)
        result['last_path'] = client.last_path
    finally:
        result['records'] = client.records
        result['requests'] = client.count
        result['response_bytes'] = client.total
        client.key = None
        signal.alarm(0)
        print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    sys.exit(main())
