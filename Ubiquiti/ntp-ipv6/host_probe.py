#!/usr/bin/env python3
"""Read-only, stdin-fed NTP transport observation; no target staging or services."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import sys
import uuid


def emit(phase, value):
    print(json.dumps({'phase': phase, 'value': value}), flush=True)


def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    emit('command', {'argv': argv, 'status': result.returncode,
                     'stdout': result.stdout, 'stderr': result.stderr})
    if result.returncode:
        raise ValueError('read-only command failed')
    return result.stdout


def identity(profile):
    value = {'hostname': socket.gethostname(),
             'boot_id': str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip())),
             'mac': Path('/sys/class/net/eth0/address').read_text().strip(),
             'hashes': {p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
                        for p in profile['protected_sha256']}}
    emit('identity', value)
    if (value['hostname'] != profile['hostname'] or value['mac'] != profile['mac']
            or value['hashes'] != profile['protected_sha256']):
        raise ValueError('host identity/configuration mismatch')
    return value


def observe(payload):
    profile, recipe = payload['profile'], payload['recipe']
    helper = {'__name__': 'bound_network'}
    exec(compile(payload['network_source'], 'inspect-nts-network.py', 'exec'), helper)
    helper['validate_recipe'](recipe)
    before = identity(profile)
    account = pwd.getpwnam('ntp')
    if (os.geteuid(), account.pw_uid, account.pw_gid) != (0, recipe['ntp_uid'], recipe['ntp_gid']):
        raise ValueError('account context mismatch')
    state = command(['/usr/bin/systemctl', 'show', 'timeservice.service',
                     '--property=ActiveState,UnitFileState,MainPID'])
    if set(state.splitlines()) != {'ActiveState=inactive', 'UnitFileState=disabled', 'MainPID=0'}:
        raise ValueError('held NTP service required')
    addresses = json.loads(command(['/usr/sbin/ip', '-j', 'address', 'show', 'dev', 'eth0']))
    emit('addresses', addresses)
    rows = helper['resolve'](recipe)
    emit('resolve', rows)
    if len(rows) != 6 or any('address' not in row for row in rows):
        raise ValueError('incomplete DNS coverage')
    routes = []
    for row in rows:
        route = json.loads(command(['/usr/sbin/ip', '-j', '-' + str(row['family']),
                                    'route', 'get', row['address']]))
        routes.append({'endpoint': row, 'route': route})
        emit('route', routes[-1])
        if len(route) != 1 or route[0]['dev'] != 'eth0':
            raise ValueError('egress interface mismatch')
    root = helper['probes'](recipe, rows, 'root')
    emit('root', root)
    # Drop privileges in a child, preserving root for final read-only continuity.
    code = ("import json,sys; p=json.load(sys.stdin); n={'__name__':'bound_network'}; "
            "exec(compile(p['network_source'],'inspect-nts-network.py','exec'),n); "
            "print(json.dumps(n['probes'](p['recipe'],p['rows'],'ntp')))")
    child = subprocess.run(['/usr/bin/python3', '-I', '-B', '-c', code],
                           input=json.dumps(dict(payload, rows=rows)), capture_output=True,
                           text=True, timeout=30)
    emit('ntp-command', {'status': child.returncode, 'stdout': child.stdout, 'stderr': child.stderr})
    if child.returncode:
        raise ValueError('NTP-account probe failed')
    ntp = json.loads(child.stdout)
    emit('ntp', ntp)
    after = identity(profile)
    if after != before:
        raise ValueError('host continuity changed during observation')
    emit('complete', {'identity': after, 'routes': routes, 'probes': root + ntp})


if __name__ == '__main__':
    signal.alarm(90)
    try:
        observe(json.load(sys.stdin))
    except Exception as error:
        emit('failed', {'error_class': type(error).__name__, 'reason': str(error)})
        sys.exit(1)
