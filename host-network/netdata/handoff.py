"""Attended Netdata source check. The operator must be at the console."""
from pathlib import Path
import json
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'nautobot/scripts'))
import health_watch as health

MANIFEST = HERE.parents[2]/'homelab-server-configs/Caddy/manifests'
BOOT = '/proc/sys/kernel/random/boot_id'
GUARD = 'w058-return'
NOW = time.monotonic


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def primary(boot, cmd):
    check = 'test "$(hostname)" = j1-svpihole0 && test "$(cat '+BOOT+')" = '+boot+' || exit 1\n'
    return subprocess.check_output(['ssh', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
                                    '-oConnectTimeout=2', 'pi@10.1.0.53', 'sudo -n bash -se'],
                                   input=check+cmd+'\n', text=True, timeout=4).strip()


def arm(boot, unit, delay):
    primary(boot, f"""
systemctl is-active --quiet keepalived
for u in {unit}.service {unit}.timer; do test "$(systemctl show "$u" -p LoadState --value)" = not-found; done
systemd-run --unit={unit} --on-active={delay}s --timer-property=AccuracySec=1s /usr/bin/systemctl start keepalived.service
systemctl is-active --quiet {unit}.timer
systemctl show {unit}.service -p ExecStart --value |grep -F '/usr/bin/systemctl start keepalived.service'
""")


def node(address):
    src = (health.ROOT/'node_health.py').read_text().split("if __name__ ==")[0]
    src += """
row=collect()
row['release']=Path('/etc/caddy/current').resolve(strict=True).name
row['config']=hashlib.sha256(Path('/etc/keepalived/keepalived.conf').read_bytes()).hexdigest()
read(['/usr/local/libexec/netdata-stream-source','check'])
read(['systemctl','is-active','netdata','fleet-snapshot.timer','munin-node'])
row['stream']=read(['ss','-Hnt','state','established','dport','=','19999']).split()
row['backend']=json.loads(read(['ip','-6','-j','route','get','fd36:5aa8:6971:1::83','ipproto','tcp','dport','8443']))[0]['prefsrc']
row['recovery']=subprocess.run(['systemctl','is-active','--quiet','w058-return.timer']).returncode==0
print(json.dumps(row))
"""
    r = health.command(['ssh','-oBatchMode=yes','-oStrictHostKeyChecking=yes','-oConnectTimeout=2',
                        'pi@'+address,'sudo -n python3 -IB -'], src)
    require(r['rc']==0, 'node unavailable')
    return {'node':json.loads(r['stdout'])}


def classify(sets, owner):
    a, b = sets
    require(not a.intersection(b), 'split ownership')
    require(not (a and b), 'divided group')
    return sets[owner] == health.VIPS and not sets[1-owner]


def check(sample, boots, owner, elapsed, armed):
    require(sample['end']-sample['start']<=4,'probe budget')
    c = sample['checks']
    settled = True
    for k,v in c.items():
        if k not in health.NODES and not v['ok']:
            require(k.startswith('cluster_') and elapsed<10, k)
            settled=False
    rows=[c[k]['node'] for k in health.NODES]
    sets=[set(r['addresses']) & health.VIPS for r in rows]
    settled=classify(sets,owner) and settled
    artifacts=(MANIFEST/'accepted-live-artifacts.tsv').read_text().splitlines()
    live=(MANIFEST/'current-live-state.tsv').read_text().splitlines()
    for i,(k,r) in enumerate(zip(health.NODES,rows)):
        host=health.NODES[k]
        require(r['hostname']==host[3] and r['boot']==boots[i], 'identity')
        letter='ab'[i]
        require(any(line.startswith('node_'+letter+'_keepalived_main\t'+r['config']+'\t') for line in artifacts),'HA config')
        require(any(('node-'+letter+'\trelease\t') in line and r['release'] in line for line in live),'release')
        require(rows[0]['release']==rows[1]['release'],'pair')
        expected=['active']*4
        if i==0 and owner==1:
            expected[1]='inactive'
        require(r['services']==expected, 'service')
        if i==0:
            require(r['recovery']==armed,'recovery timer')
        stream=r['stream']
        require(len(stream)==4 and stream[2].startswith('['+host[1]+']:') and
                stream[3]=='[fd36:5aa8:6971:1::83]:19999', 'stream source')
        if settled:
            require(r['backend']==('fd36:5aa8:6971:1::56' if i==owner else host[1]),'backend source')
            if i or not owner:
                settled=health.role(r)==('MASTER' if i==owner else 'BACKUP')
    return settled


def observe(boots,owner,armed,transition=None):
    start=transition or NOW()
    stable=None
    while True:
        s=health.sample(node)
        elapsed=s['start']-start if transition else 60
        print('sample',time.time(),owner,[len(set(s['checks'][k]['node']['addresses'])&health.VIPS)
                                         for k in health.NODES],flush=True)
        if observe.last:
            require(s['start']-observe.last<=8, 'gap')
        observe.last=s['start']
        if check(s,boots,owner,elapsed,armed):
            if stable is None:
                require(not transition or s['end']-start<=60,'late convergence')
                stable=s['end']
            if s['end']-stable>=60:
                return
        else:
            require(transition and s['end']-start<60,'ownership')
            stable=None
        time.sleep(max(0,5+s['start']-NOW()))


observe.last=None


def main(action, prior_pid=None):
    require(action in ('qualify','transfer','baseline'),'action')
    s=health.sample(node)
    boots=[s['checks'][k]['node']['boot'] for k in health.NODES]
    require(check(s,boots,0,60,False),'baseline')
    boot=boots[0]
    if action!='transfer':
        pid='systemctl show keepalived -p MainPID --value'
        if action=='qualify':
            before=primary(boot,pid)
            arm(boot,'w058-test',4)
            time.sleep(8)
        else:
            before=prior_pid
        primary(boot,'journalctl -b -u w058-test.service -n 2 -o cat --no-pager | grep -Fx "w058-test.service: Deactivated successfully."')
        require(primary(boot,pid)==before and int(before)>1,'test restart')
        observe(boots,0,False)
        print('qualification passed')
        return
    observe(boots,0,False)
    arm(boot,GUARD,300)
    require(check(health.sample(node),boots,0,60,True),'guard admission')
    try:
        stop=NOW()
        primary(boot,'systemctl is-active --quiet w058-return.timer\nsystemctl stop keepalived.service')
        observe(boots,1,True,stop)
    finally:
        start=NOW()
        primary(boot,'systemctl start keepalived.service')
        print('primary start returned',flush=True)
    observe(boots,0,True,start)
    primary(boot,'systemctl stop w058-return.timer')
    require(check(health.sample(node),boots,0,60,False),'final')
    print('transfer and return verified')


if __name__=='__main__':
    main(*sys.argv[1:])
