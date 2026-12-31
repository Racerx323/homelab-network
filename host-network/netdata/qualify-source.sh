#!/bin/bash
# Disposable, disconnected namespace only. Exiting destroys every route.
set -euo pipefail
[[ -f /run/.containerenv && $(ip -o link show | wc -l) == 1 && $(ip -o link show lo) ]]
parent=fd36:5aa8:6971:1::83
vip=fd36:5aa8:6971:1::56
verify_socket() {
    python3 - "$parent" "$2" "$1" <<'PROBE'
import socket
import sys
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
    client.setblocking(False)
    client.connect_ex((sys.argv[1], int(sys.argv[2])))
    actual = client.getsockname()[0]
    print('selected', actual, 'port', sys.argv[2])
    if actual != sys.argv[3]:
        raise SystemExit('unexpected source')
PROBE
}
ip link add eth0 type dummy
ip link set eth0 up
for node in 53 54; do
    permanent=fd36:5aa8:6971:1::$node
    ip -6 addr add "$permanent/64" dev eth0 nodad
    ip -6 addr add "$vip/64" dev eth0 nodad
    ip -6 route replace "$parent/128" dev eth0 src "$vip"
    ip -6 route get "$parent" ipproto 6 dport 19999 | grep -F "src $vip "
    ip -6 route add table 19999 "$parent/128" dev eth0 src "$permanent"
    ip -6 rule add priority 19999 to "$parent/128" ipproto 6 dport 19999 lookup 19999
    ip -6 route get "$parent" ipproto 6 dport 19999 | grep -F "src $permanent "
    verify_socket "$permanent" 19999
    ip -6 route get "$parent" ipproto 6 dport 8443 | grep -F "src $vip "
    verify_socket "$vip" 8443
    install -Dm755 /test/restore-stream-route /etc/NetworkManager/dispatcher.d/90-netdata-stream-source
    (
        hostname() {
            if [[ $node == 53 ]]; then echo j1-svpihole0; else echo j1-svpihole00; fi
        }
        systemctl() { [[ $* == 'is-active --quiet netdata-stream-source.service' ]]; }
        export -f hostname systemctl
        export node
        [[ $(hostname -s) == j1-svpihole0* ]]
        systemctl is-active --quiet netdata-stream-source.service
        install -Dm755 /test/netdata-stream-source /usr/local/libexec/netdata-stream-source
        ip -6 route del table 19999 "$parent/128" dev eth0 src "$permanent"
        /etc/NetworkManager/dispatcher.d/90-netdata-stream-source eth0 down
        verify_socket "$vip" 19999
        ip -6 rule add priority 19999 to "$parent/128" lookup 19998
        if /etc/NetworkManager/dispatcher.d/90-netdata-stream-source eth0 up; then exit 1; fi
        ip -6 rule del priority 19999 to "$parent/128" lookup 19998
        /etc/NetworkManager/dispatcher.d/90-netdata-stream-source eth0 up
        /etc/NetworkManager/dispatcher.d/90-netdata-stream-source eth0 up
        verify_socket "$permanent" 19999
        verify_socket "$vip" 8443
    )
    ip -6 addr del "$vip/64" dev eth0
    ip -6 route get "$parent" ipproto 6 dport 19999 | grep -F "src $permanent "
    verify_socket "$permanent" 19999
    ip -6 addr add "$vip/64" dev eth0 nodad
    ip -6 route get "$parent" ipproto 6 dport 19999 | grep -F "src $permanent "
    verify_socket "$permanent" 19999
    ip -6 rule del priority 19999 to "$parent/128" ipproto 6 dport 19999 lookup 19999
    ip -6 route del table 19999 "$parent/128" dev eth0 src "$permanent"
    ip -6 addr del "$vip/64" dev eth0
    ip -6 addr del "$permanent/64" dev eth0
done
