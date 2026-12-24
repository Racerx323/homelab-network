#!/bin/bash
# Execute on one approved peer. No failover or persistent changes.
set -euo pipefail
case "${1:-}" in
    j1-svpihole00)
        node=54
        original=54
        ;;
    j1-svpihole0)
        node=53
        original=56
        ;;
    *) exit 64 ;;
esac
[[ $(hostname -s) == "$1" && $EUID == 0 ]]
boot=$(cat /proc/sys/kernel/random/boot_id)
echo "admitted $1 $boot"
prefix=fd36:5aa8:6971:1::
parent=${prefix}83
permanent=$prefix$node
route=(table 19999 "$parent/128" dev eth0 src "$permanent")
rule=(priority 19999 to "$parent/128" ipproto 6 dport 19999 lookup 19999)
health() {
    [[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" ]]
    local addresses
    addresses=$(ip -6 -o addr show dev eth0)
    if [[ $node = 54 ]]; then
        [[ $addresses != *" ${prefix}56/128 "* && $addresses != *" ${prefix}55/128 "* ]]
    else
        [[ $addresses = *" ${prefix}56/128 "* && $addresses = *" ${prefix}55/128 "* ]]
    fi
    for service in caddy keepalived pihole-FTL; do systemctl is-active "$service"; done
    ip -6 -o addr show dev eth0 | grep -Fq " $permanent/64 "
    [[ $(dig +short +time=2 +tries=1 @127.0.0.1 svmf.local.theama.co AAAA) == "$parent" ]]
    ip -6 route get "$parent" ipproto 6 dport 8443 | grep -F "src $prefix$original "
}
empty() {
    [[ -z $(ip -6 rule list | awk '$1 == "19999:" || /lookup 19999( |$)/') ]]
    [[ -z $(ip -6 route show table all | grep -E ' table 19999( |$)' || :) ]]
}
verify() {
    ip -6 route get "$parent" ipproto 6 dport 19999 | grep -F "src $1 "
    python3 - "$parent" "$1" <<'PY'
import socket, sys
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
    client.setblocking(False)
    client.connect_ex((sys.argv[1], 19999))
    actual = client.getsockname()[0]
    print("socket", actual)
    if actual != sys.argv[2]:
        raise SystemExit("unexpected source")
PY
}
cleanup() {
    [[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" ]] || return 1
    if ((added_rule)); then ip -6 rule del "${rule[@]}" || return 1; fi
    if ((added_route)); then ip -6 route del "${route[@]}" || return 1; fi
}
added_route=0
added_rule=0
health
empty
verify "$prefix$original"
trap cleanup EXIT
ip -6 route add "${route[@]}"
added_route=1
ip -6 rule add "${rule[@]}"
added_rule=1
verify "$permanent"
health
trap - EXIT
cleanup
empty
verify "$prefix$original"
health
echo restored
