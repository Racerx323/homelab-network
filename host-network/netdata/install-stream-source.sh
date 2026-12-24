#!/bin/bash
# Install only on an approved peer after identity and boot admission.
set -Eeuo pipefail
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
[[ $boot == "$2" ]]
unit=netdata-stream-source.service
helper=/usr/local/libexec/netdata-stream-source
target=/etc/systemd/system/$unit
stage=$(mktemp -d)
trap 'rm -f "$stage/netdata-stream-source" "$stage/$unit"; rmdir "$stage"' EXIT
tar -C "$stage" -xf - netdata-stream-source "$unit"
cd "$stage"
sha256sum -c <<'HASH'
cb1e76d7cd958803ffeb9569b8277388a3590cde49e4009e31767428fc5d04c1  netdata-stream-source
0744dba67868444f894a828743f18f5dc26514be92544285e94602c706f3a5ba  netdata-stream-source.service
HASH
for f in "$target" "$helper" "/etc/systemd/system/$unit.d" "/run/systemd/system/$unit.d"; do
    [[ ! -e $f && ! -L $f ]]
done
[[ $(systemctl show "$unit" -p LoadState --value) == not-found ]]
probe() {
    health
    curl --noproxy '*' --max-time 4 --fail -sS -o /dev/null https://proxy.local.theama.co/
    [[ $(curl --noproxy '*' --max-time 4 -sS -o /dev/null -w '%{http_code}' https://apprise.local.theama.co/notify/apprise) == 403 ]]
}
probe
empty
verify "$prefix$original"
recover() {
    trap - ERR
    [[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" ]] || exit 1
    if [[ -f $target ]]; then
        cmp "$target" "$unit" || exit 1
        cmp "$helper" netdata-stream-source || exit 1
        systemctl disable --now "$unit"
        empty
        unlink "$target"
    fi
    if [[ -f $helper ]]; then
        cmp "$helper" netdata-stream-source || exit 1
        unlink "$helper"
    fi
    systemctl daemon-reload
    probe
    echo recovered
    exit 1
}
trap recover ERR
install -m 755 netdata-stream-source "$helper"
install -m 644 "$unit" "$target"
systemctl daemon-reload
systemd-analyze verify "$target"
systemctl enable --now "$unit"
"$helper" check
verify "$permanent"
probe
systemctl stop "$unit"
empty
verify "$prefix$original"
probe
systemctl start "$unit"
systemctl is-active "$unit"
systemctl is-enabled "$unit"
"$helper" check
verify "$permanent"
probe
cmp "$target" "$unit"
cmp "$helper" netdata-stream-source
trap - ERR
echo accepted
