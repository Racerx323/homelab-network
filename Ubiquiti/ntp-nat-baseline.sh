#!/usr/bin/env bash
# Read-only gateway state; partial output is retained on command failure.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
failed=0
bounded() {
    printf '\nBEGIN'
    printf ' %q' "$@"
    printf '\n'
    timeout --signal=TERM --kill-after=2s 20s "$@" 2>&1 | head -c 2097153
    statuses=("${PIPESTATUS[@]}")
    printf '\nEND command_rc=%s reader_rc=%s\n' "${statuses[0]}" "${statuses[1]}"
    if [[ ${statuses[0]} != 0 || ${statuses[1]} != 0 ]]; then failed=1; fi
}
date -u
hostname
id
cat /proc/sys/kernel/random/boot_id
if [[ $(hostname) != J2-RTUDMBT || $(id -u) != 0 ]]; then
    printf 'STOP wrong gateway identity/account\n'
    exit 1
fi
boot_before=$(cat /proc/sys/kernel/random/boot_id) || exit 1
bounded ip -4 address show dev br0
bounded ip -4 route get 10.1.0.48
bounded ip -4 route get 10.1.0.50
bounded ip -4 rule show
available=0
if command -v iptables-save >/dev/null 2>&1; then
    available=1
    bounded iptables-save --version
    bounded iptables-save -t nat
    bounded iptables-save -t filter
fi
if command -v nft >/dev/null 2>&1; then
    available=1
    bounded nft --version
    bounded nft -a list ruleset
fi
if command -v ipset >/dev/null 2>&1; then
    bounded ipset --version
    bounded ipset save
fi
if [[ $available == 0 ]]; then
    printf 'STOP no native rule exporter\n'
    failed=1
fi
boot_after=$(cat /proc/sys/kernel/random/boot_id) || exit 1
printf 'boot_before=%s boot_after=%s\n' "$boot_before" "$boot_after"
if [[ $boot_before != "$boot_after" ]]; then failed=1; fi
date -u
printf 'inspection_command_failure=%s\n' "$failed"
exit "$failed"
