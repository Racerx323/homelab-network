# Replacement NTP host IPv6 permit correction

Status: [V2 completed and consumed](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-ipv6-permit-20261202-v2/outcome.md)
on December 2 at 12:00:23 CST. Both replacement-MAC IPv6 permits remain installed.
After 180 seconds, all twelve root/ntp dual-stack TCP checks passed; a second set
passed after 30 seconds. Exact controller readbacks and protected host identity
held. Recovery was not required or exercised; no target staging or host-service
change occurred. The bounded connectivity prerequisite passed. Authenticated
NTS, UDP exchanges and clockmaker recovery/activation remain separate.

V1 remains consumed with its failed immediate acceptance and uncertain recovery
packet behavior preserved. Do not replay either operation. NTP readiness
P4-W-028 tracks the remaining journal/activation integration work.

## Exact change

Add two IPv6-only, source-MAC policies for replacement `j2-svntp` on Default LAN:
UDP/123 and TCP/4460 to External. Bind the current Ethernet MAC, network/zone IDs,
reject ID, complete policies/lists and both orderings from the
[prepared inputs](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-ipv6-permit-20261202-v1/spec.json).
The [baseline](/home/aaron/code/.local-evidence/homelab-ntp/current/phase4-v3-network-export-20261202-v1/outcome.md)
shows IPv4 TCP success and IPv6 refusal in root and ntp contexts. Existing IPv6
permits match only the serving peer. This establishes a policy gap, not a
packet-level rule hit or provider fault.

Use the existing `policy.py` transaction: create both exact candidates disabled,
read back their assigned IDs, insert them immediately before the existing
Default LAN NTP reject, then enable with readback after each change. Preserve
all existing rules and relative order, return traffic, peer permits, NAT, DNS,
addresses and logging settings. No global-address list or periodic updater is
needed. Do not expand to the entire LAN or replace the peer MAC.

## Admission and acceptance

Fresh admission must confirm pinned host identity, current interface/MAC/routes,
controller TLS/site identity and unchanged policies, lists and orderings. Bind
current boot IDs only within the operation. Preserve unrelated changes and hold
on drift; never overwrite them using this preparation-time baseline.

Controller readback confirms stored configuration, not gateway application. The
consumed attempt started post-change observation only 8 ms after publication
readback; recovery observation followed about three seconds later. That sequence
cannot distinguish delayed activation from other forwarding-state changes.

For the next reviewed attempt, after verified publication and after verified
rollback, wait **180 seconds** before any connectivity observation. The wait
uses a monotonic deadline, records start/completion and sleeps in chunks of at
most 60 seconds. It performs no additional writes or probes. Then:

1. Re-read exact controller policy/order state and collect one complete set of
   six root and six ntp TCP/4460 connections across both families/upstreams.
2. Wait at least **30 more seconds after that observation completes**, re-read
   controller state, collect a second complete set, then read controller state
   once more. Each observation has its own exclusive label and retained status.

Both post-publication sets must pass all twelve connections. Following rollback,
both sets must match the pre-change connection success/failure matrix by account,
upstream and family. Different recovery behavior holds acceptance with the
controller-restored result preserved. Do not replay a failed/partial capture,
flush conntrack, restart the gateway or keep retrying until a pass. The maximum
is 60 TCP connects: admission, two acceptance sets and two recovery sets.

Three minutes is a conservative operational allowance selected after the
sub-second acceptance error, not a vendor-guaranteed convergence time. The
[documented policy update response](https://developer.ui.com/network/v10.1.84/updatefirewallpolicy)
returns policy state; the retrieved response schema supplies no gateway-applied
timestamp or guaranteed settling duration. Two consistent observations establish
bounded behavior, not packet-level rule attribution or prefix-rollover proof.
Existing 90-second remote/110-second controller capture bounds and API request,
byte and deadline limits remain. Approval must bind the increased observation
budget and include both settling intervals in the attended window.

UDP exchanges, authenticated NTS and rebuilt-server acceptance remain later
clockmaker/production criteria. No waiting interval alone satisfies them.

## Recovery and publication boundary

Use `policy.recover`: identify only operation-owned additions by assigned ID and
exact content, disable/read back, delete, and verify original policy/order state.
A lost response requires readback, never a repeated create. Unrelated drift
stops recovery rather than authorizing wholesale restoration. Native delete and
recovery behavior remain execution checks, not outcomes of the local test.

The private preparation contains the full baseline, disabled candidates, source
hashes and a local apply/accept/recover result using the existing test API with
that actual baseline. The owner tests cover partial writes and lost responses.
The consumed attempt verified native policy writes/readback and removal, but
not settled forwarding acceptance. `prepare.py --replacement-profile` assembles
replacement inputs without creating an execution seal. The existing peer path
is unchanged. `run.py` uses its same policy transaction with `host_probe.py` over
pinned SSH/stdin, reusing the NTP owner's `inspect-nts-network.py` TCP helper.
There is no target staging or service mutation. The host profile binds current
configuration hashes, hostname, MAC, SSH identity and host-key alias; it does not
pin a historical boot ID. Admission captures the boot ID and later observations
must match it. Partial stdout/stderr and timeout/exit status survive failures.

The [sealed review](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-ipv6-permit-20261202-v1/review.md)
and [seal](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-ipv6-permit-20261202-v1/sealing.json)
bind the replacement profile, full baseline, candidates and owner source hashes.
All 12 archive members and five executable owner bindings verify. Start before
December 3, 2026, 11:30 a.m. CST; two attended hours cover execution and recovery.
Execution approval and attendance were supplied; the operation is now consumed.
The preserved seal describes that attempt and cannot authorize another execution.
Local runner tests exercise the
actual capture/result/transaction/recovery path with simulated SSH/API responses;
they do not prove native SSH, publication or post-change connectivity. A failed
or incomplete recovery observation holds acceptance without being replayed.
Target clockmaker recovery verification remains separately required.
