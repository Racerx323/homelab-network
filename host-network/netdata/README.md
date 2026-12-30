# Netdata stream source qualification

[Monitoring W-058](../../../homelab-monitoring-observability/changes/2026-12-14-netdata/RESULT.md#w-058-source-qualification)
owns rollout. Network owns source selection. Both serving proxies must use
their permanent ULA to reach the Parent stream while other connections
retain their current policy. A floating source cannot identify a Child.

Run only in a disconnected disposable local rootless container with iproute2
and Python 3. From this repository run

```bash
podman run --rm --pull=never --network=none --cap-add=NET_ADMIN \
  -v "$PWD/host-network/netdata:/test:ro" --entrypoint /bin/bash \
  localhost/caddy-application-validation:local /test/qualify-source.sh
```

The test selects a table only for TCP 19999 to the Parent ULA. It measures
the source assigned to a connecting socket. It does not connect to a real
Parent. Verify unused table and priority, interface, permanent addresses,
DNS and IPv4 fallback before preparing a persistent change. Keep the
Parent TLS name and reject dashboard source overlap. Verify each HA role,
restart, unrelated traffic and matching-rule removal before acceptance.
Do not run the test script on a host.

## Dedicated attended handoff

[W-058](../../../homelab-monitoring-observability/changes/2026-12-14-netdata/RESULT.md#w-058-live-source-review)
owns enrollment. Aaron chose a dedicated window. This plan grants no
failover, route installation or package authority.

The [single-peer check](check-live-source.sh) temporarily changes one
route and rule. Run only with scoped authority on standby then primary.
It assumes normal ownership and restores the original source. Never run
it during a role change. It cannot demonstrate persistence.

1. Prepare persistent policy for each permanent ULA on eth0, scoped to
   the Parent ULA and TCP 19999. Review the 23-package projection per
   host. Confirm IPv4 stream rejection, dashboard access, TLS hostname
   and certificate trust. Never authorize either VIP as a Child.
   Check standby first. Verify removal and recovery before advancing.
2. Schedule a separate 15-minute attended window with Aaron available
   at the console. Freeze unrelated changes. Verify both peer identities,
   current boots, matching release, current HA configuration, service
   health and four VIPs on the primary. Capture 60 seconds of baseline.
   Reuse the [read-only probes](../nautobot/scripts/health_watch.py).
   Rebind checks to the Parent and TCP port. The old Nautobot runner,
   route, profile hashes and approval cannot be reused.
3. Qualify independent on-node restoration of primary Keepalived within
   600 seconds before any stop. Require a new reviewed operation and
   explicit approval. Keep DNS and Caddy running. Transfer all four VIPs
   together by stopping primary Keepalived only. Require unique standby
   ownership and working DNS and HTTPS within 60 seconds. Verify both
   stream sources, backend source selection, service health and Parent
   chart continuity for 60 stable seconds.
4. Start primary Keepalived. Verify unique primary ownership within
   60 seconds. Repeat the stable checks before disarming recovery.
   Verify no extra table entries or rules, both streams, TLS and no
   unexpected alert loss. Retain interruptions and recovery separately.

Sample every five seconds with a four-second probe limit. Reject a gap
over eight seconds. Preserve all failures. Only cluster probes in the
first ten seconds of a planned transition may fail transiently. On lost
identity, missing recovery, split ownership, service failure outside the
allowance or incorrect source, stop progression. Restore the original
HA service state through the approved recovery path immediately. Leave
the watchdog armed if recovery is uncertain. Escalate to Aaron at the
console. No forced VIP assignment, peer reboot or repeated handoff.

## Persistent routing

[Monitoring's deployment record](../../../homelab-monitoring-observability/changes/2026-12-14-netdata/RESULT.md#december-24-persistent-source-policy)
tracks live coverage. On a replacement host review the exact
[installer](install-stream-source.sh), [helper](netdata-stream-source)
and [unit](netdata-stream-source.service) together. Verify the admitted
boot and normal role before providing the two-file tar stream on stdin,
with the short hostname and admitted boot as arguments. Never run the
temporary policy test over an installed rule. Verify both normal service
and the selected source after boot or link changes. Stop enrollment on
drift. Use a separately approved recovery to retire the matching unit.

## December 24 handoff procedure

[W-058 passed](../../../homelab-monitoring-observability/changes/2026-12-14-netdata/RESULT.md#december-24-proxy-acceptance).
The prior authority is consumed. Before any future operation review
[handoff.py](handoff.py), both imported health sources and the current
Caddy manifests together. Verify running process arguments and startup
times. Avoid parser tests on live Keepalived. Check the role delay,
service timeouts and timer names before reuse.

1. With console coverage and authority run the qualify action once.
   The transient start must preserve the active PID. Check the service
   completion in the current boot. Use baseline with the original PID
   only to reconcile a completed timer against its original evidence.
2. Bind the reviewed inputs and verify unchanged files before transfer.
   The transfer action samples both peers and arms a 300-second primary
   start. It attempts immediate primary recovery on a failed observation.
   If uncertain keep recovery armed and check live state at the console.
   Do not repeat the transfer.
3. Verify the Parent charts across both transitions, silent alarms,
   notification queue dispositions and recovery timer removal separately.
   A sampled pass cannot exclude shorter interruptions.

## Restore the stream after a link change

[W-058 incident](../../../homelab-monitoring-observability/changes/2026-12-14-netdata/RESULT.md#december-29-proxy-stream)
showed that the policy rule can survive loss of its route. The oneshot
unit stays active. Check the installed helper with its `check` action,
the route for TCP 19999 and the source of the connected socket.

For a separately approved installation or repair, verify the accepted
unit and helper first. Install [restore-stream-route](restore-stream-route)
as root-owned mode 0755 at
`/etc/NetworkManager/dispatcher.d/90-netdata-stream-source` after verifying
the path is unused. On eth0 up it repairs only the missing route for a
running policy with the exact original rule. It refuses conflicting entries.
Keep the original installer for fresh policy creation. Verify the installed
dispatcher against the source and the next real link activation on each
proxy. Preserve the TCP 8443 source and both VIPs. Require TLS and fresh
Parent data. If recovery fails, inspect routing and the journal. Remove
only the unchanged dispatcher under authorized recovery. Never restart
the policy over a partial rule or broaden the Parent allowlist.
