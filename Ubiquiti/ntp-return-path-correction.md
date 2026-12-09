# NTP same-LAN return-path correction and recovery

Status: J1-first correction completed November 30, 2026; the approved operation
is consumed. [Outcome and limitations](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-return-path-correction-20261130-v1/outcome.md)
record successful bounded technical acceptance and a comparison-sequencing
deviation. The NTP [Phase 4 ledger](../../homelab-ntp/ntpsec/docs/PRODUCTION-READINESS.md#phase-4-work-ledger)
owns P4-W-009; this network-owned document retains the design and recovery.
The preparation sections below are historical, not new execution authority.

Current state after the [approved J2 handover](/home/aaron/code/.local-evidence/homelab-ntp/current/phase4-transfer-handover-20261130-v3/outcome.md):
both existing NAT targets are 10.1.0.51. Rule identity/order, UDP/123 and source
scope are unchanged; client 10.1.3.1 remains redirected without an upstream
exemption. Final API/native checks and bounded reply correlation passed.
The design below describes the original J1 correction; it is not the current
target or authority to restore .50. No automatic failover is configured.

## Measured problem and proposed correction

The November 30 [reply-source assessment](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-reply-source-20261130-v1/outcome.md)
establishes forward DNAT from Volumio to J1 with the client source preserved.
The nonce-matching reply arrived from J1's real address while the gateway's
connection entry remained UNREPLIED. J1's route to Volumio is directly on eth0.
The reply therefore did not receive reverse translation. This is demonstrated
for that transaction, not every source-list member or client implementation.

Propose **one dedicated IPv4 source-NAT companion rule**, owned by UniFi Network,
on the server-facing LAN egress. Translate only the defined client list's UDP/123
traffic to the selected backend, using gateway LAN address `10.1.0.1`. J1 then
addresses its reply to the gateway, which can reverse both translations for the
client. Keep the existing destination-NAT rule as the single redirect policy.
The companion is not a second redirect, standby policy or automatic failover.

Use explicit SNAT rather than a broad LAN masquerade: the proposed translated
address is fixed, and the match is restricted below. This is a candidate, not
proof that the installed controller will accept every field or produce the
intended rule. Do not implement it with unmanaged iptables/nft commands.

Ubiquiti documents source-NAT interface, address, protocol and source/destination
filters in [its NAT guide](https://help.ui.com/hc/en-us/articles/16437942532759-DNAT-SNAT-and-Masquerading-in-UniFi).
Its [hairpin guide](https://help.ui.com/hc/en-us/articles/30202160464023-Hairpin-NAT-in-UniFi)
concerns access through public addresses; it does not establish that this custom
arbitrary-destination NTP redirect already receives automatic hairpin handling.
Neither guide proves the installed controller's schema or effective ordering.

## Exact semantic candidate

| Field | Proposed value |
| --- | --- |
| Name | `NTP Redirect Return` (must be absent before creation) |
| Type/family | Source NAT, IPv4 |
| Egress | Existing Default LAN network/interface, currently gateway `br0`; bind its controller ID |
| Protocol | UDP only |
| Original source | Existing `Local Device: NTP DNAT` list, exactly the nine addresses below |
| Source port | Any; do not force source port 123 |
| Destination at source-NAT match | Active backend only: initially `10.1.0.50`, UDP destination port 123 |
| Translated source address | `10.1.0.1` |
| Translated source port | Unset; retain native collision handling |
| Logging/exclusion/inversion | No new logging, no exclusion or inverted matches |
| Order | Before any broader matching LAN-egress source NAT/exemption, with exact native/controller positions bound from baseline |

The match depends on source NAT seeing the post-DNAT backend destination. Verify
that actual generated rule contract before execution; do not assume a UI field
or rule-table position proves kernel hook behavior. If the supported controller
offers a persistent selector limiting this to DNAT connections, prefer it after
qualification. Do not invent an API field, connection mark or shell-only rule.

Without such a selector, **any routed UDP/123 traffic from those clients to the
selected backend can match**, including explicit backend queries routed through
the gateway. Same-link traffic that bypasses the gateway is unaffected. This
bounded side effect belongs in execution approval; do not call the rule
redirect-only if the implementation cannot enforce that distinction.

Confirmed redirect members: `10.1.0.3`, `10.1.0.4`, `10.1.0.48`, `10.1.0.52`,
`10.1.1.79`, `10.1.2.120`, `10.1.2.130`, `10.1.3.1`, `10.1.3.23`.
Neither NTP server belongs in that list. Preserve ingress scope of the existing
redirect; source-list membership does not prove all ingress paths match it.

In the same reviewed operation, narrow existing `NTP Redirect` from TCP/UDP to
UDP while retaining IPv4, destination port 123, source list, interface and target
J1. Remove `10.1.3.1` from `Local Servers: NTP`, leaving J1/J2 only. Bind all
consumers first, including UDP/123 and TCP/4460 server egress policies; preserve
unrelated permits. Do not redirect NTS key exchange or expand this change to IPv6.

## Effects that require explicit assessment

- J1 will see matching requests as coming from the gateway. Per-client logging,
  ACL selection, rate limiting and abuse attribution may change. Inspect retained
  server restrictions and effective native rules; qualify ordinary concurrent
  clients under existing controls without disabling NTP protections. The prior
  appliance traffic makes aggregate-source behavior relevant, not hypothetical.
  Retained November 30 `/etc/ntp.conf` captures confirm J1's default restriction
  includes `kod limited nomodify noquery`; J2's IPv4 LAN restriction includes
  `nomodify noquery limited kod`, with default ignore. The gateway source is
  within that LAN. This establishes configured controls, not acceptable aggregate
  request rate. Unexpected KoD/rate denial or response regression requires
  diagnosis/rollback, not removing `limited` or `kod` to manufacture a pass.
- Existing conntrack tuples retain their earlier mapping. Use a fresh source
  port for each separately allowed verification query. Do not flush global state
  or treat an old mapping as proof that new policy failed. Wait for a recorded
  tuple to expire when ordinary-client observation depends on it; never silently
  retry mutations or extend an execution window.
- Volumio's observed clock difference is not a reason to change its clock here.
  Verify nonce, sender identity and server health separately from precision.
- The initial repair remains on J1. No antenna move, J1 shutdown or J2 handover
  is included until the physical/reference continuity gates separately pass.

## Required baseline before an executable review

Use the existing [controller-access contract](UNIFI_ACCESS.md) for any separately
approved controller reads. Direct gateway SSH as root is established, but that
access grants no new inspection or mutation authority. Reuse retained captures
for the diagnosis; do not repeat packet probes merely to collect the same fact.

Bind these missing inputs in one narrow read-only baseline:

1. Installed Network version and supported persistent NAT rule representation,
   including create/read/update/delete and ordering semantics. Existing repository
   IPv6 firewall code is not a NAT writer and must not be repurposed by guessing.
2. Current controller IDs, full objects and order for `NTP Redirect`, the two
   named address lists and their consuming firewall rules; relevant LAN-egress
   source NAT/exemptions and return-traffic controls. Include any companion rule
   that may already exist; never create a duplicate by name alone.
3. Effective native NAT hook/chain ordering and interface/address mapping,
   correlated to those controller objects. A runtime rule handle alone is not a
   durable controller ID or a recovery backup.
4. Current J1/J2 restrictions relevant to the gateway source, using retained
   configuration first and only missing scoped native reads later. Preserve J2's
   accepted configuration; this correction proposes no NTP-server edits.

Read-only exports stay private and bounded. No source list, policy or service
changes are allowed in the baseline. If exact supported publication/restoration
cannot be established, the executable review remains unsealed. This proposal
must not be used as a shell command recipe.

## Next baseline inspection preparation

The [sealed read-only review](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-nat-baseline-20261130-v1/review.md)
used the local UniFi API and native gateway exports and is now consumed. Its
[partial outcome](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-nat-baseline-20261130-v1/outcome.md)
retains complete list/policy collections and native exports; all-zone selection
exceeded the collector bound before ordering reads. Correct relevant-pair
selection against these captures; do not replay the inspection. No documented NAT-object API was established during
preparation: any missing persistent NAT restoration input remains open.

Use one bounded, non-mutating controller/gateway inspection; do not repeat
Volumio queries or contact either NTP server for facts already captured. Its
question is whether the installed controller can persist and restore the scoped
candidate and how its rules map to the effective gateway NAT path.

- Controller: use the existing verified-TLS access contract. Bind the installed
  version, site/network IDs, the two named lists, existing redirect and related
  policy consumers/order. Discover supported NAT representation from installed
  documentation or read-only UI inspection; do not probe guessed write endpoints.
- Gateway: use established root SSH identity. Capture native firewall-tool
  identity and bounded read-only NAT rules/order plus the relevant LAN mapping.
  Retain unrelated rules only where needed to establish traversal/order; redact
  unrelated identifiers from any publishable assessment.
- Qualification: freeze the exact read commands, allowed endpoints, limits and
  failure handling before presenting the inspection for approval. Record absent
  fields as unresolved. No package install, logging enablement, packet probe,
  rule save/apply, counter reset, state flush or service action belongs here.
- Decision: correlate controller IDs with native rules, then prepare exact
  candidate and inverse publication operations. Inspection can establish inputs
  and supported semantics; actual SNAT effectiveness and ordinary-client behavior
  remain checks in the later mutation/acceptance operation.

The linked review binds exact read inputs and limits. It uses the existing API
transport and native reads without a new transaction framework. The approved
correction design does not authorize its execution or any mutation.

## Publication, verification and handover sequence

| State | Redirect | Companion source NAT | Server allow-list |
| --- | --- | --- | --- |
| B0 captured baseline | Existing TCP/UDP → J1 | Captured existing state; no invented absence | J1, J2, client 10.1.3.1 as last reported |
| B1 corrected J1 service | UDP → J1 | Nine clients, UDP/123 to J1 → gateway LAN source | J1 and J2 |
| H1 future handover | UDP → J2 | Retarget same owned companion to J2 | J1 and J2 |

Before mutation, verify exclusive maintenance, management recovery access, the
exact baseline and the absence of unrelated concurrent edits. Save reversible
controller objects and order, plus hashes, outside target temporary staging.
Prepare exact API/UI publication and inverse operations from the native contract;
test applicable serialization, drift checks and restoration locally. No fixture
can establish target NAT effectiveness or native NTP capacity.

Create the scoped companion for J1 first, retaining the existing backend. Verify
readback/native match, then perform the UDP-only and server-list edits using their
captured IDs. Capture each successful mutation before progressing. Partial failure
restores only changes owned by this operation, in reverse publication order.

For B1 acceptance, use bounded direct-SSH gateway evidence and one fresh Volumio
query that records the actual sender. Require a nonce-matching response **from
the original requested address/port**, source translation toward J1, matching
reverse traffic and a replied conntrack entry. A successful response from J1's
real address still fails the NAT contract. Preserve raw evidence before assertions.

Verify J1/J2 upstream and direct health remain unchanged, and assess effective
removal of 10.1.3.1's upstream exemption. Observe that appliance's ordinary traffic
without forcing a run; absence of a flow does not prove denial. Record remaining
client coverage honestly. Count each controlled query/observation in the final
review, including rollback verification; this proposal authorizes none.

Only after B1 acceptance and independently approved J2 antenna/GPS/PPS continuity
may a later handover retarget the existing DNAT and its owned companion together.
There is no atomic two-rule assumption. Its review must define the supported
update order or a short, bounded two-backend companion transition, restore B1 on
failure, and verify original reply identity through J2 before J1 shutdown. Do not
pre-authorize that overlap or use a broad destination-any source-NAT rule.

## Rollback

Restore the last fully verified state, not a memorized screen value. From partial
B1, reverse only completed list/protocol/companion mutations; restore exact
captured object content and relative ordering. Remove a newly owned companion
only by its recorded creation ID after verifying it has not been edited by others.
If a pre-existing rule was adopted, restore its baseline rather than deleting it.
Reconcile conflicts or lost acknowledgements by readback before another write.

Verify control-plane/native readback, management access, J1/J2 health and the
explicit rollback probe contract. B0 contains the known broken same-LAN reply
behavior and unwanted client exemption: returning to B0 is rollback containment,
not successful service acceptance or project closure. Keep J1 running and report
the unresolved defect. A failed H1 restores accepted B1 on J1, including both
translation rules; it does not require undoing the already accepted repair.

Do not reboot/restart the gateway, flush conntrack, disable firewall protection,
change server subnet masks/routes, or clean unrelated rules during recovery.
Retain before/candidate/after objects, created IDs, responses and partial errors.
Separate IPv6 redirection (P4-W-007) and master persistence (AB-W-022) remain open.

## Retained-capture correction and persistent NAT inputs — November 30

The corrected ordering selection follows three zone pairs derived from the
unique enabled Default LAN network and unique External zone: Internal→Internal,
Internal→External and External→Internal. It retains every policy in those pairs,
including broader/system controls. The complete consumed capture selects 22
policies (4/15/3) from 99, retains both server-list consumers and all relevant
return rules, and excludes unrelated system pairs. The former 35-pair count no
longer controls admission. Actual ordering responses remain uncaptured; local
selection qualification does not manufacture them.

Pinned public client implementation identifies the missing persistent interface:
[go-unifi NAT methods and fields](https://github.com/ubiquiti-community/go-unifi/blob/be9b2a20ac5cf3c5dc2b34a35181ce1487930055/unifi/nat.generated.go),
[API-key and URL handling](https://github.com/ubiquiti-community/go-unifi/blob/be9b2a20ac5cf3c5dc2b34a35181ce1487930055/unifi/unifi.go),
and [firewall-group representation](https://github.com/ubiquiti-community/go-unifi/blob/be9b2a20ac5cf3c5dc2b34a35181ce1487930055/unifi/firewall_group.generated.go).
These are primary implementation sources for that community client, not a
vendor guarantee or observed contract on our controller. No provider is installed.

The source uses the local `X-Api-Key` header and `/proxy/network` prefix. NAT
collection reads are `GET /proxy/network/v2/api/site/default/nat`; individual
reads select `_id` from that collection. Source-described create/update/delete
use POST to the collection and PUT/DELETE to its `/{_id}` member. These methods
are restoration-design inputs only, never permission to write. `default` is
bound by the retained integration site's `internalReference`.

Persistent restoration requires these exact current objects:

- All NAT objects and their `rule_index` ordering, not just the matching rule.
  Retain `_id`, site ownership, predefined/protection flags, description/type,
  enabled state, interfaces, protocol/IP family, translated address/port,
  source/destination filters and unknown fields unchanged.
- Native-v2 group references mapped through
  `GET /proxy/network/api/s/default/rest/firewallgroup`: `_id`, name, type and
  full membership. Match names **and** exact members to retained integration
  UUID objects; never substitute a UUID for a legacy `_id` by assumption.
- Interface references mapped through
  `GET /proxy/network/api/s/default/rest/networkconf`: `_id`, site, name,
  Default LAN VLAN/subnet and interface role. Redact unrelated secret fields.
  Integration network UUID and legacy network `_id` are different namespaces
  until measured otherwise.

The source supports `rule_index` and explicit false booleans. Preserve absent
versus present fields and original numeric/string port values in the raw backup;
do not round-trip a baseline through a typed client that drops unknown fields.
A new companion's deletion requires the returned creation ID; an existing
redirect is restored by updating its original ID, not deleting/recreating it.
After a future write, verify full readback and relative ordering: source code
alone cannot establish server-side reindexing or successful rollback.

### Follow-up completed November 30

The [approved focused API inspection](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-nat-inputs-20261130-v1/outcome.md)
completed all nine GETs without mutation. Three ordering responses match retained
user-policy sets, including both server-list consumers. Exact persistent NAT,
address-group and LAN-interface mappings are verified; full parsed NAT/group
baselines and their hashes are retained privately. The server list still includes
client `10.1.3.1`; the redirect list remains the confirmed nine addresses.

The persistent `_id` values are UUID-shaped on this controller, distinct from
integration `external_id` values. NAT returned no `site_id`; preserve absence and
bind the verified site URL. The NAT collection includes the single user redirect,
not generated WAN masquerades; preserve those using the prior gateway baseline.
Network configuration is retained for identity mapping, not network restoration.

Next: qualify exact candidate/inverse publication and narrow same-LAN SNAT
matching before sealing the J1-first correction/recovery review. Read success
establishes neither write support nor native reindexing/restoration behavior;
include bounded readback, effective-rule and return-path checks in that operation.
No policy change, packet probe or new gateway export occurred. Both read-only
operations remain consumed; all accepted NTP limitations are unchanged.

## J1-first execution candidate

The [bounded correction/recovery review](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-return-path-correction-20261130-v1/review.md)
binds exact persistent payloads and full-object inverses. The network-owned
`ntp-nat-publication.py` performs one declared request with durable intent,
current-state comparison, bounded readback and no automatic retry. Unknown
server normalization stops progression; scoped operator UI recovery remains
available. No autonomous rollback service is installed.

Local retained-object tests cover forward/inverse transitions and distinct
failure boundaries. Native iptables translation checks validate syntax only.
Actual generated rules, client-visible replies, ordinary aggregate traffic and
native restoration are explicitly bounded target questions. The proposed SNAT
also covers routed direct-to-J1 requests from the same source group; it does not
claim a DNAT-only match. No source port is fixed or rewritten explicitly.

The operation repairs J1 first and includes removal of 10.1.3.1 from the server
exemption. It excludes J2 handover, IPv6 redirection and physical antenna work.
No target access occurred during this preparation. Approval remains pending.

## Completed J1 state

The restricted companion is active, the existing redirect is UDP-only to J1,
and the server exemption contains only J1/J2. Two controlled probes and 48
ordinary appliance exchanges across the full 15-minute observation passed.
Final controller/native state and J1 health passed. Generated native comment
IDs and two empty-set hash seeds changed without semantic/order/member changes.
The initial comparison and probe sequencing deviation is retained in the outcome.
Rollback was not exercised live; exact original objects remain recovery material.

J2 handover must retarget both translation rules under renewed authority after
antenna/GPS/PPS continuity. No physical work, shutdown or IPv6 change occurred.

## Paired J2 handover qualification

The [local qualification](/home/aaron/code/.local-evidence/homelab-network/current/phase4-paired-publication-20261130-v1/outcome.md)
passed against complete retained objects. The existing publication helper now
supports inspect-pair, handover-snat, handover-dnat, recover-dnat and recover-snat.
Each action is a separate one-use request with full readback; no automatic retry.
Retarget SNAT first, then DNAT. Restore DNAT first when necessary, then SNAT;
first-save-only restoration needs only recover-snat. Unexpected state stops.
The first intent owns the two-minute forward deadline, including late readback.
Uncertain inverse writes require readback and attended recovery, never replay.

No native handover or rollback was performed. The next executable review must
bind these source bytes and measurement predicates; the preparation-only manifest
cannot execute. Repaired J1 rollback preserves both rules and the corrected group.

## Default LAN production scope

**December 8 decision:** Aaron cancelled production IPv6 NTP redirection. The current UniFi GUI does not provide the required durable device-scoped redirect, and the Default LAN cannot advertise IPv6 NTP servers through the current configuration. Reconsider if UniFi adds suitable support. No further phone captures, selector trials or permanent IPv6 rules are planned.

The [December 8 IPv4 handback](/home/aaron/code/.local-evidence/homelab-network/current/phase6-ipv4-handback-20261208-v1/outcome.md) returned the nine-client redirect to .50. The peer .51 remains available for manual handover.

Keep the nine-client IPv4 redirect, DHCPv4 Option 42, both servers’ upstream permits and the IPv6 WAN deny. Both servers continue to offer direct IPv6 NTP on Default LAN.

### Device-scoped IPv6 rule qualification, December 8

Historical investigation, closed by the decision above. The proposed checks below are retained for reference.

| Rule | Match | Translation |
| --- | --- | --- |
| Redirect (DNAT) | Default LAN ingress, selected client IPv6 source, approved external destination, UDP destination port 123 | Selected local NTP server, UDP/123 |
| Return (SNAT) | Default LAN egress, same selected source, translated backend address, UDP destination port 123 | Gateway LAN ULA, automatic port mapping |

The [LoRa exchange](/home/aaron/code/.local-evidence/homelab-network/current/phase6-lora-trial-20261208-v1/continuation/api/exchange.json) qualifies this pair for its observed global source and the test destination `2001:db8::123`. The server sees the gateway as the source for redirected requests. The return rule can also mask an explicitly gateway-routed request from that selected client to the backend. Check that overlap when adding a client. Keep direct local addresses out of the redirect destination list.

**LoRa.** The [appliance readback](/home/aaron/code/.local-evidence/homelab-network/current/phase6-device-qualification-20261208-v1/lora.out) showed chrony configured with `pool.ntp.org`. All six network sources in the snapshot used IPv4, including both local servers. No ordinary external IPv6 destination was observed. The global and ULA addresses shared the Ethernet-derived IID `7276:ffff:fe03:127a`; the global prefix has a finite advertised lifetime. The exact /128 worked in the trial. For persistent use, the installed editor exposes an IID match, but its compiled match on both rules and behavior after renumbering still need verification. Record the actual external IPv6 destination and check LoRa’s selected source and route to it before proposing a permanent rule. Pool membership can change.

**Aaron’s Pixel 9 Pro XL.** Aaron supplied a UniFi flow showing the Default LAN WAN deny blocked one ordinary IPv6 UDP/123 request to `2001:4860:4806:8::`. This identifies a production destination for this phone. The event contains one source address and no timestamp. The phone’s source port was ephemeral; leave the source port unrestricted. [Operator-supplied flow](/home/aaron/code/.local-evidence/homelab-network/current/phase6-device-qualification-20261208-v1/pixel-blocked-flow.json)

**Gateway SSH check, December 8.** The br0 neighbor cache associated nine distinct global IPv6 addresses in the same /64 with the Pixel’s MAC, including the address in Aaron’s flow. A single IID cannot cover all those addresses. The scoped firewall-log search found no matching NTP record, and a 30-second passive capture saw no matching packet. Which source the phone uses for its next NTP request remains open. To observe it, filter on br0 ingress for the phone’s Ethernet source, IPv6 and UDP destination port 123. [Neighbor and log evidence](/home/aaron/code/.local-evidence/homelab-network/current/phase6-device-qualification-20261208-v1/pixel-ssh-ntp-history.json) · [Capture counts](/home/aaron/code/.local-evidence/homelab-network/current/phase6-device-qualification-20261208-v1/pixel-ssh-passive.err)

**Remaining selector check.** Compare a later ordinary flow attributed to the same phone after its IPv6 source changes. The [installed NAT editor](/home/aaron/code/.local-evidence/homelab-network/current/phase6-ntp-ipv6-nat-inspection-20261206-v1/form.out) exposes address, address group, network and IID matches. UniFi’s MAC attribution in the firewall event does not establish a MAC match in NAT. Before permanent publication, verify a supported selector on both trial rules across that change. An exact /128 can support a separately approved short trial after a fresh source readback.

For a separately approved publication, capture controller objects and rule order, publish the return rule before the redirect, and verify each compiled gateway match. Test with a fresh UDP tuple and correlate the request and reply at client, gateway and peer. Verify ordinary direct local queries and both servers’ upstream access. Withdraw the redirect before the return rule by verified ID and compare the restored controller and gateway state. Retain the existing IPv4 pair throughout.

## Phase 6 proposal for IPv6 client redirection

This proposal was cancelled on December 8. The trial and its withdrawal remain part of the project record.

The following client records support the bounded IPv6 trial and rollback baseline.
Production coverage follows the [Default LAN scope](#default-lan-production-scope).

| IPv4 member used for reconciliation | Retained client evidence | IPv6 evidence needed |
| --- | --- | --- |
| 10.1.0.48 (Volumio), 10.1.0.52 (LoRa) | Named IPv4 clients with operator terminal access. Volumio exercised the IPv4 return path. | Capture actual device identity, chosen IPv6 source, route and VLAN. Prefer Volumio for the controlled test if IPv6 works. |
| 10.1.3.1 | Appliance with ordinary NTP traffic and no manual query. Its upstream exemption was removed. | Correlate ordinary traffic with its device and source at the gateway. Keep it in client scope. |
| 10.1.2.120 (homeassistant), 10.1.0.3, 10.1.0.4, 10.1.1.79, 10.1.2.130, 10.1.3.23 | Members of the retained IPv4 list. | Establish IPv6 capability, actual egress source and stable selector for each for any individually scoped trial. Record IPv4-only members separately. |

The retained redirect group and DNS names establish no usable IPv6 source for
these nine clients. Record whether each uses a global, temporary or ULA source.
Prove the controller can match the verified device on the actual ingress, or
bind an observed stable source with an explicit lifetime. Deriving suffixes
from IPv4 would select unverified devices. [IPv4 group baseline](/home/aaron/code/.local-evidence/homelab-network/current/phase4-ntp-nat-inputs-20261130-v1/redirect-group-baseline.json)

1. Exclude both NTP servers from client selection. Bind their existing device-specific
   external UDP/123 and TCP/4460 permits, rule order and default LAN deny. Preserve leapfile
   downloads. Scope the redirect to UDP/123; NTS key exchange remains a server permit.
2. Verify supported IPv6 translation and return-path matching before drafting controller
   payloads. Bind exact previous rules, order, group membership, identities and recovery.
   If same-LAN replies bypass the gateway, qualify a narrowly matched return-path rule
   and assess source masking on the NTP server before publication.
3. From the controlled client, query a fixed off-link IPv6 destination. Match its request
   and NTP response by transaction timestamp, source and port to gateway original/reply
   tuples, the matched rule counter and the selected server's ingress/reply. Require the
   client to see the original destination as reply source. Verify server exemptions,
   absence of client WAN bypass, ordinary IPv4 continuity and unaffected unrelated traffic.
4. For partial publication or failed acceptance, withdraw only owned additions in reverse
   dependency order after exact readback. Stop on unexpected changes. Prove original
   rules, order and traffic behavior after convergence. Test later IPv6 handover and
   restoration separately. Execution requires a network-owner review with measured
   settling bounds; preserve ordinary NTP service.

### December 6 client inspection

The gateway associated seven of nine IPv4 members by last-known address.
Volumio matched the terminal's Ethernet MAC on Default LAN. Its eth0 had no
IPv6 address and its off-link route lookup returned network unreachable.
LoRa (.52) qualified as the controlled-client candidate. Its [terminal route read](/home/aaron/code/.local-evidence/homelab-network/current/phase6-lora-source-20261206-v1/route.out) selected a global source on eth0 via its link-local default gateway. The source and Ethernet MAC matched the Default LAN controller record. Recheck this binding at execution; the route lookup sent no NTP request. The controller also had IPv6
history for .1.79, .2.120 and .3.23 (all under 10.1). The .2.130 and .3.1
rows had no IPv6 history in this capture. Neither 10.1.0.3 nor 10.1.0.4
matched a last-known address or a configured reservation. These gaps leave
IPv6 capability unresolved. At the December 6 inspection, none of the nine had passed a redirected
IPv6 query or return-path check. [December 6 inspection](/home/aaron/code/.local-evidence/homelab-ntp/current/phase4-inventory-dns-client-20261206-v1/outcome.md)

The December 6 controller and gateway inspection confirmed IPv6 DNAT and SNAT in the installed NAT editor. Both relevant routes use br0. The [LoRa trial and withdrawal review](/home/aaron/code/.local-evidence/homelab-network/current/phase6-ntp-ipv6-nat-inspection-20261206-v1/review.md) limits the redirect to one observed client and one off-link destination. The [December 8 trial](/home/aaron/code/.local-evidence/homelab-network/current/phase6-lora-trial-20261208-v1/outcome.md) verified controller publication, gateway translation, LoRa reply delivery and withdrawal for this source and destination. Both temporary rules were removed. The device-scoped qualification above governs further coverage.

### LoRa trial measurement commands

For the separately approved trial, recheck the source, route, interface identities,
peer health, pinned SSH access and capture privileges. Use the controller’s
checked copy of [the client probe](../../homelab-ntp/ntpsec/scripts/check-time-client.py)
with SHA-256 `36e3618840fb93fece86743364f9bba4f10d40b04e4abb4670618df8bf10c945`. From the controller, stream those bytes to the
LoRa command below on standard input. The command sends one ordinary request,
binds an ephemeral source port and requires a synchronized stratum-1 PPS reply
with a matching originate timestamp. The connected UDP socket accepts replies
from the requested address and port. Use the captures to diagnose other senders.

```sh
python3 -I -B -c 'import sys,json; ns={'"'"'__name__'"'"':'"'"'probe'"'"'}; exec(compile(sys.stdin.buffer.read(), '"'"'check-time-client.py'"'"', '"'"'exec'"'"'),ns); print(json.dumps(ns['"'"'client_ntp'"'"'](sys.argv[2],source=sys.argv[1],administrative=False)))' 2600:1702:7370:2f40:7276:ffff:fe03:127a 2001:db8::123
```

Start this command on the gateway and on the serving peer before issuing the
query. Save each binary stdout stream privately on the controller and retain
stderr separately. Launch the probe only after both captures report listening
with enough time left for its three-second timeout. An elapsed capture is a
missed attempt. Avoid treating an empty file as proof of no WAN traffic.

```sh
timeout --signal=INT --kill-after=2s 12s tcpdump -nn -p -i any -s 160 -c 32 -U -w - 'ip6 and udp port 123 and ((host 2600:1702:7370:2f40:7276:ffff:fe03:127a and host 2001:db8::123) or (host fd36:5aa8:6971:1::1 and host fd36:5aa8:6971:1::51) or (host fd36:5aa8:6971:1::51 and host 2600:1702:7370:2f40:7276:ffff:fe03:127a) or dst host 2001:db8::123)'
```

Decode each file with `tcpdump -nn -tttt -e -vv -X -r FILE`. Record the
source interface indices on the capture host so offline decoding can distinguish
br0, peer Ethernet and WAN. Correlate the client's transmit value (NTP bytes
40–47) with the server's originate value (24–31), UDP ports and addresses.
Require the original request, translated request, peer reply, and reverse
translation to the client. Check capture drops and truncation, WAN visibility,
conntrack tuples and rule counters before claiming absence of WAN egress.
A timeout status of 124 is expected at the 12-second capture limit; retain the
packet counts and verify the resulting file decodes. Reaching the packet limit,
offload gaps or a missing observation can leave the path inconclusive.

[Offline command qualification](/home/aaron/code/.local-evidence/homelab-network/current/phase6-lora-offline-20261206-v1/qualification.json) used a private
loopback namespace and the exact probe arguments and capture filter. It accepted
the correlated response, rejected a mismatched originate timestamp, captured
the seven test datagrams matching the filter and excluded unrelated UDP traffic.
Target command availability, gateway interface visibility and actual translation
remain live checks.
