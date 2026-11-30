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
