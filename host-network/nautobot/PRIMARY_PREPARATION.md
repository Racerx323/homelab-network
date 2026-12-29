# Primary-node preferred-source route preparation

## Execution outcome

The exact approved primary bundle completed successfully on September 22, 2026.
See [primary-result.json](primary-result.json): route source ::53, restored VIP
ownership, both stable windows and independent readback passed. Git terminal
archival is published and verified; do not rerun the consumed bundle. The preparation below
is retained as historical scope, not a request for another execution.

## Historical scope

The [preflight](PRIMARY_PREFLIGHT.md) checked both nodes. The
[operation specification](PRIMARY_OPERATION.md) owns the route, handoff,
watchdog and recovery sequence. Only the primary changed. The standby
carried all four VIPs during the route change. See the
[Keepalived procedure](../../../homelab-server-configs/Keepalived/docs/keepalived-dual-stack-runbook.md#phase-9-controlled-service-stop-failover)
for the service stop and delayed failback.

The standby archive is tagged `nautobot-standby-route-accepted`.
Neither bundle authorizes another execution or a firewall change.
