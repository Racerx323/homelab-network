# Replacement NTP primary: host network transition

Prepared for `j2-svntp`, replacing legacy `j1-svntp`. This procedure changes only
the replacement host's Ethernet profile. It does not change UniFi, DNS, NAT or
the serving peer. Execution requires the commissioning review's authorization.

## Admission and retained state

Use the attended KVM. Require NetworkManager active, `nmcli` available, Ethernet
`eth0` identified by its actual MAC, and exactly one active Ethernet connection
UUID. Read its complete non-secret profile and runtime addresses/routes/DNS with
`nmcli connection show uuid "$OLD_UUID"`, `nmcli device show eth0`, `ip -j address`
and `ip -j route`. Bind `OLD_UUID` and its actual `connection.autoconnect` value as
`OLD_AUTO`. Require its current IPv4 method to be auto. No Wi-Fi, VPN or bridge
profile is included. If another manager owns Ethernet, stop this branch rather
than install or switch managers.

Before cloning, require name `fleet-ntp-primary` absent. Retain the old profile;
do not export Wi-Fi secrets or copy another host's profile. Confirm the old card
is halted and disconnected, and `.50`/`::50` are reserved for this replacement.
Retain the DHCP address as an observation, not a permanent input.

## Candidate and activation

These are individual root commands, not a script to paste unattended. Capture
each result and stop on failure. Clone once; record the resulting UUID as
`NEW_UUID` before modification. If interrupted, reconcile that UUID and state;
do not create a second clone.

```sh
nmcli connection clone uuid "$OLD_UUID" fleet-ntp-primary
nmcli -g connection.uuid connection show id fleet-ntp-primary
nmcli connection modify uuid "$NEW_UUID" connection.autoconnect no \
    ipv4.method manual ipv4.addresses 10.1.0.50/22 \
    ipv4.gateway 10.1.0.1 ipv4.dns 10.1.0.55 ipv4.ignore-auto-dns yes \
    ipv6.method auto ipv6.addresses fd36:5aa8:6971:1::50/64 \
    ipv6.dns fd36:5aa8:6971:1::55 ipv6.ignore-auto-dns yes
nmcli connection show uuid "$NEW_UUID"
nmcli --wait 30 connection up uuid "$NEW_UUID" ifname eth0
```

IPv6 retains router advertisements and adds the explicit ULA; do not invent an
IPv6 gateway. Read back every changed field before activation. Native profile
validation is an admission check, not something established by local fixtures.
Preserve all other cloned settings; assess any routes or restrictions that would
conflict with this candidate before bringing it up.

From KVM, verify both fixed addresses, no tentative/duplicate-address state,
expected routes and DNS resolution. From the workstation, verify SSH over both
families against the new host key captured at KVM. Confirm outbound access to the
three approved NTS names. No client response can establish NTP health before NTP
installation. Allow five minutes for network checks; failure uses recovery below.
Only after these pass, enable the new profile and disable old autoconnect:

```sh
nmcli connection modify uuid "$NEW_UUID" connection.autoconnect yes
nmcli connection modify uuid "$OLD_UUID" connection.autoconnect no
nmcli -f NAME,UUID,DEVICE,AUTOCONNECT connection show
```

Re-read both UUIDs. Keep the original profile for the whole commissioning and
persistence check. A controller disconnect does not authorize repeating changes;
use KVM to inspect actual profile state.

## Recovery

At KVM, inspect the recorded UUIDs, confirm the new profile still matches this
operation, and restore the old autoconnect value. Bring the retained DHCP profile
up, verify its assigned address/routes and SSH with the same verified new-OS key,
then delete only the owned clone. Do not delete an active profile before the
replacement path works. If clone creation failed, leave the original untouched.

```sh
nmcli connection modify uuid "$OLD_UUID" connection.autoconnect "$OLD_AUTO"
nmcli --wait 30 connection up uuid "$OLD_UUID" ifname eth0
nmcli connection delete uuid "$NEW_UUID"
```

Record partial recovery and verify the clone is absent. If DHCP or KVM recovery
fails, use the commissioning review's exclusive old-card fallback. The two cards
must never run concurrently. Leave J2's antenna power and paired NAT backend at
`.51`. Host network recovery does not restore DNS/controller state because this
procedure never changes it.

## Qualification boundary

Command forms were checked against the [NetworkManager nmcli reference](https://networkmanager.dev/docs/api/latest/nmcli.html).
The new image has not booted: its manager, profile, MAC, RA, DNS and actual
transition/recovery are native checks within the proposed attended operation.
No substitute fixture can establish those results. Preserve the original profile
and require the KVM path rather than assuming an SSH session survives activation.
