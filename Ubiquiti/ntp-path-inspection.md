# Bounded NTP reply-source observation

Current result: the November 30 sealed reply-source operation is consumed and
completed. A matching response reached Volumio from J1's actual address while
forward DNAT preserved the client source and gateway conntrack remained UNREPLIED.
The same-LAN return path bypassed reverse translation for this transaction.
No NAT correction occurred. The procedure below is retained for review/reference;
it grants no replay authority. NTP Phase 4 ledger P4-W-009 owns the next network
correction/recovery preparation.

The consumed V1 gateway capture proved ordinary forward DNAT to J1. V2 stopped
before capture because J1 lacked tcpdump. The Volumio capability inspection then
found no tcpdump in its login path and received noninteractive sudo denials.
Aaron subsequently reports Volumio passwordless sudo is configured. Preserve
both the dated observation and operator update; neither is needed by this query.

## Question and scope

Use one ordinary, unprivileged IPv4 UDP query to learn the actual sender of a
matching response. Unlike a connected socket, `recvfrom` can report a response
from an address other than the requested destination. This is a UDP application
observation, not a substitute raw-packet collector or an endpoint packet capture.

Targets: `volumio@10.1.0.48` and `root@10.1.0.1` (J2-RTUDMBT). Use the existing
workstation key and established host keys with strict checking, batch mode and
one connection attempt. No password prompt, new key, host-key acceptance or
credential change. J1, J2 and master receive no administrative contact.
The query indirectly reaches the backend selected by the unchanged NAT policy.

A separately approved operation includes native read-only admission, one gateway
capture (60 seconds, at most 128 packets, 192-byte snaplen), one Volumio UDP/123
request to `192.0.2.123`, optional filtered conntrack reads, export and terminal
cleanup. No target file staging, package install, sudo use on Volumio, cable/NAT/
firewall/service change, clock setting, offload/logging change, replay or retry.
Record launch and a 30-minute execution deadline; reserve five further minutes
only for retaining results and confirming process termination. Create an exclusive
local receipt before contact and consume it at launch even if admission fails.

## Admission without sending

Read the gateway hostname, current boot ID, LAN address, route to Volumio and
existing tcpdump/timeout versions. Require the intended hostname and `10.1.0.1`;
retain this operation's current boot identity rather than pinning historical boot.
Compile the exact filter with `tcpdump -nn -p -i any -d` before capture:

```text
ip and udp port 123 and host 10.1.0.48
```

On Volumio, read hostname, current boot ID, Python version, eth0 source address
and route to the fixed original destination. Require `volumio`, Python 3.7+,
`10.1.0.48`, and the gateway route. Ordinary text route output is valid. Compile
the sealed query in memory via Python's `compile`, without executing it, over the
same SSH/Python invocation that will carry the query. The review must bind the
complete stdin bytes and exact commands. This preflight requires no sudo or file.

If identity, authentication, tool syntax or source/route fails, stop and preserve
outputs. Do not broaden access, install a tool or replay a consumed inspection.
Volumio's recently reported passwordless sudo is outside the prerequisite set.

## Coordination through direct SSH

Load and verify the complete query locally before capture. Use the repository's
[query](ntp-path-query.py); never extract executable code from a consumed bundle.
Prepare every SSH command and private stdout/stderr destination in advance.

1. If native conntrack is available, take the fixed before-read below. A failed
   optional read remains evidence; it does not require a new command or broad dump.
2. Start one gateway capture asynchronously. Retain its live session identifier,
   complete stdout/stderr and exit status. Wait for tcpdump's actual listening
   message in stderr, at most ten seconds. Do not infer readiness from SSH launch.
3. While that same capture process is still running, invoke `python3 -B -` over
   SSH as Volumio once, supplying the complete verified query bytes on stdin.
   Do not wait for operator copy/paste or another chat response between these steps.
4. Take the optional after-read promptly. Retain the source tuple/nonce, actual
   sender, raw response and all errors. Wait for the original capture's terminal
   result; never start another capture or query after failure/disconnect.
5. Record ending gateway boot identity/time and export local logs with hashes.
   No target staging exists to remove. Account for uncertain process status.

The controller uses existing SSH and process/session tools, not a new target
agent or persistent collector. Register every live session and retain partial
logs from launch. The gateway timeout bounds capture even if controller contact
is lost. If listening is absent or capture ends first, send no query. If the
query's launch/send becomes uncertain, do not retry it.

Exact gateway capture:

```sh
timeout --signal=INT --kill-after=2s 60s tcpdump -nn -p -i any -s 192 -c 128 -l -tttt -vvv -XX 'ip and udp port 123 and host 10.1.0.48'
```

Optional connection-state command, once before and once after:

```sh
timeout --signal=INT --kill-after=2s 5s conntrack -L -f ipv4 -p udp --orig-src 10.1.0.48 --orig-dst 192.0.2.123 --orig-port-dst 123
```

The canonical UDP destination selector was shown in retained gateway help.
State output must be filtered by the query's reported ephemeral port during
assessment. Never flush, create or modify entries. Empty/expired entries are
missing evidence, not proof of packet loss. Capture timeout exit 124 is a normal
duration bound; zero may mean the packet cap. Preserve kernel-drop counters.

## Query and interpretation

The query binds Volumio's source and an ephemeral port, sends one 48-byte NTPv4
mode-3 packet with a random transmit nonce, then waits up to three seconds for
one datagram. It does not connect the UDP socket or set the clock. It records
sender/port, exact response bytes, whether the sender equals the requested tuple,
and whether the originate nonce matches. It retains unmatched/malformed replies
without declaring success or sending again. An error event means the measurement
failed even when the Python interpreter exits zero. The fixed production entry
accepts no arbitrary destination or source from a CLI argument.

| Observation | Supported interpretation |
| --- | --- |
| Matching response from J1 rather than the original destination | Actual alternate reply source reaches Volumio; correlate with gateway translation and known direct route |
| Matching response from the requested address | Expected-source response reaches the client; assess reverse translation from gateway/state evidence |
| Different source but nonmatching nonce | Uncorrelated datagram, not proof it answers the query |
| No datagram | Unresolved: server behavior, route/filtering or loss may explain it; no server-silence claim |
| Forward packet only at gateway | Forward translation evidence; gateway visibility alone cannot establish the return path |

Random nonce correlation is not cryptographic server authentication or precision
acceptance. A positive alternate-source result answers the immediate diagnostic
question without privileged endpoint capture. A timeout does not. This operation
never authorizes NAT repair, J1 shutdown, power transfer or project acceptance.
Preserve accepted J2/OBS-02 limitations, IPv6-redirection work and deferred master
persistence unchanged.

## Local evidence and remaining uncertainty

Tests cover matching reply from a different source, one-send timeout retention,
unavailable source without sending, and an unmatched nonce without retry.
An opt-in localhost test uses real UDP sockets and a different loopback responder
address. It proves that this implementation can report an alternate sender on
that Linux host; it is not a simulated diagnosis or capacity test for Volumio.
Native SSH/Python admission and the actual network result remain to be observed.

The full retained gateway capture's address/UDP/port selection excludes the
appliance records that exhausted V1's broader filter. The probe command is now
complete and controller-supplied before capture. These address the measurement
and coordination failures together without changing accepted target controls.
