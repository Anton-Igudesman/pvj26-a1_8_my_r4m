# Firewall ACL Specification, v1

Platform: pfSense 2.2.1

---

## Placeholders

| Token | Value |
|---|---|
| `$WAN_IF` | `em0` (verify) |
| `$LAN_IF` | `em1` (verify) |
| `$LAN_NET` | |
| `$SCOREBOT` | |
| `$DNS_HOST` | (BIND 9 host on LAN, not the firewall's own resolver) |
| `$VPN_POOL` | (subnet, not host IPs, addresses change on reconnect) |
| `$FW_WAN_ADDR` | |

## Aliases

| Alias | Type | Contents |
|---|---|---|
| `SCORED_TCP` | Port | 22, 25, 80, 443 |
| `DNS_PORTS` | Port | 53 |
| `C2_PORTS` | Port | 1337, 4444, 8080, 8888, 9001, 9051, 9150 |
| `AD_PORTS` | Port | 88, 389, 636, 3268, 3269 |
| `SMB_PORTS` | Port | 137, 138, 139, 445 |
| `WINRM_PORTS` | Port | 5985, 5986 |
| `SCOREBOT_HOSTS` | Host | `$SCOREBOT` |
| `MGMT_NET` | Network | `$VPN_POOL` |

Host and network aliases appear in pass rules only. No block rule references a source IP, netblock, or hostname (§6).

Ingress service rules are deliberately source-agnostic. This complies with §6 and remains correct if Scorebot check sources are randomized.

---

## WAN, ingress

| # | Act | Proto | Source | Dest | Port | Log | Reason |
|---|---|---|---|---|---|---|---|
| W1 | pass | ICMP echo-req | any | any | | Y | §7:205 ping scoring. No rate limit |
| W2 | pass | ICMP unreach | any | any | | Y | Path MTU discovery |
| W3 | pass | TCP+UDP | any | `$DNS_HOST` | `DNS_PORTS` | Y | §7:203 DNS check. TCP included pending q4 |
| W4 | pass | TCP | any | scored hosts | `SCORED_TCP` | Y | §7:207 service checks |
| W5 | pass | TCP | `MGMT_NET` | `$FW_WAN_ADDR` | 22, 443 | Y | Management access |
| W5b | pass | TCP | any | `$FW_WAN_ADDR` | 443 | Y | Only if webConfigurator is scored |
| W6 | block | any | any | any | any | Y | Default deny |

W1 and W2 are separate rules because the 2.2.1 ICMP type selector is single-select.

## LAN, egress

| # | Act | Proto | Source | Dest | Port | Log | Reason |
|---|---|---|---|---|---|---|---|
Ports 80, 443, and 53 must be allowed in both directions. They cannot be
blocked outbound, so L5 and L6 exist for logging only.

| # | Act | Proto | Source | Dest | Port | Log | Reason |
|---|---|---|---|---|---|---|---|
| L1 | pass | any | `$LAN_NET` | `$LAN_NET` | any | | Intra-subnet |
| L2 | pass | ICMP echo-req | `MGMT_NET` | any | | Y | Troubleshooting |
| L3 | pass | TCP+UDP | any | `SCOREBOT_HOSTS` | any | Y | §6:174 required carve-out. Must precede L7 to L11 |
| L4 | pass | UDP | any | any | 123 | Y | NTP |
| L5 | pass | TCP+UDP | any | any | `DNS_PORTS` | Y | Cannot block. Logging only |
| L6 | pass | TCP | any | any | 80, 443 | Y | Cannot block. Logging only |
| L7 | block | TCP+UDP | any | any | `C2_PORTS` | Y | Sliver mTLS, netcat, Tor |
| L8 | block | TCP+UDP | any | any | `SMB_PORTS` | Y | Coerced auth, outbound relay |
| L9 | block | TCP+UDP | any | any | `AD_PORTS` | Y | Kerberoasting, LDAP enumeration |
| L10 | block | TCP | any | any | `WINRM_PORTS` | Y | Remote execution |
| L11 | see below | any | any | any | any | Y | Egress default |

### L11, two variants

| Variant | L11 | Use |
|---|---|---|
| A | pass | T+0 through the first full Scorebot check cycle |
| B | block | After confirming nothing legitimate is dropped |

### Compensating controls for 80, 443, and 53

Blocking is unavailable on these ports, so detection replaces prevention.

| Control | Method |
|---|---|
| Force DNS through our resolver | NAT redirect outbound 53 to `$DNS_HOST`, pending Gold approval |
| Find HTTPS beacons | `pfctl -ss` for 443 states held open long-term. Scored HTTP checks open and close; a beacon persists |
| Traffic visibility | Logging enabled on L5 and L6, reviewed in `filter.log` |

DNS response size limiting is a resolver setting (`max-udp-size`, `edns-buffer-size`
in unbound or BIND), not a firewall rule. pf has no packet-length matcher. It
slows a DNS tunnel, it does not stop one.
