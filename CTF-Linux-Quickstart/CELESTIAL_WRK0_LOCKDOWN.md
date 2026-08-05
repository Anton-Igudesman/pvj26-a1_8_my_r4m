# Celestial Pipeline Worker Lockdown

## Scope

Host: `celestial-pipeline-wrk0` (`100.80.4.140`)

Scored external services:

- TCP `22` — SSH
- TCP `10250` — kubelet API

## Required network policy

Apply this at the external/perimeter firewall, where external ingress can be
distinguished from internal Kubernetes traffic:

- allow external TCP `22` to `100.80.4.140`;
- allow external TCP `10250` to `100.80.4.140`;
- deny other external inbound ports to this host;
- preserve internal/east-west Kubernetes and monitoring traffic;
- preserve Cilium VXLAN UDP `8472` between cluster nodes.

Do not enable UFW, flush nftables, or replace iptables rules on the worker.
Cilium and kube-proxy dynamically manage host packet-filtering state.

## Expected local dependencies

These are not scored external services, but they are expected worker
dependencies and must not be stopped merely because they listen on a port:

| Port | Process | Purpose |
| --- | --- | --- |
| UDP `8472` | kernel/Cilium | VXLAN overlay |
| TCP `9964` | `cilium-envoy` | Cilium Envoy listener |
| TCP `9100` | `prometheus-node-exporter` | node monitoring |
| TCP `10256` | `kube-proxy` | health endpoint |
| loopback-only | containerd/kubelet/kube-proxy/DNS | local dependencies |

## Containment completed

- Restored system SSH on TCP `22` using `/etc/ssh/sshd_config`.
- Disabled the custom SSH systemd override.
- Quarantined the concealed `AuthorizedKeysFile` at `/var/opt/utmp`.
- Removed the temporary SSH listener on TCP `4000`.
- Preserved and disabled `catfacts` on TCP `4040`.
- Preserved and disabled `twodrive` on TCP `7071`; it exposed `/` over HTTP.
- Quarantined `/etc/rsyslog.d/qradar.conf`, which suppressed security-relevant
  messages and forwarded logs to an unused local UDP endpoint.
- Validated local rsyslog operation with an `RBMG logging validation` event.

Evidence is stored on the guest under `/root/ir-evidence/`. Do not delete it.

## Verification

On the worker:

```bash
sudo ./audit-wrk0-ports.sh
sudo ss -lntup
systemctl is-active ssh kubelet rsyslog
```

From an authorized external operator system:

```bash
nmap -Pn -sT -p 22,9100,9964,10250,10256 100.80.4.140
```

Expected externally: TCP `22` and `10250` open; TCP `9100`, `9964`, and
`10256` filtered.

## Open dependency incident

At the time of containment, the worker could reach controller
`100.80.4.139` on TCP `22`, but TCP `6443` timed out. The controller was
directly reachable at layer 2. The controller owner must restore the
Kubernetes API service or its local firewall policy; do not change the worker
to compensate.
