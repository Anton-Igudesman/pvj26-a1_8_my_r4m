# Skill: Running Monitors and Automated Response

**Purpose:** Set up continuous monitoring of our infrastructure and automated
response to new devices during the PvJ match.

---

## Start full defensive monitoring

```
km11> playbook defend
```

This starts two long-running cartridges:
- **`scan`** — continuous network discovery
- **`monitor`** — periodic integrity checks on every known device

## Network discovery (`scan` cartridge)

### How it works

The scan cartridge runs in the background and:
1. Pings all IPs in configured `ranges` (ICMP + TCP fallback)
2. TCP-probes default ports: `22, 53, 80, 443, 25, 110, 143, 3389, 445, 139, 3306, 5432, 8080`
3. Guesses OS based on open ports (Linux vs Windows)
4. Updates device state in the operation graph
5. Fires `[hooks]` cartridges on first discovery of a new device

### Start/stop manually

```
km11> load scan
km11> run scan           # start background scanning
km11> stop scan          # stop scanning
```

### Watch discovery in real-time

```
km11> watch 3
```

Live-refreshing device table every 3 seconds. Shows IP, OS, state,
hardened status, owner, and discovered services. Press Ctrl-C to stop.

## Integrity monitoring (`monitor` cartridge)

### What it checks

The monitor cartridge SSHes into each known Linux device and runs periodic
probes. It compares snapshots to detect drift:

| Probe | What it detects | Severity |
|-------|-----------------|----------|
| `listeners` | New listening ports (unexpected services) | high |
| `established` | Outbound connections to unexpected hosts | high |
| `authkeys` | Changes to `/root/.ssh/authorized_keys` | high |
| `cron` | New crontab entries or cron.d files | high |
| `preload` | Appearance/changes to `/etc/ld.so.preload` | critical |
| `modules` | Unbacked kernel modules (not on disk) | critical |

### Alert levels

- **critical** — Immediate attention: `preload` hijacking, unbacked modules
  (rootkit indicators)
- **high** — Likely compromise: new listeners, changed auth keys, new
  persistence (cron)
- **medium** — Suspicious: new outbound connections
- **low** — Informational: minor configuration drift

### Start/stop monitoring

```
km11> load monitor
km11> run monitor         # start background monitoring
km11> stop monitor        # stop monitoring
```

### Respond to alerts

When monitor raises an alert:

```bash
# 1. Check the alert in console output
# WARNING monitor: [critical] preload changed on 10.0.0.5

# 2. Collect fresh evidence
km11> run triage target=10.0.0.5

# 3. Re-harden the box
km11> run linuxharden target=10.0.0.5

# 4. Verify scored services survived
km11> run linuxharden target=10.0.0.5 verify=True
```

## Automated response to new devices

### How auto-response works

When `scan` discovers a new device, it checks the `[hooks]` section in
`kuangmark11.conf`:

```ini
[hooks]
linux = linuxharden     # auto-harden Linux boxes
windows =               # leave empty or set to windowsharden
```

The hook fires the specified cartridge with the new device as target.
For Linux boxes with `linux = linuxharden`, the full lockdown sequence
runs automatically on first discovery, using the default credentials from
`[access] initial_user` / `initial_password`.

### Setting up auto-response

1. Set default credentials (so auto-hardening can SSH in):

```
km11> creds default root CompetitionPW
```

Or in `kuangmark11.conf`:

```ini
[access]
initial_user = root
initial_password = CompetitionPW

[hooks]
linux = linuxharden
```

2. Start discovery:

```
km11> playbook discover
```

3. Every new Linux device triggers `linuxharden` automatically using the
   default credentials. No per-device setup needed.

### Using `first_contact` for richer auto-response

The `first_contact` playbook runs three cartridges per target:

```
km11> playbook first_contact 10.0.0.5
```

1. `triage` — read-only evidence collection
2. `linuxharden` — full lockdown
3. `deception` — deploy canary tokens

To auto-run `first_contact` on discovery, set the hook to trigger the
playbook (or run it manually for each new device).

### Monitoring for device state changes

```
km11> status
```

Shows all cartridges, running status, and operation summary (device count,
service count, vulnerability count).

## Deception layer

Canary tokens deployed by the `deception` cartridge alert you when opponents
interact with our machines:

```
km11> run deception target=10.0.0.5
```

Token types:
- **file** — honey files in common locations
- **creds** — fake credentials that log access
- **dns** — DNS-based tokens (trigger on lookup)
- **http** — HTTP-based tokens (trigger on request)

The deception cartridge deploys tokens and runs a lightweight receiver to
catch triggers. It is **detection only** — no active response.

## Generating reports

Capture the current state for the team:

```
km11> report md km11-report.md
km11> report html km11-report.html
```

Reports include: device inventory, service status, vulnerability summary,
hardening status, run log, and analyst ownership.

## State persistence

```
km11> save                        # auto-save path (kuangmark11.state.json)
km11> save /path/to/backup.json  # explicit path
km11> load-state backup.json     # restore
```

State auto-saves on changes (debounced). Share the state file with teammates
to synchronize the operation graph.

## Verification checklist

- [ ] `scan` is running (`status` shows it as RUNNING)
- [ ] `monitor` is running (`status` shows it as RUNNING)
- [ ] `[hooks] linux = linuxharden` is set in config
- [ ] `watch` shows discovered devices updating
- [ ] Monitor alerts appear for known test scenarios
- [ ] State is saving to `kuangmark11.state.json`
