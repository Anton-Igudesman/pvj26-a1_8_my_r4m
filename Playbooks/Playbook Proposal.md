# Playbook

## Phase 1: The First 10 Minutes (Panic & Hardening)

_Goal: Sever persistence channels, lock down local authorization, and establish baseline network visibility. High speed, high priority._

### 🖥️ Windows Team Action Plan

**1.1. Active Directory & Administrative Access:**Min 0-3.

- **Rotate krbtgt:** Execute the `Krbtgt-DoubleTap.ps1` script twice (with a Default of 10 mins between executions) to invalidate old Golden Tickets.

- **Rotate Administrator Passwords:** Instantly change passwords for Domain Admins, local administrators, and service accounts using complex, long strings.

- **Rotate Administrator Keys:** Clear and regenerate LAPS (Local Administrator Password Solution) passwords if deployed.

**2.2. User & Access Audit:**Min 3-6.

- **Check Admin Privileges:** Dump members of `Domain Admins`, `Enterprise Admins`, and local `Administrators` groups. Strip out unknown or unauthorized accounts.

- **General User Audit:** Disable inactive or newly created accounts. Review custom roles and groups to ensure permissions haven't been stealthily elevated.

**3.3. Access Channels & GPO Policies:**Min 6-8.

- **Sanitize OpenSSH:** Uninstall OpenSSH completely. If it is _strictly_ necessary for operations, completely wipe old configuration keys, reinstall.
  Risky but we could explicitly restrict it to key-based Auth with specific users.

- **Audit GPOs:** Run automated GPO analysis scripts (like those found in Blue Team GitHub repositories) to look for newly injected malicious GPOs or scheduled tasks.

**4.4. Active Directory Network Infrastructure:**Min 8-10.

- **AD DNS & Bind Zones:** Check DNS Forwarders and zone files for unauthorized zone transfers, rogue records, or external Command and Control (C2) callback redirection.

### 🐧 Linux Team Action Plan

**1.1. Access Eviction & Credential Rotation:**Min 0-3.

- **Nuke SSH Keys:** Instantly clear out `/root/.ssh/authorized_keys` and `/home/*/.ssh/authorized_keys` to disconnect existing persistence. Add back _only_ known, trusted administrative public keys.

- Disconnect active `ssh` session minus your own

```bash
# Get current TTY device name 
CURRENT_TTY=$(tty | cut -d/ -f3-4) 

# Forcefully terminate processes associated with all other pseudo-terminals 
for tty in $(who | awk '{print $2}' | grep -v "^$CURRENT_TTY$"); do 
    pkill -9 -t "$tty" 
done
```

- **Rotate Passwords:** Force a mass password rotation across `root` and all system users.
- `rotate_passwords.sh` will rotate keys and print a Base64 encoding for copying then wipe entries in history.

Decrypt Base64

```bash
base64 -d payload.b64
```

**2.2. Host Privilege & Integrity Audit:**Min 3-6.

- **Check Sudoers:** Inspect `/etc/sudoers` and `/etc/sudoers.d/*`. Look for dangerous wildcards like `ALL=(ALL) NOPASSWD: ALL`.

- **Run Rootkit Scans:** Fire off automated scans like `chkrootkit` and `rkhunter` immediately to look for kernel-level hooks or common backdoor binaries.

**3.3. Network Exposure & Process Triage:**Min 6-10.

- **What's Listening & Why:** Run `ss -tulpn` or `netstat -tulpn` to discover every listening port.

- **Audit Processes:** Tie those ports to active processes using `ps auxf`. Kill any unexplained processes or binaries running out of temporary folders like `/tmp`, `/dev/shm`, or `/var/tmp`.

### 🛡️ Firewall Team Action Plan

**1.1. Appliance Hardening:**Min 0-2.

- Change the primary management password immediately.

- Enforce console/SSH authentication requirements and explicitly keep your active administration console logged in to prevent session lockouts.

**2.2. Rule Triage:**Min 2-5.

- Audit all inbound and outbound rules.

- Implement an immediate "Deny All" policy for non-essential ports, leaving only explicit business-critical lanes open.

**3.3. Network Reconnaissance Support:**Min 5-10.

- Initiate a quick internal network ping/port sweep (using tools like `fping` or the custom script logic we built earlier) to index all live hosts on the internal subnets.

## Phase 2: Post-10 Minutes (Deep Hardening & Monitoring)

_Goal: Hunt down subtle web threats, secure critical data assets, and construct tight logging infrastructure._

### 🌐 Vulnerability Management & App Hardening

- **Web App Triage:** Identify all running web applications. Check custom CMS instances or landing pages for default credentials.

- **ExploitDB Validation:** Run version scans against public web applications and cross-reference versions with ExploitDB to patch known Remote Code Execution (RCE) flaws immediately.

### 💾 Backup Strategy & Data Exfiltration Defense

- **Secure Golden Backups:** Locate known-good configurations and database backups.

- **SCP Isolation:** Securely compress (`tar.gz`) and transfer (`scp`) these backups out to a dedicated, offline or safe system completely isolated from the Red Team's access.

### 👁️ Host & Network Monitoring

**File Integrity:**
Deploy file integrity monitoring (like `Aide` or `Tripwire`) to watch for unexpected modifications to system files or web roots.

**Network Anomalies:**
    - Watch for constant, low-level ICMP traffic (potential ICMP tunneling/C2).
    - Monitor for abnormally large or rapid DNS requests. Drop these connections at the firewall layer to prevent DNS data exfiltration.

### 🔄 Traffic Redirection & Logging Architecture

- **Inline Transit Routing:** Alter network routing parameters to force targeted production services through a tightly monitored, centralized administrative "jump box" or proxy system before reaching the core firewall, creating a reliable choke point for centralized logging.

## Phase 3: The 1-Hour Mark (SIEM Deployment)

_Goal: Consolidate data into a single pane of glass._

If time permits after host stabilization, stand up a lightweight, quick-deployable SIEM architecture to ingest your host logs, firewall connections, and process events:

```TEXT
                  [ Win Event Log ] ──>
[ Linux Logs ] ──> [ Syslog / Beats ] ──> [ Centralized SIEM / Grafana ]
                  [ Firewall Syslog ] ──>
```

- **Quick Deploy Options:** Consider running an ELK (Elasticsearch, Logstash, Kibana) stack via `docker-compose`, or utilizing a lightweight open-source alternative like **Wazuh** or **Grafana Loki** for fast visualization.

## Phase 4: The 2-Hour Goal (Total Grip)

By the 2-hour mark, the scenario shifts from _reacting_ to _dictating_.

| **Tactical Position** | **Status Checklist**                                                                                                                                                    |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Visibility**        | 100% of rogue assets are indexed; all network traffic routes through monitored choke points.                                                                            |
| **Persistence**       | All legacy keys, rogue GPOs, and default backdoors are deleted.                                                                                                         |
| **Stability**         | Critical assets are backed up off-site, external entry vectors are aggressively firewalled, and the SIEM is successfully alerting on unauthorized behavioral anomalies. |
