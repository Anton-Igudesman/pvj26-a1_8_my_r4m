
---

# Linux Incident Response & Security Audit Suite

A lightweight, dependency-minimal toolkit designed for system state inspection, permission auditing and safe remediation, and continuous local network monitoring.

---

## 🛠 Tools Included

| Script Name | Target Domain | Key Functionality |
| --- | --- | --- |
| **`system_audit.sh`**<br> | System & Process Audit | Rapid triage of open ports, system services, cron jobs, startup configurations, and active user multiplexer sessions (tmux/screen).
| **`panoptes_perm_hardening.sh`**<br> | Permission Hardening & Drift Detection | Audits or fixes system identity files, SSH permissions, world-writable files, missing sticky bits, and SUID/SGID binaries.
| **`network_sweep.sh`**<br> | Subnet Drift Monitoring | Continuous background ARP/ping sweep tool that alerts on new or dropped hosts with anti-tamper caching.

---

## 📋 Prerequisites

Most tools run on standard POSIX shell tools (`awk`, `grep`, `find`, `stat`), but the following packages improve performance and output detail:

* **Optional / Recommended:** `fping` (for accelerated subnet sweeps), `ss` or `net-tools` (for socket auditing), `tmux` / `screen` (for multiplexer checks).


* **System Requirements:** Root/SUDO privileges are required for `panoptes_perm_hardening.sh` and recommended for `system_audit.sh` to view process owners and system sockets.



---

## 🚀 Quickstart & Usage Guide

Ensure scripts are executable before running:

```bash
chmod +x system_audit.sh panoptes_perm_hardening.sh network_sweep.sh

```

---

### 1. `system_audit.sh` — System Audit & Inspection

Run a quick point-in-time check on running services, user sessions, and persistent jobs.

```bash
sudo ./system_audit.sh

```

#### What It Inspects:

* **Network Sockets:** Listens on TCP/UDP open ports using `ss` or `netstat`.


* **Process Owner Top-20:** Displays high-memory processes along with user ownership.


* **Cron Infrastructure:** Dumps current user crontab as well as system-wide `/etc/cron.*` directories.


* **Boot Persistence:** Checks enabled systemd units (`systemctl list-unit-files`).


* **Multiplexer Sockets:** Scans for active/detached `tmux` or `screen` sessions and checks `/run` and `/tmp` directories for hidden sockets.



---

### 2. `panoptes_perm_audit.sh` — Permission Auditor & Hardener

Audits system files for permission drift and corrects improperly scoped files. Logs all actions to `/var/log/panoptes_perm_audit/` and opens an interactive review pager automatically.

#### Execution Modes:

```bash
# Default mode: Inspect state without altering files
sudo ./panoptes_perm_hardening.sh audit

# Safe Fix Mode: Corrects identity and SSH permissions to safe baselines
sudo ./panoptes_perm_hardening.sh fix-safe

# Review Mode: Generates a log highlighting high-risk anomalies
sudo ./panoptes_perm_hardening.sh review

```

#### Audit Coverage:

* **Identity Files:** Enforces permissions on `/etc/passwd` (`0644`), `/etc/shadow` (`0640`/`0600`), `/etc/sudoers` (`0440`), `/etc/ssh/sshd_config` (`0600`), and `krb5.keytab`.


* **SSH Key Hygiene:** Recursively scans `/root/.ssh` and `/home/*/.ssh` to restrict private keys (`0600`), `authorized_keys` (`0600`), and directories (`0700`).


* **Anomalies:** Flags world-writable files outside `/tmp`, unstickied world-writable directories, and catalogs all active SUID/SGID binaries.



---

### 3. `network_sweep.sh` — Continuous Subnet Monitor

A persistent monitor that sweeps a target subnet at set intervals and prints real-time alerts whenever a host joins or leaves the network.

#### Configuration:

Open `network_sweep.sh` and set your preferred subnet and sleep timer:

```bash
SUBNET="192.168.1.0/24"   # Target network
WAIT_TIME=180            # Interval in seconds between sweeps

```

#### Execution:

```bash
sudo ./network_sweep.sh

```

#### Key Defensive Features:

* **Anti-Tamper Cache Locks:** Uses `chattr +i` and restrictive `chmod` modes to lock cache files between sweeps, preventing local processes or unprivileged users from manipulating baseline records.


* **Graceful Exit:** Intercepts `SIGINT`/`SIGTERM` traps to cleanly unlock and clear temporary state files upon termination.


* **Fallback Scanning:** Uses `fping` for fast sweeps if installed; otherwise falls back to an asynchronous standard `ping` sweep loop.



---

## 🔒 Security Considerations

1. **Log Location:** `panoptes_perm_hardening.sh` stores audit logs under `/var/log/panoptes_perm_audit/`. Ensure this directory is protected in high-security environments.


2. **Immutable Flags:** If `network_sweep.sh` is terminated abruptly (e.g., `kill -9`), cache files in `/tmp` may retain their immutable (`+i`) attributes. Run `chattr -i /tmp/.sys_cache_*` if manual cleanup is needed.