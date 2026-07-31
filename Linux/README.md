
# Linux Incident Response & Security Audit Suite

A lightweight, dependency-minimal toolkit designed for system state inspection, permission auditing and safe remediation, and continuous local network monitoring.

---

## 🛠 Tools Included

| Script Name | Target Domain | Key Functionality |
| --- | --- | --- |
| **`host-inventory.sh`**<br> | Host Inventory | Read-only Nmap discovery with timestamped TSV/Markdown evidence and optional targeted TCP-port checks.
| **`rotate_passwords`** | Batch rotate passwords | Mass Password Rotation & History Scrubbing |
| **`lockdown_and_evict`** | iptables and terminate ssh | Extracts current SSH client IP, locks down iptables rules, and forcefully terminates all other active SSH worker processes while preserving your session. |
| **`system_audit.sh`** | System & Process Audit | Rapid triage of open ports, system services, cron jobs, startup configurations, and active user multiplexer sessions (tmux/screen). |
| **`panoptes_perm_audit.sh`** | Permission Hardening & Drift Detection | Audits or fixes system identity files, SSH permissions, world-writable files, missing sticky bits, and SUID/SGID binaries. |
| **`network_sweep.sh`** | Subnet Drift Monitoring | Continuous background ARP/ping sweep tool that alerts on new or dropped hosts with anti-tamper caching. |

---

## 📋 Prerequisites

Most tools run on standard POSIX shell tools (`awk`, `grep`, `find`, `stat`), but the following packages improve performance and output detail:

* **Optional / Recommended:** `fping` (for accelerated subnet sweeps), `nmap` (for host inventory), `ss` or `net-tools` (for socket auditing), `tmux` / `screen` (for multiplexer checks).

* **System Requirements:** Root/SUDO privileges are required for `panoptes_perm_audit.sh` and recommended for `system_audit.sh` to view process owners and system sockets.

---

## 🚀 Quickstart & Usage Guide

Ensure scripts are executable before running:

```bash
chmod +x system_audit.sh panoptes_perm_audit.sh network_sweep.sh host-inventory.sh

```

---

### 1. `host-inventory.sh` — Nmap Host Inventory

Run a read-only, one-time inventory against the specific team subnet.

```bash
./host-inventory.sh 192.168.1.0/24
```

Add a TCP-port probe when needed:

```bash
./host-inventory.sh 192.168.1.0/24 --ports 22,53,80,443,3306,5432
```

Each run creates a timestamped directory under `./host-inventory/` containing `inventory.tsv`, `inventory.md`, and raw Nmap output.
---

### 2. `system_audit.sh` — System Audit & Inspection

Run a quick point-in-time check on running services, user sessions, and persistent jobs.

```bash
sudo ./system_audit.sh

```

#### What It Inspects

* **Network Sockets:** Listens on TCP/UDP open ports using `ss` or `netstat`.

* **Process Owner Top-20:** Displays high-memory processes along with user ownership.

* **Cron Infrastructure:** Dumps current user crontab as well as system-wide `/etc/cron.*` directories.

* **Boot Persistence:** Checks enabled systemd units (`systemctl list-unit-files`).

* **Multiplexer Sockets:** Scans for active/detached `tmux` or `screen` sessions and checks `/run` and `/tmp` directories for hidden sockets.

---

### 3. `panoptes_perm_audit.sh` — Permission Auditor & Hardener

Audits system files for permission drift and corrects improperly scoped files. Logs all actions to `/var/log/panoptes_perm_audit/` and opens an interactive review pager automatically.

#### Execution Modes

```bash
# Default mode: Inspect state without altering files
sudo ./panoptes_perm_audit.sh audit

# Safe Fix Mode: Corrects identity and SSH permissions to safe baselines
sudo ./panoptes_perm_audit.sh fix-safe

# Review Mode: Generates a log highlighting high-risk anomalies
sudo ./panoptes_perm_audit.sh review

```

#### Audit Coverage

* **Identity Files:** Enforces permissions on `/etc/passwd` (`0644`), `/etc/shadow` (`0640`/`0600`), `/etc/sudoers` (`0440`), `/etc/ssh/sshd_config` (`0600`), and `krb5.keytab`.

* **SSH Key Hygiene:** Recursively scans `/root/.ssh` and `/home/*/.ssh` to restrict private keys (`0600`), `authorized_keys` (`0600`), and directories (`0700`).

* **Anomalies:** Flags world-writable files outside `/tmp`, unstickied world-writable directories, and catalogs all active SUID/SGID binaries.

---

### 4. `network_sweep.sh` — Continuous Subnet Monitor

A persistent monitor that sweeps a target subnet at set intervals and prints real-time alerts whenever a host joins or leaves the network.

#### Configuration

Open `network_sweep.sh` and set your preferred subnet and sleep timer:

```bash
SUBNET="192.168.1.0/24"   # Target network
WAIT_TIME=180            # Interval in seconds between sweeps
```

#### Execution

```bash
sudo ./network_sweep.sh
```

#### Key Defensive Features

* **Anti-Tamper Cache Locks:** Uses `chattr +i` and restrictive `chmod` modes to lock cache files between sweeps, preventing local processes or unprivileged users from manipulating baseline records.

* **Graceful Exit:** Intercepts `SIGINT`/`SIGTERM` traps to cleanly unlock and clear temporary state files upon termination.

* **Fallback Scanning:** Uses `fping` for fast sweeps if installed; otherwise falls back to an asynchronous standard `ping` sweep loop.

---

### 🛡️ lockdown_and_evict.sh

Purpose: Emergency Network Containment & Session Eviction

When to Use: Execute immediately upon suspecting unauthorized interactive access or during live-fire incident response.

Description: Extracts current SSH client IP ($SSH_CLIENT), locks down iptables rules to allow only that specific IP on Port 22 (SSH), and forcefully terminates (kill -9) all other active SSH worker processes while preserving your session.

#### Run

```Bash
sudo bash lockdown_and_evict.sh
```

#### Environment

**Interpreter:** Bash (#!/usr/bin/env bash)

**Prerequisites:** Must be executed with root privileges from an active SSH session.

---

### 🔑 rotate_passwords.sh

**Purpose:** Batch Credential Overwrite & Forensic Cleanup

**When to Use:** Execute to instantly invalidate compromised passwords across root and all user accounts while leaving no traces behind.

#### Description

 Iterates through root and human accounts (UID >= 1000), generates 20-character random passwords via /dev/urandom, applies them in bulk using chpasswd, and prints a Base64-encoded output payload. Once copied, pressing [ENTER] purges shell history files (.bash_history, .zsh_history) and wipes the terminal scrollback buffer.

#### Exec

```Bash
sudo sh rotate_passwords.sh
```

#### Environment Specs

**Interpreter:** POSIX Shell (#!/bin/sh) — Universal compatibility across bash, dash, zsh, and busybox (ash).

**Prerequisites:** Must be executed with root privileges.

---

## 🔒 Security Considerations

1. **Log Location:** `panoptes_perm_audit.sh` stores audit logs under `/var/log/panoptes_perm_audit/`. Ensure this directory is protected in high-security environments.

<<<<<<< HEAD
=======

>>>>>>> 49ac9f2 (add nmap script for initial discovery)
2. **Immutable Flags:** If `network_sweep.sh` is terminated abruptly (e.g., `kill -9`), cache files in `/tmp` may retain their immutable (`+i`) attributes. Run `chattr -i /tmp/.sys_cache_*` if manual cleanup is needed.
