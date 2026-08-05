#Hunting Tips

Swapping out compromised services and dealing with persistent SSH sessions that survive standard `kill` signals.

Unkillable SSH sessions usually mean: 
* Process is stuck in an Uninterruptible Sleep state (`D` state in `ps`)
* Rootkit/Kernel module is hiding/hooking process termination
* Automated persistence script 
    * systemd service
    * cron
    * watch loop

Here is a structured playbook to evict persistent SSH sessions and safely replace/reinstall system services.

---

## Part 1: Killing "Unkillable" SSH Sessions

If standard `kill -9` or `pkill` isn't dropping the SSH connection:

### 1. Cut the Socket / TCP Connection Directly

Instead of killing the process ID (`PID`), destroy the network socket connection. This bypasses user-space process protections and forces the kernel to drop the TCP connection.

#### Using `ss` (Built-in on almost all Linux distros)

```bash
# List active SSH connections with PIDs
ss -tpa | grep ssh

# Kill the specific TCP socket (replace with the remote IP/port)
sudo ss -K dst 192.168.1.100

```


#### Using `fuser`
```bash
# Kill whatever is holding the PTS terminal open
sudo fuser -k -9 /dev/pts/X

```

### 2. Identify and Stop Respawn Engines

If the session reappears instantly after killing it, an automated trigger is running. Check these primary persistence locations before killing the process again:

```bash
# 1. Active Cron Jobs
sudo crontab -l
sudo cat /etc/crontab /etc/cron.*/

# 2. Systemd Timer Services (often used as modern cron replacements)
sudo systemctl list-timers --all

# 3. Running loops in /tmp, /var/tmp, or /dev/shm
sudo ps aux | grep -E "bash|sh|python|perl|nc|socat"

```

---

## Part 2: Swapping Out & Reinstalling Services Cleanly

When replacing a potentially compromised service binary (e.g., `sshd`, `nginx`, `bind9`, `vsftpd`), you cannot simply run `apt reinstall` or copy a new binary while the rogue service is running—it might hold file locks or overwrite your binary via memory hooks.

### Step 1: Isolate the Host (If Possible)

Prevent external attackers from re-triggering persistence while you work:

```bash
# Temporarily drop all incoming traffic except your current session
sudo iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT  # Your management port
sudo iptables -P INPUT DROP

```

### Step 2: Stop and Mask the Compromised Systemd Service

Masking a service prevents both users and automated scripts from restarting it.

```bash
# Stop the service
sudo systemctl stop <service_name>

# Mask it so systemd refuses to start it under any condition
sudo systemctl mask <service_name>

```

### Step 3: Verify Binary Integrity

Check if package management binaries or the service binaries themselves have been tampered with:

```bash
# On Debian/Ubuntu (checks file hashes against official package manifests)
dpkg -V <package_name>

# Example output key:
# S = File size differs
# 5 = MD5 sum differs (BINARY MODIFIED!)
# M = Mode/permissions differ

```

### Step 4: Reinstall from Clean Repositories

If `dpkg -V` shows modified binaries:

1. **Purge the configuration and binaries completely:**
```bash
sudo apt purge <package_name>

```

2. **Remove any remaining leftover files manually in `/etc/<service>` or `/usr/sbin/<service>`.**
3. **Reinstall fresh from official mirrors:**
```bash
sudo apt update
sudo apt install --reinstall <package_name>

```


4. **Unmask and start the clean service:**
```bash
sudo systemctl unmask <service_name>
sudo systemctl start <service_name>

```

---

## Part 3: Neutralizing Common Persistence Vectors

While swapping services, audit these high-risk areas where persistence is commonly planted:

| Persistence Vector | Location to Audit | Cleanup Action |
| --- | --- | --- |
| **SSH Authorized Keys** | `~/.ssh/authorized_keys`, `/root/.ssh/authorized_keys` | Flush unneeded keys or replace with your known operator key. |
| **Shell Profiles** | `/etc/profile`, `/etc/bash.bashrc`, `~/.bashrc`, `~/.zshrc` | Look for hidden `curl`, `nc`, or reverse shell one-liners appended at the bottom. |
| **Systemd Units** | `/etc/systemd/system/`, `/lib/systemd/system/` | Look for newly created `.service` or `.timer` files. |
| **LD_PRELOAD Rootkits** | `/etc/ld.so.preload` | Check if this file exists and contains paths to shared object (`.so`) files. **If non-empty, back it up and clear it immediately.** |