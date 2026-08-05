# Linux First-Hour Runbook

This runbook is for the Red Ball Market Global Pros vs Joes engagement. It is
ordered to preserve scored services, Gold Team access, evidence, and rollback.

## Governing rules

- Wait for Gold Team to announce access and the active phase.
- Operate only on the assigned team subnet and hosts.
- Blue Team actions are defensive during Phase 1.
- Do not use source-IP or netblock blocking to exclude Red Team.
- Do not break Scorebot, DNS, ICMP, service ports, or required accounts.
- Record significant firewall and service changes.
- Prefer narrow, reversible changes over broad lockdowns.

## Do not run these blindly

Several repository scripts are intentionally aggressive and are not suitable as
an automatic first action:

- `Linux/lockdown_and_evict.sh` kills other SSH sessions, clears every
  `authorized_keys` file, and installs one hard-coded key.
- `Linux/rotate_passwords.sh` changes many credentials and removes history.
- `Linux/hardening-script.sh` makes broad system changes.
- `Linux/setup_scripts/lockdown.sh` rewrites SSH configuration and keys.
- `Linux/setup_scripts/resilient-access.sh` installs an alternate SSH daemon,
  immutable files, and self-healing persistence.

Those actions can remove Gold/Scorebot access, interrupt scored services, erase
useful evidence, or create new unauthorized listeners. Use individual reviewed
steps only after service and access dependencies are known.

## Before guest access arrives

- [ ] Confirm the Joe Captain, Linux lead, Gold contact, and note keeper.
- [ ] Obtain the assigned subnet and scored-service list.
- [ ] Obtain the list of required Gold, Scorebot, business, and service accounts.
- [ ] Confirm whether password authentication and ICMP are required.
- [ ] Confirm whether host firewalls and new software are approved.
- [ ] Prepare a shared host/service/change tracker.
- [ ] Confirm ownership of every proposed team SSH key.

## Stage 1: claim and inventory one host

Work on one assigned host at a time. Keep the Proxmox console available as an
out-of-band recovery path.

Record before changing anything:

```bash
date -Is
hostnamectl
cat /etc/os-release
uname -a
ip -brief address
ip route
cat /etc/resolv.conf
uptime
who
w
```

Record services and connections:

```bash
sudo ss -lntup
sudo ss -tnp
systemctl --failed --no-pager
systemctl list-units --type=service --state=running --no-pager
ps -eo user,pid,ppid,lstart,cmd --sort=lstart
```

Record storage and containers:

```bash
df -hT
findmnt
sudo docker ps --no-trunc 2>/dev/null
sudo podman ps --no-trunc 2>/dev/null
```

Enter the host, IP, OS, scored service, port, process, owner, and current health
in the shared tracker. Do not patch or reboot merely because packages are old.

## Stage 2: establish current service health

Before SSH or firewall changes:

- Identify which service Scorebot checks.
- Test it locally and from an authorized team system.
- Record the exact command and expected result.
- Identify its systemd unit, executable, configuration, logs, database, and DNS
  dependencies.
- Record the current configuration checksum.
- Confirm a rollback method.

Example read-only checks:

```bash
systemctl status SERVICE --no-pager
journalctl -u SERVICE --since '-30 min' --no-pager
sudo ss -lntup
curl --fail --show-error --max-time 5 http://127.0.0.1:PORT/HEALTH_PATH
```

Replace placeholders only after identifying the actual service. Do not probe
unassigned hosts.

## Stage 3: inventory SSH before removing anything

### 3.1 Record users and privilege

```bash
getent passwd
awk -F: '$3 == 0 {print}' /etc/passwd
sudo getent group sudo
sudo getent group wheel
sudo grep -RnsE 'NOPASSWD|ALL[[:space:]]*=.*ALL' \
  /etc/sudoers /etc/sudoers.d 2>/dev/null
sudo visudo -c
```

Any non-root UID 0 account is high priority, but identify dependencies before
locking it.

### 3.2 Find every key source

```bash
sudo find /root /home -type f \
  \( -name authorized_keys -o -name authorized_keys2 \) -print

sudo grep -RnsE \
  'AuthorizedKeysFile|AuthorizedKeysCommand|AuthorizedPrincipalsFile|TrustedUserCAKeys|ForceCommand|PermitUserEnvironment|Match' \
  /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null

sudo sshd -T | grep -Ei \
  'authorizedkeys|authorizedprincipals|trusteduserca|permitrootlogin|passwordauthentication|pubkeyauthentication|allowusers|allowgroups'
```

OpenSSH can load keys from custom files, helper commands, certificate
authorities, and `Match` blocks. Checking only `/root/.ssh/authorized_keys` is
not sufficient.

### 3.3 Fingerprint keys without copying private material

For each discovered file:

```bash
sudo ssh-keygen -lf /path/to/authorized_keys
sudo stat -c '%A %U:%G %y %n' /path/to/authorized_keys
```

Record:

| Account | Key fingerprint | Comment | Approved owner | Required by Gold/Scorebot | Decision |
| --- | --- | --- | --- | --- | --- |

Do not classify a key solely by its comment; comments can be forged.

## Stage 4: safely take ownership of SSH

Only begin after the approved-key list and required accounts are known.

1. Keep the Proxmox console open.
2. Keep the current SSH session open.
3. Back up the relevant SSH files with permissions and timestamps intact.
4. Add the approved team key without removing existing keys.
5. Validate SSH syntax with `sudo sshd -t`.
6. Open a second terminal and prove a new team-key login works.
7. Identify and remove unauthorized keys one entry at a time.
8. Test another new login after cleanup.
9. Review active sessions; removing a key does not terminate an existing login.
10. Preserve evidence and log every removed fingerprint.

Example backup after choosing an approved evidence location:

```bash
stamp=$(date -u +%Y%m%dT%H%M%SZ)
sudo install -d -m 700 "/root/pvj-backup-$stamp"
sudo cp -a /etc/ssh "/root/pvj-backup-$stamp/"
sudo cp -a /root/.ssh "/root/pvj-backup-$stamp/root-ssh" 2>/dev/null || true
```

Do not close the original session until the new login is proven. Do not restart
SSH when a reload is sufficient. Do not rotate SSH host keys or disable password
authentication until Scorebot, Gold, and business access requirements are known.

## Stage 5: review active access

```bash
who -u
w
loginctl list-sessions 2>/dev/null
sudo ss -tnp | grep -E ':(22|2222)[[:space:]]'
sudo journalctl -u ssh --since '-2 hours' --no-pager 2>/dev/null
sudo journalctl -u sshd --since '-2 hours' --no-pager 2>/dev/null
sudo last -ai | head -100
sudo lastb -ai | head -100
```

Correlate users, source addresses, TTYs, processes, and authentication method.
Terminate only sessions determined to be unauthorized. Preserve the current
operator session and required organizer/service sessions.

## Stage 6: hunt common persistence

Review, do not immediately delete:

```bash
sudo find /etc/cron.d /etc/cron.daily /etc/cron.hourly /var/spool/cron \
  -type f -maxdepth 2 -ls 2>/dev/null
sudo systemctl list-timers --all --no-pager
sudo systemctl list-unit-files --state=enabled --no-pager
sudo find /etc/systemd /usr/lib/systemd /lib/systemd -type f -mtime -14 -ls 2>/dev/null
sudo find /tmp /var/tmp /dev/shm -xdev -type f -ls 2>/dev/null
sudo cat /etc/ld.so.preload 2>/dev/null
sudo find / -xdev -type f -perm /6000 -ls 2>/dev/null
sudo find /var/www -type f -mtime -14 -ls 2>/dev/null
```

Also review shell startup files, PAM, sudoers, unexpected listeners, deleted
open files, and processes whose executable path no longer exists.

## Stage 7: make narrow changes

For every proposed change, document:

- evidence and purpose;
- scored service at risk;
- exact files/commands;
- backup and rollback;
- approver;
- before/after health test;
- result and timestamp.

Never combine key cleanup, password rotation, firewall replacement, package
upgrades, and service restart into one unreviewable action.

## Stage 8: repeat and monitor

After stabilizing the first host:

- assign an owner to each remaining Linux guest;
- repeat the same inventory and access process;
- compare keys, accounts, processes, ports, persistence, and hashes across hosts;
- establish lightweight service and authentication monitoring;
- re-check removed persistence because Red Team may restore it;
- keep the service tracker and incident timeline current.

## Stop conditions

Pause and escalate to the captain or Gold Team when:

- a key/account may belong to Gold or Scorebot;
- the only management path is at risk;
- the proposed action could interrupt a scored service;
- the asset is outside the assigned range;
- a firewall change would block by source IP/netblock;
- a script installs a new listener, persistence mechanism, or external service;
- the current phase or authorization is unclear.
