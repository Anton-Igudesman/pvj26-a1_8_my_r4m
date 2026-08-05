# Ubuntu and IoT Defensive Troubleshooting Handbook

This handbook consolidates the commands and technical lessons used during the
BSides Las Vegas defensive CTF across the operator workstation, Proxmox,
Ubuntu Kubernetes workers, DNS, Jenkins/containerd, mail, web, and the BeanOps
IoT appliance. It is written so the same investigation patterns can be adapted
for authorized workplace incident response and Ubuntu-based IoT systems.

Secrets, passwords, private keys, session cookies, and challenge answers are
intentionally omitted. Addresses and names shown below are CTF examples.

## 1. How to use this guide

Every command is labeled by execution location:

- **LOCAL**: the analyst's Ubuntu workstation.
- **GUEST**: the Ubuntu server being investigated.
- **PROXMOX CONSOLE**: the browser-based VM console.
- **CONTROL PLANE**: a Kubernetes controller with appropriate RBAC.
- **IOT TARGET**: an authorized embedded/IoT device.

Use this order:

1. Preserve access and identify the required service.
2. Collect read-only state.
3. Preserve suspicious files and metadata.
4. Contain narrowly and reversibly.
5. Validate the required service from inside and outside the host.
6. Harden only after service health is understood.

Do not paste prompts such as `vibes@host:~$`; paste only the command after the
`$`. A silent return commonly means success, but only when the command normally
has no output. Always run an explicit verification command.

## 2. Command-line syntax fundamentals

### Pipes and redirection

```bash
command1 | command2
```

`|` sends standard output from `command1` into standard input of `command2`.
It is useful for filtering, but the exit status normally represents the last
command unless `set -o pipefail` is enabled.

```bash
command > file
command >> file
command 2>/dev/null
command | tee file
```

- `>` replaces a file with standard output.
- `>>` appends to a file.
- `2>/dev/null` hides standard error. Use it only when expected errors would
  otherwise obscure results; it can hide important failures.
- `tee file` displays output and saves it simultaneously.
- `sudo command > /root/file` does **not** elevate the shell redirection.
  Use `command | sudo tee /root/file` instead.

### Conditional execution

```bash
command1 && command2
command1 || command2
```

- `&&` runs the second command only if the first succeeds.
- `||` runs the second command only if the first fails.

Example:

```bash
sudo sshd -t && echo 'SSH configuration valid'
```

`sshd -t` emits nothing on success, so the `echo` makes success visible.

### Common regular-expression pieces

- `^` means start of line.
- `$` means end of line.
- `[...]` defines a character class.
- `[[:space:]]` matches whitespace portably.
- `*` means zero or more of the preceding expression.
- `+` means one or more in extended regular expressions.
- `|` means alternation when extended regex mode is enabled.
- `\.` matches a literal dot instead of “any character.”

Example:

```bash
grep -RniEv '^[[:space:]]*(#|$)' /etc/cron.d
```

- `-R`: recurse through directories.
- `-n`: show line numbers.
- `-i`: ignore case.
- `-E`: use extended regular expressions.
- `-v`: invert the match, showing non-comment and nonblank lines.

## 3. Access, VPN, and out-of-band recovery

### Start OpenVPN

**LOCAL**:

```bash
sudo openvpn --config /path/to/operator-profile.ovpn
```

- `sudo`: OpenVPN needs permission to create/configure the tunnel interface and
  routes. The first password prompt is the LOCAL workstation's sudo password.
- `--config FILE`: load the specified OpenVPN profile.
- Later username/password prompts belong to the VPN, not sudo.

Leave the terminal open unless OpenVPN is installed as a managed service.
Verify the process and route:

```bash
pgrep -af openvpn
ip route get 100.80.4.140
ip -brief address
```

- `pgrep -a`: display matching command lines.
- `-f`: match against the full command line.
- `ip route get ADDRESS`: ask the kernel which interface, gateway, and source
  address it would use without sending a packet.
- `ip -brief address`: compact interface/address summary.

### Test the VPN independently of a target host

```bash
ping -c 2 -W 1 10.20.30.1
```

- `-c 2`: send two packets.
- `-W 1`: wait one second for each reply.

A working VPN gateway plus failed target connections usually indicates an
internal routing/firewall/host issue rather than a dead VPN.

### Proxmox is an out-of-band recovery path

The browser console is not the same as SSH. It remains useful when guest
networking, firewall rules, PAM, or `sshd` are broken. Before changing SSH:

1. Keep the Proxmox console open.
2. Keep the current SSH session open.
3. Start a second SSH test session.
4. Do not close either recovery path until a new login succeeds.

The Proxmox “Not secure” indicator commonly reflects an internal/self-signed
certificate. Verify the address and certificate fingerprint through the event
or enterprise administrator rather than blindly trusting it.

### Determine which SSH port a session uses

**GUEST**:

```bash
echo "$SSH_CONNECTION"
echo "Connected to $(hostname) on server port ${SSH_CONNECTION##* }"
```

`SSH_CONNECTION` contains client IP, client port, server IP, and server port.
`${VARIABLE##* }` removes everything through the last space, leaving the server
port.

## 4. Establish a host and service baseline

### Identity and operating system

```bash
date -Is
hostname
hostname -f
hostnamectl
cat /etc/os-release
uname -a
uptime
who
w
id
```

- `date -Is`: ISO-8601 timestamp suitable for an incident timeline.
- `hostname -f`: fully qualified hostname, if resolution is configured.
- `uname -a`: kernel, architecture, and build information.
- `who` and `w`: interactive sessions; `w` adds activity and load.
- `id`: current UID, primary group, and supplementary groups.

### Interfaces, routes, and DNS

```bash
ip -brief address
ip route
ip route show default
ip route get 100.80.4.139
ip neigh show 100.80.4.139
cat /etc/resolv.conf
```

- `ip route show default`: identify the default gateway and interface.
- `ip neigh`: show ARP/neighbor-discovery state. `REACHABLE` proves local
  layer-2 reachability, not that an application port is open.

### Listening sockets and connections

```bash
sudo ss -lntup
sudo ss -H -tpn state established
```

For `ss`:

- `-l`: listening sockets.
- `-n`: numeric addresses/ports; avoids DNS delays and misleading names.
- `-t`: TCP.
- `-u`: UDP.
- `-p`: process information, requiring root for full visibility.
- `-H`: suppress the header for easier scripting.
- `state established`: restrict output to established TCP sessions.

Filter exact ports without accidentally matching a longer number:

```bash
sudo ss -lntp | grep -E ':(22|10250)[[:space:]]'
```

### Services and processes

```bash
systemctl --failed --no-pager
systemctl list-units --type=service --state=running --no-pager
ps -eo user,pid,ppid,lstart,etime,args --sort=lstart
```

- `--no-pager`: print directly instead of opening `less`.
- `ps -e`: every process.
- `-o`: custom columns.
- `lstart`: full start time.
- `etime`: elapsed runtime.
- `args`: complete command line.

## 5. Nmap and external validation

Only scan systems in the authorized scope.

### Targeted TCP service check

**LOCAL**:

```bash
nmap -Pn -n -sT -p 22,10250 100.80.4.140
```

- `-Pn`: skip host discovery and treat the target as online. Useful when ICMP
  is filtered, but it means “Host is up” is not independent proof.
- `-n`: disable reverse DNS lookups.
- `-sT`: use the operating system's full TCP `connect()` call. It works without
  raw-packet privileges but creates complete connections in logs.
- `-p`: scan only the specified ports.

Port states:

- `open`: an application completed the TCP handshake.
- `closed`: the target actively rejected the connection; host is reachable.
- `filtered`: no definitive reply, commonly because a firewall drops traffic.

### Fast multi-host outage triage

```bash
nmap -Pn -n -sT -p 22,53,443,6443,10250 \
  --max-retries 1 --host-timeout 10s \
  100.80.4.129 100.80.4.139 100.80.4.140 100.80.4.141
```

- `--max-retries 1`: reduce retransmissions for rapid triage.
- `--host-timeout 10s`: abandon each host after ten seconds.

Uniformly filtered ports across unrelated machines suggest a centralized
firewall/ACL path. Do not start reinstalling services on every endpoint.

### Service/version and script detection

```bash
sudo nmap -Pn -n -sT -sV -p 22,53,80,443,8006 \
  --script ssh-hostkey,http-title,ssl-cert,banner TARGETS
```

- `-sV`: probe application versions.
- `--script`: run selected Nmap Scripting Engine scripts.
- `ssh-hostkey`: obtain server public host-key fingerprints.
- `http-title`: retrieve the HTML title.
- `ssl-cert`: retrieve certificate subject, issuer, validity, and fingerprint.
- `banner`: collect basic service banners.

Identical SSH host keys can indicate cloned images, one multi-address host, or
an unsafe shared host key. Correlate routes, MAC addresses, certificates, and
asset inventory before deciding.

### Save output

```bash
nmap ... -oN scan.nmap
nmap ... -oG scan.gnmap
```

- `-oN`: human-readable normal output.
- `-oG`: grep-friendly output for simple parsing. Modern automation should
  prefer XML (`-oX`) when available.

## 6. SSH diagnosis and safe recovery

### Client-side verbose diagnostics

**LOCAL**:

```bash
ssh -vvv user@host
ssh -p 4001 user@host
```

- `-v`, `-vv`, `-vvv`: increasing diagnostic detail.
- `-p PORT`: connect to a nondefault server port.

Verbose logs distinguish negotiation failure, authentication rejection,
successful authentication followed by session closure, and routing failure.

### Validate server configuration

**GUEST/CONSOLE**:

```bash
sudo install -d -m 0755 -o root -g root /run/sshd
sudo /usr/sbin/sshd -t -f /etc/ssh/sshd_config
sudo /usr/sbin/sshd -T
```

- `install -d`: create a directory with explicit mode/ownership.
- `sshd -t`: syntax and key-file validation; no daemon is started.
- `-f FILE`: validate a particular configuration.
- `sshd -T`: print the fully resolved effective configuration.

Use a connection-specific evaluation when `Match` blocks may apply:

```bash
sudo sshd -T -C user=vibes,host=server,addr=10.15.0.62
```

- `-C`: supply connection attributes used to evaluate conditional rules.

### Inspect systemd's actual SSH command

```bash
SYSTEMD_PAGER=cat systemctl show ssh -p ExecStart --value
sudo systemctl cat ssh --no-pager
sudo systemctl show ssh -p DropInPaths
```

- `SYSTEMD_PAGER=cat`: prevent interactive pager behavior.
- `-p PROPERTY`: print one systemd property.
- `--value`: omit the property name.
- `systemctl cat`: combine the main unit and drop-ins in load order.

This detected a drop-in that replaced normal SSH startup with an alternate
configuration under `/etc/security/`.

### Find SSH authorization sources

```bash
sudo grep -RniE \
  'AuthorizedKeys(File|Command)|AuthorizedPrincipalsFile|TrustedUserCAKeys|ForceCommand|PermitUserEnvironment|Match|AllowUsers|DenyUsers' \
  /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null
```

Do not check only `~/.ssh/authorized_keys`. OpenSSH can load keys from custom
paths, helper commands, user certificate authorities, and `Match` blocks.

### Temporary diagnostic/recovery listener

When normal SSH was broken but console access remained, a separate daemon was
used temporarily:

```bash
sudo /usr/sbin/sshd -p 4001 -o UsePAM=no -o PidFile=/run/sshd-recovery.pid
```

- Absolute `/usr/sbin/sshd` is required because SSH re-exec requires an
  absolute executable path.
- `-p 4001`: listen on recovery port 4001.
- `-o KEY=VALUE`: set one command-line option.
- `UsePAM=no`: bypass PAM only for emergency diagnosis.
- `PidFile=...`: use a separate PID file so it does not conflict with the
  managed daemon.

This is not production hardening. PAM supplies account restrictions, sessions,
limits, and enterprise authentication. Remove the temporary listener once the
normal service is repaired:

```bash
sudo kill "$(cat /run/sshd-recovery.pid)"
```

Confirm the exact PID file first. Never use a broad `pkill sshd`, which can
terminate every management session.

### Server-side SSH debug logging

```bash
sudo /usr/sbin/sshd -ddd -p 4002 \
  -E /tmp/sshd-debug.log \
  -o PidFile=/run/sshd-debug.pid &
```

- `-ddd`: maximum debug level and foreground/single-connection mode.
- `-E FILE`: write logs to a file.
- `&`: run the debug daemon in the background of the current shell.

Then test from LOCAL and inspect:

```bash
ssh -p 4002 user@host
sudo tail -n 100 /tmp/sshd-debug.log
```

This isolated a post-authentication `pam_setcred()` failure. A successful
password check followed by immediate disconnect is different from a bad
password.

### PAM investigation

```bash
sudo grep -nEv '^[[:space:]]*(#|$)' /etc/pam.d/sshd
sudo grep -nEv '^[[:space:]]*(#|$)' /etc/pam.d/common-auth
sudo dpkg -V libpam-modules libpam-runtime openssh-server
su - username
```

- `dpkg -V`: verify installed package files against package metadata. No
  output means no mismatch covered by the package checksums; it is not a full
  forensic guarantee.
- A successful `su` but failed SSH PAM session narrows the problem to the SSH
  PAM path or sshd's interaction with PAM.

Do not jump immediately to `apt update`, mass upgrade, purge, or reinstall.
Those actions change extensive evidence and may restart critical services.

### Safe SSH hardening pattern

Create a small drop-in only after confirming the distro's `Include` order:

```bash
sudo tee /etc/ssh/sshd_config.d/00-site-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
AllowUsers approved-admin
EOF
```

Validate, reload, and test a second session:

```bash
sudo sshd -t
sudo sshd -T | grep -Ei 'permitrootlogin|permitemptypasswords|maxauthtries|x11forwarding|allowusers'
sudo systemctl reload ssh
```

Use `reload` instead of `restart` when possible. Do not disable password
authentication until approved key-based access is independently proven.

## 7. Users, privilege, and account containment

### Enumerate interactive users

```bash
getent passwd | awk -F: '$7 ~ /(bash|sh)$/ {print $1, $3, $6, $7}'
getent passwd 0
```

- `getent` uses the system name-service configuration, so it includes local and
  directory-backed identities.
- `awk -F:` treats colon as the field separator.
- `$7` is the login shell; `$3` UID; `$6` home directory.
- `getent passwd 0` finds every account resolving to UID 0.

### Review privileged groups and sudo rules

```bash
getent group sudo admin wheel docker lxd 2>/dev/null
sudo grep -RniEv '^[[:space:]]*(#|$)' /etc/sudoers /etc/sudoers.d
sudo visudo -c
```

Membership in `docker` or `lxd` can be effectively root-equivalent. Direct
`NOPASSWD` sudo rules remain effective even after removing a user from the
`sudo` group.

### Preserve account databases

```bash
sudo mkdir -p /root/ir-evidence/accounts
sudo cp -a /etc/passwd /etc/shadow /etc/group /etc/gshadow \
  /root/ir-evidence/accounts/
```

- `cp -a`: archive mode; preserve ownership, permissions, timestamps, links,
  and other metadata.

### Lock and expire accounts without deleting evidence

```bash
getent passwd |
awk -F: '$3 >= 1000 && $3 < 65534 && $1 != "approved-admin" {print $1}' |
while read -r user; do
  sudo usermod -L -e 1 "$user"
done
```

- `usermod -L`: lock the password hash.
- `-e 1`: set the account expiration date to a date in the past.
- The UID bounds avoid system accounts and `nobody` in typical Ubuntu layouts.

This was appropriate only because event leadership explicitly required all
other human accounts disabled. In production, validate owners, service
dependencies, break-glass accounts, and automation before applying it.

Verify:

```bash
sudo passwd -Sa
sudo passwd -Sa | awk '$2 != "L" {print}'
```

`passwd -S` status codes commonly include `P` for usable password and `L` for
locked.

### Restrict groups

```bash
sudo gpasswd -M approved-admin sudo
sudo gpasswd -d old-user lxd
```

- `gpasswd -M LIST GROUP`: replace the supplementary member list.
- `gpasswd -d USER GROUP`: remove one user.

Be cautious: replacing an entire group can remove required service operators.

## 8. SSH authorized keys and key recreation

### Discover all live key files

```bash
sudo find /root /home -xdev -type f \
  \( -name authorized_keys -o -name authorized_keys2 \) \
  -printf '%u:%g %m %p\n'
```

- `-xdev`: do not cross filesystem boundaries.
- `-type f`: regular files only.
- `\(...\)`: group filename alternatives.
- `-printf`: owner, group, numeric mode, and path.

### Fingerprint public keys

```bash
sudo ssh-keygen -lf /home/user/.ssh/authorized_keys
```

- `-l`: show fingerprint.
- `-f`: input filename.

Fingerprints are more reliable identifiers than comments, which anyone can
edit. Preserve the original file before filtering it.

### Install a clean authorization file safely

```bash
sudo awk '$NF == "approved-key-comment"' /home/user/.ssh/authorized_keys |
  sudo tee /tmp/authorized_keys.clean >/dev/null

sudo install -o user -g user -m 600 \
  /tmp/authorized_keys.clean /home/user/.ssh/authorized_keys
sudo chmod 700 /home/user/.ssh
```

- `$NF`: the final whitespace-separated field.
- `install -o -g -m`: copy while explicitly setting owner, group, and mode.

Filtering by comment is only safe after mapping that exact line to an approved
fingerprint. Prefer a controlled allowlist of complete public-key lines.

### Disable rather than erase other key files

```bash
sudo mv /root/.ssh/authorized_keys \
  /root/.ssh/authorized_keys.disabled-YYYYMMDD
```

Renaming preserves evidence and rollback. Confirm `AuthorizedKeysFile` does
not point to the renamed path or a different hidden path.

### Search for key recreation sources

```bash
sudo grep -RniE \
  'known-comment-one|known-comment-two|known-fingerprint-label' \
  /var/lib/cloud /etc /usr/local /opt /var/spool/cron 2>/dev/null |
  tee /home/user/ssh-key-recreation-search.txt
```

Cloud-init caches commonly appear both under:

```text
/var/lib/cloud/instances/INSTANCE/
/var/lib/cloud/instance/
```

The second path is normally a symlink to the first, not a second independent
source. Preserve and sanitize the actual instance cache. Do not edit binary
pickle data with `sed`, and do not run `cloud-init clean` during an incident.
The definitive fix belongs in upstream Terraform/Proxmox/cloud-init metadata.

## 9. Cron persistence

### Enumerate active cron content

```bash
sudo grep -RniEv '^[[:space:]]*(#|$)' \
  /etc/crontab /etc/cron.d /var/spool/cron/crontabs 2>/dev/null
```

Also inventory run-parts directories:

```bash
sudo find /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
  -maxdepth 1 -type f \
  -printf '%TY-%Tm-%Td %TH:%TM:%TS %u:%g %m %p\n' | sort
```

- `-maxdepth 1`: inspect only immediate files.
- `%T...`: modification timestamp.

Standard Ubuntu `e2scrub_all` jobs check ext filesystems and are not malicious
merely because they run as root.

### Preserve and remove a user beacon

```bash
sudo cp -a /var/spool/cron/crontabs/user \
  /root/ir-evidence/cron/user.crontab.before
crontab -l | sed '/known-beacon-pattern/d' | crontab -
```

- `crontab -l`: list current user's crontab.
- `sed '/PATTERN/d'`: delete matching lines from the stream.
- `crontab -`: install the new crontab from standard input.

Do not use this pattern until the exact malicious line is known. An empty root
crontab can exist as a file containing only comments; that is different from
“no crontab for root.”

## 10. Systemd persistence and lookalike binaries

### Inspect service state and startup definition

```bash
systemctl status suspicious.service --no-pager -l
SYSTEMD_PAGER=cat systemctl cat suspicious.service
systemctl is-active suspicious.service
systemctl is-enabled suspicious.service
```

- `-l`: do not ellipsize long lines.
- `is-active`: runtime state.
- `is-enabled`: boot/startup state. `static` means the unit lacks an install
  section and may still be started as a dependency.
- `masked`: systemd resolves the unit to `/dev/null` and refuses to start it.

### Find recent startup files

```bash
sudo find /etc/systemd/system /lib/systemd/system /etc/init.d /etc/profile.d \
  /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly \
  /etc/cron.monthly \
  -xdev -type f -newermt '2026-08-01' \
  -printf '%TY-%Tm-%Td %TH:%TM:%TS %u:%g %m %p\n' 2>/dev/null | sort
```

- `-newermt DATE`: modification time newer than the supplied date.
- Timestamps can be forged; use them as a lead, not proof.

### Identify non-package-owned enabled units

```bash
systemctl list-unit-files --state=enabled --type=service --no-legend |
awk '$2=="enabled"{print $1}' |
while read -r unit; do
  case "$unit" in *@.*) continue ;; esac
  path=$(systemctl show "$unit" -p FragmentPath --value)
  [ -n "$path" ] || continue
  real=$(readlink -f "$path")
  dpkg-query -S "$path" >/dev/null 2>&1 ||
  dpkg-query -S "$real" >/dev/null 2>&1 ||
  echo "$unit -> $path"
done
```

- `--no-legend`: omit headings.
- Template units such as `getty@.service` are skipped because they cannot be
  queried as instantiated services.
- `FragmentPath`: the unit file systemd actually loaded.
- `readlink -f`: canonicalize symlinks and `/usr`-merge aliases.
- `dpkg-query -S`: identify the package owning a path.

“Unowned” means investigate; locally developed services are often legitimate.

Use the same method with `--type=timer` to inspect timers. A masked unit under
`/etc/systemd/system/... -> /dev/null` is a protective artifact, not active
persistence.

### Hash hunting

```bash
sudo find /usr/lib/systemd /usr/local /opt /tmp /var/tmp \
  -xdev -type f -exec sha256sum {} + 2>/dev/null |
  grep 'KNOWN_SHA256'
```

- `-exec ... {} +`: pass many paths per process, more efficient than one
  `sha256sum` per file.
- SHA-256 equality is strong evidence that differently named files contain
  identical bytes.

### Process and connection evidence

```bash
sudo pgrep -af '[/]usr/lib/systemd/suspicious-name'
sudo ps -o pid,ppid,user,lstart,etime,args -p PID1,PID2 |
  sudo tee /root/ir-evidence/processes-before.txt
sudo lsof -Pan -p PID1,PID2
sudo lsof -Pan -p PID1,PID2 -i
sudo ss -H -tpn | grep -E 'pid=(PID1|PID2)'
```

- The `[/]` regex trick matches the target process but usually not the `pgrep`
  command itself.
- `lsof -P`: numeric ports.
- `-n`: numeric addresses.
- `-a`: AND selection conditions.
- `-p`: select PIDs.
- `-i`: network files/sockets.

### Evidence-first containment

```bash
sudo mkdir -p /root/ir-evidence/incident-name
sudo cp -a /path/to/binary /path/to/unit \
  /root/ir-evidence/incident-name/
sudo sha256sum /path/to/binary |
  sudo tee /root/ir-evidence/incident-name/SHA256SUMS
```

Then:

```bash
sudo systemctl disable suspicious.service
sudo systemctl stop --no-block suspicious.service
systemctl is-active suspicious.service
sudo systemctl kill --signal=SIGKILL suspicious.service
sudo systemctl mask suspicious.service
```

- `disable`: remove normal enablement links; it does not necessarily stop the
  current process.
- `stop --no-block`: request stop without waiting indefinitely.
- `kill --signal=SIGKILL`: last resort for a confirmed process that ignores
  normal termination.
- `mask`: prevent manual and dependency starts.

Quarantine only after evidence and service mapping:

```bash
sudo mv /path/to/binary \
  /root/ir-evidence/incident-name/binary.live.disabled
sudo mv /path/to/unit \
  /root/ir-evidence/incident-name/unit.live.disabled
sudo systemctl daemon-reload
```

`daemon-reload` makes systemd rescan unit definitions; it does not restart all
services.

### Malicious lookalike pattern observed

The CTF used several identically hashed binaries with legitimate-sounding
names under `/usr/lib/systemd/`, paired with units and cron/timer launchers.
The important general lesson is:

- Do not trust a filename because it begins with `systemd-`.
- Check package ownership with `dpkg-query -S PATH`.
- Compare hashes across suspicious paths.
- Inspect the unit's exact `ExecStart`.
- Distinguish the legitimate `/usr/bin/systemd-tmpfiles` from an unowned binary
  elsewhere.

## 11. Other deep persistence locations

### Dynamic linker preload

```bash
if sudo test -e /etc/ld.so.preload; then
  sudo ls -l /etc/ld.so.preload
  sudo cat /etc/ld.so.preload
else
  echo 'no /etc/ld.so.preload'
fi
```

An unexpected preload library affects nearly every dynamically linked process.
Do not delete it blindly; preserve the file and referenced library first.

### SUID and SGID files

```bash
sudo find / -xdev -type f -perm /6000 -print
```

- `-perm /6000`: any SUID (`4000`) or SGID (`2000`) bit.
- Compare with package ownership and a known-good baseline. Many standard
  binaries legitimately use these bits.

### Linux capabilities

```bash
sudo getcap -r /usr /bin /sbin /opt /home 2>/dev/null
```

Capabilities grant selected root-like powers without SUID. Investigate
unexpected `cap_setuid`, `cap_dac_override`, `cap_sys_admin`, or network/admin
capabilities on unusual binaries.

### Deleted but open files

```bash
sudo lsof +L1 2>/dev/null |
  tee /home/user/deleted-open-files.txt
```

`+L1` selects open files with fewer than one filesystem link. Deleted
executables can remain running, but deleted database temp files, PHP locks,
journals, and shared-memory files are common. Map the process to its cgroup:

```bash
sudo cat /proc/PID/cgroup
```

### PAM, shell startup, udev, tmpfiles, and init

```bash
sudo grep -RniE 'pam_exec|python|perl|curl|wget|nc |socat' /etc/pam.d
sudo find /etc/rc.local /etc/init.d /etc/profile.d \
  -type f -newermt 'DATE' -ls 2>/dev/null
sudo find /etc/udev/rules.d -maxdepth 1 -type f \
  -printf '%TY-%Tm-%Td %TH:%TM:%TS %u:%g %m %p\n' | sort
sudo grep -RniEv '^[[:space:]]*(#|$)' \
  /etc/tmpfiles.d /usr/local/lib/tmpfiles.d 2>/dev/null
```

For any file:

```bash
dpkg-query -S /path/to/file
sudo stat /path/to/file
```

No package owner is a reason to investigate, not automatic proof of malware.

## 12. Logging and rsyslog troubleshooting

### Inspect rsyslog configuration

```bash
sudo grep -RniE 'imudp|imtcp|omfwd|target|port|@127\.0\.0\.1' \
  /etc/rsyslog.conf /etc/rsyslog.d
sudo rsyslogd -N1
```

- `rsyslogd -N1`: level-1 configuration validation without starting another
  daemon.
- Legacy rsyslog forwarding syntax uses one `@` for UDP and two `@@` for TCP.

Transient high-numbered UDP sockets can be outbound rsyslog sockets, not
listeners. Confirm with:

```bash
sudo lsof -Pan -p "$(pgrep -xo rsyslogd)" -i
```

### Validate end-to-end local logging

```bash
logger 'logging validation marker'
sudo tail -n 20 /var/log/syslog
```

`logger` sends a message through syslog. Seeing it in the expected file proves
more than a syntax-only check.

Investigate filters that suppress security tool names, command names, or audit
terms. Preserve suspicious configuration before disabling it.

## 13. Kubernetes, Cilium, and containerd

### Do not confuse Kubernetes dependencies with unwanted services

Expected worker listeners can include:

- UDP 8472: Cilium VXLAN overlay.
- TCP 4240: Cilium health/mesh traffic.
- TCP 9964: Cilium Envoy.
- TCP 9100: Prometheus node exporter.
- TCP 10248: kubelet loopback health.
- TCP 10249/10256: kube-proxy metrics/health.
- TCP 10250: kubelet API.
- TCP 6443 on the controller: Kubernetes API.

Do not flush nftables/iptables, enable UFW, stop Cilium, or stop kube-proxy on a
managed node without a cluster-aware plan.

### Controller reachability

```bash
nc -vz -w 3 100.80.4.139 6443
ip route get 100.80.4.139
ip neigh show 100.80.4.139
```

- `nc -v`: verbose.
- `-z`: zero-I/O connection test.
- `-w 3`: three-second timeout.

Layer-2 neighbor reachability plus a TCP timeout usually points to a host
firewall or missing service on the controller, not a route problem.

### Map a host PID to a container

```bash
sudo cat /proc/PID/cgroup
sudo crictl --runtime-endpoint=unix:///run/containerd/containerd.sock ps -a --no-trunc
sudo crictl --runtime-endpoint=unix:///run/containerd/containerd.sock pods
```

- `--runtime-endpoint`: explicitly choose containerd's CRI socket and avoid
  deprecated endpoint probing.
- `ps -a`: include exited containers.
- `--no-trunc`: retain full IDs for reliable correlation.

### Inspect a container without changing it

```bash
sudo crictl --runtime-endpoint=unix:///run/containerd/containerd.sock \
  inspect CONTAINER_ID > /home/user/container-inspect.json
```

Search the saved JSON:

```bash
grep -nEi 'pod.name|pod.namespace|hostPath|containerPath|logPath|privileged' \
  /home/user/container-inspect.json
```

### Execute read-only checks inside a container

```bash
sudo crictl --runtime-endpoint=unix:///run/containerd/containerd.sock \
  exec CONTAINER_ID sh -c 'id; mount; grep Cap /proc/1/status'
```

Check whether host mounts and runtime sockets are writable:

```bash
test -w /host/etc && echo writable || echo not-writable
test -w /run/containerd/containerd.sock && echo writable || echo not-writable
```

A container can lack capabilities yet still write host files when container
UIDs numerically collide with host ownership. This occurred with container UID
1000 and a host home directory owned by UID 1000. Correct the host ownership
only after validating the account is disabled and the directory is not needed:

```bash
sudo stat /home/disabled-user /home/disabled-user/.ssh
sudo chown root:root /home/disabled-user
sudo chmod 700 /home/disabled-user
```

Do not recursively `chown` containerd snapshot or volume directories; numeric
ownership there is part of container operation.

### Kubernetes RBAC behavior

```bash
sudo env KUBECONFIG=/etc/kubernetes/kubelet.conf \
  kubectl get pod POD -n NAMESPACE -o yaml
```

A node credential may read its bound pod but be forbidden from reading a
Deployment. A `Forbidden` response is an RBAC boundary, not a connection
failure. Deployment security-context and hostPath corrections must be made by
an authorized control-plane operator; killing a local pod is not a durable fix.

## 14. Jenkins risk review

Search running containers and images:

```bash
sudo crictl --runtime-endpoint=unix:///run/containerd/containerd.sock \
  ps -a --no-trunc | grep -Ei 'jenkins|pipeline|engine'
sudo crictl --image-endpoint=unix:///run/containerd/containerd.sock \
  images | grep -Ei 'jenkins|pipeline|engine'
```

Inspect Jenkins jobs and initializer scripts without changing them:

```bash
sudo crictl --runtime-endpoint=unix:///run/containerd/containerd.sock \
  exec CONTAINER_ID sh -c \
  'find /var/jenkins_home/jobs -name config.xml -type f -exec grep -HniE "docker|containerd|/host|systemctl|cron|authorized_keys|curl|wget|socat" {} + 2>/dev/null || true'
```

High-risk Kubernetes deployment features include:

- host `/` mounted at `/host`;
- Docker or containerd runtime sockets mounted;
- privileged containers;
- host PID/network namespaces;
- writable hostPath volumes;
- UID collisions with host accounts;
- broad service-account RBAC.

Production remediation belongs in the Deployment/Helm/GitOps source: remove
unnecessary mounts, use `readOnly: true`, run as a dedicated non-host UID,
drop capabilities, set `allowPrivilegeEscalation: false`, use a read-only root
filesystem where possible, and assign a least-privilege service account.

## 15. DNS investigation

### Query a specific DNS server

```bash
dig @100.80.4.85 name.example A
dig @100.80.4.85 zone.example SOA
dig @100.80.4.85 version.bind CH TXT
dig @100.80.4.85 -x 100.80.4.85
dig @100.80.4.85 name.example A +norecurse
```

- `@SERVER`: query that server instead of the resolver in `/etc/resolv.conf`.
- `A`: IPv4 record.
- `SOA`: zone authority and serial information.
- `CH TXT version.bind`: conventional diagnostic version query; servers often
  hide or disable it.
- `-x`: reverse PTR lookup.
- `+norecurse`: ask only for authoritative/cached data without recursion.

Interpretation:

- `NXDOMAIN`: the queried name does not exist in the server's view.
- `REFUSED`: the server received the query but policy rejected it.
- `SERVFAIL`: the server could not complete resolution.
- timeout/no servers reached: connectivity or listener problem.

### Attempt an authorized zone transfer

```bash
dig @100.80.4.85 zone.example AXFR
```

`AXFR` requests the entire zone. It should normally be restricted to approved
secondary servers. A failed transfer is not proof that the zone is absent.

### Map IPs to hostnames

```bash
while read -r ip; do
  name=$(dig @100.80.4.85 +short -x "$ip" | sed 's/\.$//' | paste -sd, -)
  [ -n "$name" ] || name='(no PTR record)'
  printf '%-15s %s\n' "$ip" "$name"
done < live-ips.txt | tee ip-hostnames.txt
```

- `+short`: concise answer-only output.
- `sed 's/\.$//'`: remove DNS's trailing root dot.
- `paste -sd, -`: join multiple PTR answers with commas.

No PTR record does not imply an unauthorized host. Use service banners,
certificates, SSH keys, MAC/neighbor data, and asset inventory.

## 16. Web and mail discovery

### HTTP status, headers, and title

```bash
curl -sS -D headers.txt -o body.html --max-time 5 http://HOST/
curl -k -I --max-time 5 https://HOST/
```

- `-sS`: quiet progress but show errors.
- `-D FILE`: save response headers.
- `-o FILE`: save response body.
- `--max-time`: cap the entire request.
- `-I`: HEAD request; some servers do not implement HEAD.
- `-k`: skip TLS certificate validation. Use only for known internal/self-signed
  systems; it removes server-authentication protection.

Check the downloaded type before trusting its filename:

```bash
file downloaded-script.ps1
head -40 downloaded-script.ps1
sha256sum downloaded-script.ps1
```

A `.ps1` URL may return an HTML 404 page. Always check HTTP status and `file`.

### Identify web hosts by forced Host header

```bash
curl -sS --max-time 3 -H 'Host: expected.example' http://IP/ -o page.html
```

Virtual hosts can serve different content based on the HTTP `Host` header.

### Mail host port survey

```bash
nmap -Pn -n -sT -sV -p 22,25,110,143,993,995,2525,4000 MAIL_IP
```

Recognize SMTP, POP3, IMAP, encrypted variants, and documented custom ports.
Do not stop a port solely because it is nonstandard; map it to the business
service and owner first.

## 17. IoT and SNMP investigation

### Find SNMP devices

```bash
sudo nmap -Pn -n -sU -p 161 --open --max-retries 1 \
  --host-timeout 5s 100.80.4.0/24
```

- `-sU`: UDP scan.
- `--open`: show only open or possibly open results.
- UDP `open|filtered` means Nmap received no definitive rejection; use a valid
  application request to confirm.

### Read standard SNMP system data

```bash
sudo nmap -Pn -sU -p 161 \
  --script snmp-sysdescr \
  --script-args snmpcommunity=COMMUNITY \
  IOT_IP
```

- `--script-args`: pass arguments to NSE scripts.
- SNMP v1/v2c community strings are shared secrets transmitted without modern
  cryptographic protection. Prefer SNMPv3 authPriv in production.

With Net-SNMP installed:

```bash
snmpwalk -v2c -c COMMUNITY IOT_IP 1.3.6.1.2.1.1
```

- `-v2c`: SNMP version 2c.
- `-c`: community.
- Final numeric value: starting object identifier (OID).

Vendor/private OIDs generally begin under `1.3.6.1.4.1`. Do not perform SNMP
write operations unless explicitly approved and rollback is understood.

### Identify other IoT management surfaces

```bash
nmap -Pn -n -sT -p 22,23,80,443,8000,8080,8443 IOT_IP
timeout 5 nc -nv IOT_IP 23
curl -sS -D - -o /dev/null --max-time 5 http://IOT_IP/
```

- `timeout 5`: terminate the command after five seconds.
- `nc -n`: no DNS.
- `nc -v`: verbose connection result.

Telnet sends credentials and commands in cleartext. Its presence on an IoT
device should trigger a migration plan to SSH or a vendor-supported encrypted
management plane, plus strict network segmentation.

### IoT production hardening priorities

1. Change factory/default credentials and use unique per-device secrets.
2. Disable Telnet, HTTP, debug consoles, unused SNMP, and unused discovery.
3. Prefer HTTPS with managed device certificates and SSH with approved keys.
4. Use SNMPv3 authPriv; restrict managers by network policy.
5. Segment IoT into dedicated VLANs with explicit north-south and east-west
   rules.
6. Permit only required telemetry/update destinations.
7. Maintain signed firmware, verified boot, and a tested recovery process.
8. Centralize logs and alert on configuration/account changes.
9. Inventory firmware, serial, owner, location, and support lifecycle.
10. Test updates in staging and preserve a rollback image.

## 18. Auditd monitoring hardening

### Check audit status

```bash
systemctl is-active auditd
sudo auditctl -s
sudo auditctl -l
```

Important fields:

- `enabled 1`: auditing active.
- `failure 1`: log failures to kernel messages.
- `backlog_limit`: queued event capacity.
- `lost`: cumulative dropped events since boot; it does not reset when the
  backlog is increased.

### Focused persistence watches

```bash
sudo tee /etc/audit/rules.d/99-site-monitor.rules >/dev/null <<'EOF'
-w /etc/passwd -p wa -k identity_changes
-w /etc/shadow -p wa -k identity_changes
-w /etc/group -p wa -k identity_changes
-w /etc/gshadow -p wa -k identity_changes
-w /etc/sudoers -p wa -k privilege_changes
-w /etc/sudoers.d/ -p wa -k privilege_changes
-w /etc/ssh/sshd_config -p wa -k ssh_changes
-w /etc/ssh/sshd_config.d/ -p wa -k ssh_changes
-w /home/approved-admin/.ssh/authorized_keys -p wa -k ssh_key_changes
-w /etc/systemd/system/ -p wa -k persistence_changes
-w /etc/crontab -p wa -k persistence_changes
-w /etc/cron.d/ -p wa -k persistence_changes
-w /var/spool/cron/crontabs/ -p wa -k persistence_changes
EOF
```

- `-w PATH`: watch a file or directory.
- `-p wa`: watch writes and attribute changes.
- `-k KEY`: attach a searchable label.

Set backlog once in the distribution's existing base rule file, avoiding
duplicate `-b` directives:

```bash
sudo grep -Rni '^[[:space:]]*-b[[:space:]]' /etc/audit/rules.d
sudo sed -i 's/^-b 320$/-b 8192/' /etc/audit/rules.d/audit.rules
sudo augenrules --load
sudo auditctl -s
sudo auditctl -l
```

Query events:

```bash
sudo ausearch -k ssh_changes -ts recent
sudo ausearch -k persistence_changes -ts today
```

Do not set audit immutable mode (`-e 2`) during an active event without an
approved reboot/recovery plan; immutable rules cannot be changed until reboot.

## 19. Filesystem and configuration hardening

### Find writable sensitive startup files

```bash
sudo find /etc/ssh /etc/systemd/system /etc/cron.d /etc/cron.hourly \
  /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
  -xdev -type f -perm /022 -ls
```

- `-perm /022`: group- or world-writable.
- Blank output is expected for these sensitive paths.

### Validate expected permissions

```bash
sudo chown approved-admin:approved-admin /home/approved-admin/.ssh/authorized_keys
sudo chmod 700 /home/approved-admin/.ssh
sudo chmod 600 /home/approved-admin/.ssh/authorized_keys
sudo visudo -c
sudo sshd -t
```

Do not recursively change ownership across `/var/lib/containerd`, application
data, or entire home trees without understanding UID mappings and services.

### Package verification

```bash
sudo dpkg -V systemd openssh-server libpam-modules auditd
dpkg-query -S /path/to/file
```

Package verification is useful but incomplete: configuration files may be
locally modified by design, metadata can be tampered with, and runtime-only
threats will not appear. Combine it with hashes from trusted repositories or
gold images in production.

## 20. Evidence handling and rollback

Use a consistent structure:

```bash
sudo mkdir -p /root/ir-evidence/CASE-NAME
sudo stat /suspicious/path |
  sudo tee /root/ir-evidence/CASE-NAME/stat.txt
sudo sha256sum /suspicious/path |
  sudo tee /root/ir-evidence/CASE-NAME/SHA256SUMS
sudo cp -a /suspicious/path /root/ir-evidence/CASE-NAME/
```

Capture at minimum:

- original path;
- owner, group, mode, timestamps, inode, and size;
- SHA-256;
- process PID/PPID/start time/command;
- service unit and enablement links;
- network connections;
- relevant logs;
- exact containment command and time;
- service validation and rollback method.

Quarantine is preferable to deletion during response. Evidence on the same
host is convenient but not sufficient for formal forensics; export it to an
approved write-controlled repository with chain-of-custody records.

## 21. Asset-specific lessons from the CTF

### `celestial-pipeline-wrk0`

- Required services were SSH and kubelet.
- Host networking was managed by Cilium/kube-proxy; local firewall replacement
  would have risked the cluster.
- Persistence included alternate SSH configuration, hidden authorization data,
  cron, systemd lookalike binaries, logging suppression, cloud-init keys, and
  unsafe auxiliary services.
- Jenkins ran on this worker and mounted host paths. UID collision made a
  disabled host user's home writable even though `/host/etc` and runtime
  sockets were not writable.
- Safe hardening added SSH restrictions, audited sensitive paths, validated
  sudoers, and increased the audit backlog.

### `celestial-pipeline-wrk1`

- Normal SSH accepted credentials but PAM failed while establishing
  credentials, immediately closing the session.
- Console access plus a separate temporary `UsePAM=no` daemon provided a
  recovery path while the standard service was repaired.
- The same cron, hidden SSH, cloud-init, systemd-lookalike, auxiliary-service,
  LXD, and user/key patterns were present.
- No Jenkins workload was scheduled on this worker; only Cilium and kube-proxy
  pods appeared in CRI inventory.

### DNS and firewall

- The authoritative name server was queried directly with `dig @SERVER`.
- Refused recursion and AXFR were distinguished from nonexistent records.
- Multiple pfSense addresses shared a certificate and were correlated with
  routes and gateway behavior.
- When every tested port on the gateway, controller, and workers became
  filtered while VPN and Proxmox remained reachable, the likely fault domain
  was the centralized firewall/ACL rather than all endpoints simultaneously.

### BeanOps IoT appliance

- UDP 161, TCP 23, and TCP 80 identified SNMP, Telnet, and HTTP management
  surfaces.
- Valid application queries converted ambiguous UDP `open|filtered` results
  into confirmed SNMP responses.
- Standard and private-enterprise OIDs exposed inventory and diagnostic data.
- Default/shared credentials and cleartext protocols demonstrated why IoT
  management must be segmented and modernized.

## 22. Production-safe improvements beyond the CTF

For workplace Ubuntu and IoT systems, add controls that were intentionally not
deployed ad hoc during the live event:

- Manage configuration through Ansible, Puppet, Salt, or another reviewed
  system rather than one-off shell history.
- Store approved SSH keys in an identity-backed source and rotate them with
  ownership records.
- Use MFA or short-lived SSH certificates through a bastion.
- Disable passwords only after key/certificate access and break-glass recovery
  are proven.
- Use centralized EDR/FIM and remote audit/log storage.
- Baseline package files against signed repositories or golden images.
- Apply unattended security updates only with maintenance-window and reboot
  planning for critical/embedded systems.
- Use AppArmor/SELinux, systemd sandboxing, and least-privilege service users.
- Segment management, production, Kubernetes, monitoring, and IoT traffic.
- Restrict kubelet, metrics, and management ports at a cluster-aware firewall.
- Remove hostPath/runtime-socket mounts from CI/CD workloads.
- Test backup restoration, firmware rollback, and console recovery.
- Track unsupported kernels, firmware, packages, and end-of-life devices.

## 23. Compact response checklist

### Access

- [ ] VPN process and route verified.
- [ ] Console or second SSH session retained.
- [ ] Hostname and connection port confirmed.

### Baseline

- [ ] Required services and dependencies identified.
- [ ] Listeners and established connections recorded.
- [ ] External health check recorded.

### Identity

- [ ] UID 0 accounts reviewed.
- [ ] Interactive accounts and sudo rules reviewed.
- [ ] Docker/LXD groups reviewed.
- [ ] Authorized-key sources and fingerprints reviewed.
- [ ] Cloud-init/upstream key sources reviewed.

### Persistence

- [ ] Cron directories and user/root crontabs reviewed.
- [ ] Services, timers, sockets, paths, generators, and recent unit files
      reviewed.
- [ ] Unowned binaries/units investigated.
- [ ] Known hashes searched.
- [ ] PAM, shell startup, udev, tmpfiles, preload, SUID/SGID, and capabilities
      reviewed.
- [ ] Deleted-open files mapped to host or container workloads.

### Containers

- [ ] Host PIDs mapped through cgroups and CRI.
- [ ] Privilege, capabilities, service account, hostPath, sockets, and UID
      collisions reviewed.
- [ ] Durable fixes prepared at controller/source-of-truth level.

### Containment and hardening

- [ ] Evidence preserved before change.
- [ ] Service disabled/stopped/masked rather than blindly deleted.
- [ ] Quarantined artifacts retained with hashes.
- [ ] SSH and sudo configurations validated.
- [ ] Audit watches active and backlog adequate.
- [ ] Required service revalidated from the correct vantage point.

## 24. Final principles

1. A familiar filename is not proof of legitimacy.
2. A listening port is not proof that remote traffic can reach it.
3. A successful password check is not proof that an SSH session can open.
4. A locked account is not fully contained if sudo rules, keys, cloud-init, or
   UID-colliding containers can recreate access.
5. A stopped process is not contained while cron, timers, units, or controllers
   can recreate it.
6. A locally deleted Kubernetes pod is not a durable fix for a Deployment.
7. Empty command output is meaningful only when success is defined that way.
8. Preserve evidence, make one narrow change, and verify immediately.
9. Harden with knowledge of dependencies; do not replace orchestration-owned
   networking or authentication blindly.
10. Fix the source of truth—Terraform, cloud-init metadata, GitOps, firmware,
    or identity management—not only the live symptom.
