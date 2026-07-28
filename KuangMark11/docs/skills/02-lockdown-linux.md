# Skill: Linux Server Lockdown

**Purpose:** Harden a Linux server during PvJ without breaking scored services
or locking yourself out.

---

## Hard Rules

1. **NO FIREWALLS.** PvJ disallows netfilter/nftables/ufw. Don't add any.
2. **Key first, harden second.** Always install your SSH key before any change.
3. **Verify scored services after every change.** DNS (53), HTTP (80/443),
   SMTP (25) — whatever the scorebot grades must stay up.
4. **Keep fallbacks.** Old kernel stays in boot menu. Alt-sshd on port 2222.

## Credentials

All SSH cartridges resolve credentials automatically:
1. **Per-device credentials** (`creds add 10.0.0.5 root NewPW`) — checked first
2. **Default credentials** (`[access] initial_password` or `creds default`) — fallback
3. **SSH key** (`[access] initial_key_file`) — used if available

When you change a box's password after hardening, store it:

```
km11> creds add 10.0.0.5 root ChangedPassword
```

All subsequent cartridge runs against that box use the new password.
Other boxes continue using the default.

## Automatic lockdown (recommended)

If `[hooks] linux = linuxharden` is set in config, discovered Linux boxes
get hardened automatically using the default credentials. The sequence:

```
km11> playbook discover
# scan finds a Linux box → auto-fires linuxharden (uses default creds)
```

For the full first-contact sequence (triage + harden + canary tokens):

```
km11> playbook first_contact 10.0.0.5
```

## Manual per-box lockdown

```
km11> run linuxharden target=10.0.0.5
# Picks the newest kernel version from the toolkit.

# To push a specific kernel version:
km11> run linuxharden target=10.0.0.5 kernel_version=6.6.30
```

Multiple kernel versions may exist in the toolkit (e.g. 6.6.30, 6.1.90).
Without `kernel_version`, the newest is selected. Specify it when a
distro needs a particular version.

### What `linuxharden` does, in order:

| Step | Action | Script | Reversible? |
|------|--------|--------|-------------|
| 1 | Install team SSH key | (inline) | Yes — remove from `authorized_keys` |
| 2 | Upload toolkit tarball | ctf-blue-team.tar.gz → /opt/ctf/ | Yes — `rm -rf /opt/ctf` |
| 3 | Save hash baseline | `make-baseline.sh save` | N/A (read-only) |
| 4 | Scan for backdoors | `backdoor-scan.sh` | N/A (read-only, output saved to device notes) |
| 5 | Lockdown | `lockdown.sh` | Partial — claims access, purges LD_PRELOAD, strips foreign keys, sets immutable |
| 6 | Harden | `harden.sh --no-firewall` | Partial — sysctl, account lockdown |
| 7 | Self-heal watchdog | `ctf-restore.timer` | Yes — `systemctl disable ctf-restore.timer` |
| 8 | Push hardened kernel | `install-kernel.sh` | Yes — old kernel stays in boot menu |
| 9 | Reboot | (inline) | N/A |

### Modsign fallback (when no kernel tarball exists)

```
km11> run modsign target=10.0.0.5 mode=full
```

This signs every `.ko` module and adds `module.sig_enforce=1 lockdown=confidentiality`
to boot params. Requires a reboot.

Individual modsign modes:

```
km11> run modsign target=10.0.0.5 mode=sign     # sign modules only
km11> run modsign target=10.0.0.5 mode=enforce   # enforce signing only
km11> run modsign target=10.0.0.5 mode=mok       # install MOK key only
km11> run modsign target=10.0.0.5 mode=full      # all three
```

## Post-reboot verification

```
km11> run linuxharden target=10.0.0.5 verify=True
```

Checks:
- SSH reachable (retries with backoff for slow boots)
- Kernel version contains `-ctfhardened`
- All scored services are listening
- Global `scored_ports` from config are verified

## Re-hardening after compromise

When the monitor alerts on a box:

```bash
# 1. Collect evidence first (read-only)
km11> run triage target=10.0.0.5

# 2. Re-harden (runs make-baseline.sh diff to show what changed)
km11> run linuxharden target=10.0.0.5

# 3. Verify services survived
km11> run linuxharden target=10.0.0.5 verify=True
```

## Emergency access

If the main sshd is down, the self-heal watchdog runs every 60 seconds:
- Restores `/root/.ssh/authorized_keys`
- Restarts sshd

Alt-sshd on port 2222:

```bash
ssh -p 2222 root@10.0.0.5
```

## What `triage` collects (read-only)

Before hardening, `triage` captures a timestamped evidence bundle:

| Evidence | Command |
|----------|---------|
| Running processes | `ps auxwwf` |
| Listening ports | `ss -tlnp` |
| Established connections | `ss -tnp state established` |
| Crontabs | `crontab -l; ls /etc/cron.*` |
| Authorized keys | `cat /root/.ssh/authorized_keys` |
| SUID binaries | `find / -perm -4000` |
| Loaded modules | `lsmod` |
| LD_PRELOAD | `cat /etc/ld.so.preload` |
| Systemd timers | `systemctl list-timers` |
| Recent logins | `last -20` |

## Deception tokens (deployed by `first_contact` playbook)

After hardening, `deception` deploys 3 canary token types on our boxes:
- **Honey files** — fake credential files that alert when read
- **Fake creds** — credentials in common locations that log access
- **DNS/HTTP tokens** — trigger a callback to our receiver when accessed

These are **detection only** — they alert us when opponents access our machines.

## Verification checklist

- [ ] Team SSH key is in `/root/.ssh/authorized_keys`
- [ ] `uname -r` shows `-ctfhardened` (or modsign is enforced)
- [ ] All scored services respond (DNS, HTTP, SMTP, etc.)
- [ ] Alt-sshd is listening on port 2222
- [ ] `ctf-restore.timer` is active
- [ ] No entries in `/etc/ld.so.preload`
- [ ] Hash baseline saved (for future drift detection)
