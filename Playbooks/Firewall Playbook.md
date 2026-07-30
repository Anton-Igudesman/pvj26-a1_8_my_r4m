# Firewall Playbook: T+0 to minute 30

## Values

| Token | Value |
|---|---|
| `$FW_WAN_ADDR` | |
| `$LAN_NET` | |
| `$DNS_HOST` | |
| `$SCOREBOT` | |
| `$VPN_POOL` | |
| Scored TCP ports | |
| Lockdown duration | |

## Pre-stage

Build two floating rules now and leave both disabled. Together they block all
inbound WAN traffic except the team VPN and Scorebot. Firewall > Rules >
Floating > Add. Order matters, top row first.

| Description field | Action | Quick | Dir | Iface | Source | Dest |
|---|---|---|---|---|---|---|
| `LOCKDOWN-PASS` | pass | yes | in | WAN | `$VPN_POOL`, `$SCOREBOT` | any |
| `LOCKDOWN-BLOCK` | block | yes | in | WAN | any | any |

- [ ] Both rules created, both disabled
- [ ] `config.xml` exported to laptop
- [ ] Console access tested
- [ ] Copy two files from this repo to `/root/` on the firewall:
  - `nix/verify-md5.awk`, a script that compares files against a list of hashes
  - `pfsense/pfsense-2-2-1-usr-local-www-file-list-with-hashes.md5`, the MD5 of every file in a clean 2.2.1 web directory

---

## Lockdown Firewall

Blocks all inbound WAN traffic except the team VPN and Scorebot, so the Windows
and Linux leads can rotate credentials and remove persistence without Red
interfering. Temporary and timed.

### 1. Enable lockdown

- [ ] Firewall > Rules > Floating: enable `LOCKDOWN-PASS`, then `LOCKDOWN-BLOCK`, Apply Changes
- [ ] Post start time and end time in Slack

check: `pfctl -sr | head -5`
fail: Apply Changes again, then `/etc/rc.filter_configure`

---

## First 15 Minutes

Runs while the lockdown rules are enabled. Stop here if needed.

### 2. Console

- [ ] Record option numbers for: Shell, Reset webConfigurator password, Filter Logs, Restore recent configuration

### 3. Admin password

- [ ] System > User Manager > admin: change password
- [ ] Log in from a second browser before continuing

fail: console, Reset webConfigurator password

### 4. Audit existing config

- [ ] System > User Manager: admin accounts other than `admin`
- [ ] Firewall > NAT > Port Forward: entries you did not create
- [ ] Firewall > Rules > WAN and Floating: pass rules you did not create
- [ ] Firewall > Aliases: aliases you did not create

```
pfctl -sr
pfctl -s nat
sockstat -4 -l
```

- [ ] Delete rogue admin accounts
- [ ] Disable rogue rules and port forwards, do not delete yet
- [ ] Add findings to change log

### 5. WAN settings

- [ ] Interfaces > WAN: uncheck Block private networks
- [ ] Interfaces > WAN: uncheck Block bogon networks
- [ ] Save, Apply Changes
- [ ] Firewall > NAT > Outbound: confirm no outbound NAT on `$LAN_NET`

Bogons are IP ranges that should never appear on the public internet:
unallocated space plus private ranges like `10.0.0.0/8`. The game runs entirely
in private space, so either box left checked drops all game traffic.

check: `pfctl -s nat`
fail: switch to Manual mode, delete the LAN rule

### 6. Backup

Before any rule change.

- [ ] Diagnostics > Backup/Restore > Download configuration, save to laptop
- [ ] `pfctl -sr > /root/rules-t0.txt`

### 7. Apply rules

Is a pre-filled `config.xml` on the laptop? Yes, use Option A. No, use Option B.

**Option A: restore a prepared config**

- [ ] Diagnostics > Backup/Restore > Restore configuration, upload the pre-filled `config.xml`

check: `pfctl -sr | wc -l` returns about 20
fail: use Option B

**Option B: enter rules by hand**

Port field takes one port, a range, or an alias. No comma lists, so build the alias first.

- [ ] Firewall > Aliases > Ports > Add. Name `SCORED_TCP`, entries are the scored TCP ports

Firewall > Rules, in this order. Save each, Apply Changes once at the end.

| # | Iface | Action | Proto | Source | Dest | Port |
|---|---|---|---|---|---|---|
| 1 | WAN | pass | ICMP echo-req | any | any | |
| 2 | WAN | pass | TCP+UDP | any | `$DNS_HOST` | 53 |
| 3 | WAN | pass | TCP | any | scored hosts | `SCORED_TCP` |
| 4 | LAN | pass | TCP+UDP | any | `$SCOREBOT` | any |
| 5 | WAN | pass | TCP | `$VPN_POOL` | `$FW_WAN_ADDR` | 22, 443 |

- [ ] Logging on every rule
- [ ] Apply Changes

Rule 4 goes above any egress deny. None exist until step 10.

check: `pfctl -sr` lists all five
fail: Apply Changes was not clicked

### 8. Lift lockdown, verify

- [ ] Firewall > Rules > Floating: disable `LOCKDOWN-BLOCK`, then `LOCKDOWN-PASS`, Apply Changes
- [ ] Post in Slack that it is lifted

From the VPN-connected laptop, not the firewall:

```
ping $FW_WAN_ADDR
dig @$DNS_HOST <zone>
nc -vz <scored host> <scored port>
```

- [ ] All three pass
- [ ] Change log entry written

ping fails: rule 1, or Block private networks still checked
dig fails: rule 2, or BIND is down, hand to Linux lead
nc fails: rule 3, or the service is down

---

## Next 15 - 30 Minutes

### 9. Integrity check

Runs several minutes in the background.

```
awk -f /root/verify-md5.awk /root/pfsense-2-2-1-usr-local-www-file-list-with-hashes.md5 \
  | grep -v '^OK' > /root/integrity.txt &
```

New files, which the hash check cannot catch:

```
cd /usr/local/www
find "$PWD" -type f | awk '
  NR==FNR { eq = index($0, " = "); a[substr($0, 6, eq - 7)]; next }
  !($0 in a) { print "UNLISTED: " $0 }
' /root/pfsense-2-2-1-usr-local-www-file-list-with-hashes.md5 - >> /root/integrity.txt
```

### 10. Egress rules

From `pfsense/ACL-Spec-v1.md`.

- [ ] Aliases: `DNS_PORTS`, `C2_PORTS`, `AD_PORTS`, `SMB_PORTS`, `WINRM_PORTS`
- [ ] LAN pass rules L4, L5, L6
- [ ] LAN block rules L7 to L10
- [ ] L11 set to pass, not block
- [ ] Apply Changes
- [ ] Confirm L3 sits above L7 to L10

80, 443, and 53 cannot be blocked outbound. L5 and L6 pass them with logging on.

check: `pfctl -vvsr`, counters incrementing
fail: disable the newest block rule

### 11. Rescope anti-lockout

Order matters.

- [ ] Confirm rule 5 works from a second session
- [ ] System > Advanced > Admin Access: check Disable webConfigurator anti-lockout rule
- [ ] Save

check: `pfctl -sr | grep -i anti` returns nothing, second session still works
fail: console, Restore recent configuration

### 12. Monitoring

- [ ] `clog -f /var/log/filter.log` in a dedicated window

fail: Status > System Logs > Firewall in the GUI

Since 80, 443, and 53 cannot be blocked, these two checks replace those rules.

- [ ] `pfctl -ss | grep ':443'` — a state held open long-term is a beacon. Scored HTTP checks open and close
- [ ] `arp -a` — two IPs sharing one MAC means ARP poisoning

### 13. Integrity results

```
cat /root/integrity.txt
```

`FAIL` is modified, `GONE` is deleted, `UNLISTED` is a new file.

- [ ] Copy anything suspicious to `/root/` before touching it
- [ ] Investigate, do not delete
- [ ] Add to change log

---

## Change log

Required by §6.

| Time | Change | Why | Verified | Rollback |
|---|---|---|---|---|
| | | | | |
| | | | | |
| | | | | |
| | | | | |

## Recovery

| Problem | Fix |
|---|---|
| Locked out of GUI | Console, Restore recent configuration |
| Lost admin password | Console, Reset webConfigurator password |
| Rules not applying | Apply Changes, then `/etc/rc.filter_configure` |
| Scored service down after a rule | Disable the newest block rule, Apply, retest from laptop |
| Broken beyond repair | Diagnostics > Backup/Restore, restore the step 6 `config.xml` |
| Block rule not affecting a live connection | Add the rule, then `pfctl -F state` from the console |

Do not run `pfctl -F all` or `pfctl -d`. Both drop pf to pass-all.
