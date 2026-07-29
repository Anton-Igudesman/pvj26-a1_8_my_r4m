# Firewall Playbook — T+0 to Minute 30

pfSense 2.2.1. GUI is the primary path. CLI is verification only.

Print this. Do not read ahead. Work top to bottom.

GUI labels confirmed against 2.2.1 in lab on: `____________`

---

## Fill in before T+0

| Token | Value |
|---|---|
| `$FW_WAN_ADDR` | |
| `$LAN_NET` | |
| `$DNS_HOST` | |
| `$SCOREBOT` | |
| `$VPN_POOL` | |
| Scored TCP ports | |
| Lockdown duration | `______ min` |
| Timer holder (not me) | |
| Captain approval | ☐ yes |

**Path test.** Do I have a pre-filled `config.xml` staged on my laptop right now?

- **Yes → Path A** at step 7
- **No → Path B** at step 7

---

## Pre-staged before game day

☐ Two floating rules built and left **disabled**:

| Rule | Action | Quick | Dir | Iface | Source | Dest |
|---|---|---|---|---|---|---|
| FL1 | pass | ✔ | in | WAN | `$VPN_POOL`, `$SCOREBOT` | any |
| FL2 | block | ✔ | in | WAN | any | any |

FL1 must sit **above** FL2. Path: `Firewall > Rules > Floating > Add`.

☐ `config.xml` exported to laptop
☐ Console access tested (hypervisor or serial)

---

# BLOCK 0 — Minute 0-1

### 1. Enable lockdown

☐ Confirm Captain approval and timer holder are named above. If either is blank, **skip to step 2.**
☐ `Firewall > Rules > Floating` → enable FL1, then FL2 → **Apply Changes**
☐ Announce in Slack: start time, end time, who holds the timer
☐ Write it in the change log at the bottom

**Verify:** `pfctl -sr | head -5` shows the block rule
**If it fails:** rules didn't apply. Click **Apply Changes** again. Still nothing → `/etc/rc.filter_configure`

---

# BLOCK 1 — Minute 1-15

Runs inside the lockdown window. Safe to stop after this block.

### 2. Console open — Min 1-2

☐ Open the hypervisor or serial console. **Leave it open all game.**
☐ Write down the option numbers for: Shell, Reset webConfigurator password, Filter Logs, Restore recent configuration

This is your only path back if everything else breaks. Never close it.

### 3. Claim the appliance — Min 2-3

☐ `System > User Manager` → `admin` → change password
☐ Open a **second browser** and log in with the new password before continuing

**Verify:** second browser logs in
**If it fails:** console → Reset webConfigurator password

### 4. Find what Red already changed — Min 3-6

Red had 24 hours before you. All read-only, move fast.

☐ `System > User Manager` — any admin account besides `admin`?
☐ `Firewall > NAT > Port Forward` — any entry you didn't create? These bypass every rule you write
☐ `Firewall > Rules > WAN` and `Floating` — any pass rule you didn't create?
☐ `Firewall > Aliases` — any alias you didn't create?

**Verify:**
```
pfctl -sr
pfctl -s nat
sockstat -4 -l
```

☐ Delete rogue admin accounts. Disable rogue rules and port forwards, don't delete them yet
☐ Note everything found in the change log

### 5. The silent scoring killers — Min 6-8

These produce no error and cost every point in the game.

☐ `Interfaces > WAN` → **uncheck** "Block private networks"
☐ `Interfaces > WAN` → **uncheck** "Block bogon networks"
☐ **Save**, then **Apply Changes**
☐ `Firewall > NAT > Outbound` → confirm LAN traffic is **not** being NATted

**Verify:** `pfctl -s nat` shows no outbound NAT on `$LAN_NET`
**If NAT is on:** Scorebot cannot reach any host individually. Switch to Manual mode and remove the LAN rule.

### 6. Rollback insurance — Min 8-9

Must happen before any rule change.

☐ `Diagnostics > Backup/Restore` → Download configuration → **save to laptop, not the firewall**
☐ Capture the current ruleset:

```
pfctl -sr > /root/rules-t0.txt
```

---

### 7. Apply rules — Min 9-13

## → PATH A (config staged)

☐ `Diagnostics > Backup/Restore` → Restore configuration → upload your pre-filled `config.xml`
☐ Wait for reload

**Verify:** `pfctl -sr | wc -l` shows roughly 20 rules
**If it fails:** fall through to Path B

## → PATH B (no config staged)

Build one alias, then five rules. The port field will not accept a comma list, so the alias is faster than four separate rules.

☐ **Alias first.** `Firewall > Aliases > Ports > Add`
  Name: `SCORED_TCP` — entries: your scored TCP ports

Then `Firewall > Rules`, in this order. Save each, **Apply Changes once at the end.**

| # | Iface | Action | Proto | Source | Dest | Port |
|---|---|---|---|---|---|---|
| 1 | WAN | pass | ICMP echo-req | any | any | |
| 2 | WAN | pass | TCP+UDP | any | `$DNS_HOST` | 53 |
| 3 | WAN | pass | TCP | any | scored hosts | `SCORED_TCP` |
| 4 | LAN | pass | TCP+UDP | any | `$SCOREBOT` | any |
| 5 | WAN | pass | TCP | `$VPN_POOL` | `$FW_WAN_ADDR` | 22, 443 |

☐ Log enabled on every rule
☐ **Apply Changes**

Rule 4 must sit above any egress deny. There are none yet, so its position is safe until Block 2.

**Verify:** `pfctl -sr` lists all five
**If a rule is missing:** you didn't click Apply Changes

### 8. Lift lockdown, verify from outside — Min 13-15

☐ `Firewall > Rules > Floating` → disable FL2, then FL1 → **Apply Changes**
☐ Tell the timer holder it's lifted

From your **VPN-connected laptop**, not from the firewall:

```
ping $FW_WAN_ADDR
dig @$DNS_HOST <your zone>
nc -vz <scored host> <scored port>
```

☐ All three succeed
☐ First change-log entry written

**If ping fails:** rule 1 wrong, or WAN block-private is still checked
**If dig fails:** rule 2 wrong, or BIND is down on `$DNS_HOST` — hand to the Linux lead
**If nc fails:** rule 3 wrong, or the service is down

**Block 1 complete. You are not losing points and you are not locked out. Safe to stop here.**

---

# BLOCK 2 — Minute 15-30

### 9. Start the integrity check — Min 15-16

Runs in the background for several minutes. Red may have planted a webshell during recon.

```
awk -f /root/verify-md5.awk /root/pfsense-2-2-1-usr-local-www-file-list-with-hashes.md5 \
  | grep -v '^OK' > /root/integrity.txt &
```

New-file check, which the hash check cannot catch:

```
cd /usr/local/www
find "$PWD" -type f | awk '
  NR==FNR { eq = index($0, " = "); a[substr($0, 6, eq - 7)]; next }
  !($0 in a) { print "UNLISTED: " $0 }
' /root/pfsense-2-2-1-usr-local-www-file-list-with-hashes.md5 - >> /root/integrity.txt
```

### 10. Full egress ruleset — Min 16-24

From `pfsense/ACL-Spec-v1.md`. Build the port aliases first, then the LAN rules in order.

☐ Aliases: `DNS_PORTS`, `C2_PORTS`, `AD_PORTS`, `SMB_PORTS`, `WINRM_PORTS`
☐ LAN pass rules L4, L5, L6
☐ LAN block rules L7 through L12
☐ **L13 = pass** (Variant A). Do not set it to block today
☐ **Apply Changes**

**Confirm L3 (Scorebot carve-out) sits above L7-L12.** If it doesn't, you are blocking Scorebot.

**Verify:** `pfctl -vvsr` — rule counters should be incrementing
**If services break:** disable L9 first, it's the most likely culprit

### 11. Rescope anti-lockout — Min 24-26

Order matters. Getting this backwards locks you out.

☐ Confirm rule 5 (management from `$VPN_POOL`) works from a **second session**
☐ Only then: `System > Advanced > Admin Access` → check "Disable webConfigurator anti-lockout rule"
☐ **Save**

**Verify:** `pfctl -sr | grep -i anti` returns nothing, and your second session still works
**If locked out:** console → Restore recent configuration

### 12. Start monitoring — Min 26-28

☐ Dedicated window:

```
clog -f /var/log/filter.log
```

**If that prints binary garbage:** use `Status > System Logs > Firewall` in the GUI instead

### 13. Read the integrity results — Min 28-30

```
cat /root/integrity.txt
```

☐ `FAIL` = modified file. `GONE` = deleted. `UNLISTED` = new file, most likely a webshell
☐ Copy anything suspicious to `/root/` before touching it. **Investigate, do not delete**
☐ Log findings

**Minute 30. Defended. Now you can breathe.**

---

## Change log

§6 requires this and Gold can ask for it. It is also your Aug 5 debrief material.

| Time | Change | Why | Verified | Rollback |
|---|---|---|---|---|
| | | | | |
| | | | | |
| | | | | |
| | | | | |

---

## Break glass

| Problem | Fix |
|---|---|
| Locked out of GUI | Console → Restore recent configuration |
| Forgot admin password | Console → Reset webConfigurator password |
| Rules not taking effect | Click **Apply Changes**. Then `/etc/rc.filter_configure` |
| Scored service went down after a rule | Disable the most recent block rule, Apply, retest from the laptop |
| Everything is broken | `Diagnostics > Backup/Restore` → restore the `config.xml` from step 6 |
| Need a block rule to affect a live connection | Add the rule, then `pfctl -F state` **from the console**, not from SSH |

Never run `pfctl -F all` or `pfctl -d`. Both drop pf to pass-all and open the firewall.
