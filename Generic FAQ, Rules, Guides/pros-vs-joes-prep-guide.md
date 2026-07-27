# Pros Vs Joes Prep Guide

Generated: 2026-06-29

## Scope and Source Status

This is a working preparation guide for the classic BSidesLV Pros Vs Joes cyber defense game: two live game days plus a Wednesday debrief/activity day.

The source base is now much better than the first pass. There are still gaps: public writeups give strong service families and game mechanics, but usually do not publish exact VM OS releases, package patch levels, router firmware versions, or full network diagrams. The goal of this guide is to keep high-confidence PvJ information, include the practical lessons from the overview, and clearly mark anything that is inferred, guessed, or still needs organizer confirmation.

Confidence labels used below:

| Label | Meaning |
| --- | --- |
| Confirmed | Comes from the official signup/rules excerpt, the BSidesLV PvJ page, or another direct event source. |
| High confidence | Repeated across multiple PvJ writeups/repos, or stated by a strong PvJ-specific source. Treat as reliable prep guidance. |
| Medium confidence | Appears in one PvJ source, a non-BSidesLV PvJ-style source, or a team repo. Useful, but validate before assuming it applies this year. |
| Assumption / practice target | Reasonable prep extrapolation from common enterprise systems or past PvJ patterns. Not evidence that the 2026 environment will contain that exact thing. |
| Unknown / needs confirmation | Important detail not present in public sources. Ask organizers or confirm from the event packet. |

## Sources Used

- User-provided BSidesLV Pros V Joes registration/rules excerpt, pasted 2026-06-29. Exact event dates below come from this excerpt and should be re-confirmed from the Google Form, Discord, or event packet.
- BSidesLV Pros V Joes page, verified 2026-06-29: https://bsideslv.org/prosvjoes
- Pros V Joes site listed by BSidesLV, but not reachable during this pass: http://prosversusjoes.net/
- System Overlord, Blue Team Player's Guide: https://systemoverlord.com/2015/08/15/blue-team-players-guide-for-pros-vs-joes-ctf/
- System Overlord, 2016 recap: https://systemoverlord.com/2016/08/10/hsc-part-2-pros-versus-joes-ctf.html
- System Overlord, 2017 recap: https://systemoverlord.com/2017/07/31/hacker-summer-camp-2017-pros-vs-joes-ctf.html
- Information Security Analytics, 2018 scoring analysis: https://blog.infosecanalytics.com/2018/08/game-analysis-of-2018-pros-vs-joes-ctf.html
- BSidesLV 2021 after-action transcript: https://allbsides.com/talk/SQQKAwZdRxI.html
- PVJCTF BlueStreak 2021 repo: https://github.com/ezraxander/PVJCTF-BlueStreak2021
- BlueStreak 2021 Linux toolkit: https://github.com/ezraxander/PVJCTF-BlueStreak2021/tree/main/linux
- Ka Wing Ho, Pros Versus Joes CTF 2021: https://kawing-ho.github.io/2021/pros-vs-joes-21/
- ProjectDiscovery, ProsVJoes Capture the Fear: https://projectdiscovery.io/blog/prosvjoes-capture-the-fear
- ip3c4c, first Pros Vs Joes CTF 2023: https://ip3c4c.com/2308_pvj/
- ip3c4c, second Pros Vs Joes CTF 2024: https://ip3c4c.com/2409_pvj2/
- PvJ-all-the-things 2024 repo: https://github.com/t3cht0n1c/PvJ-all-the-things
- Previous winners' notes: https://github.com/t3cht0n1c/PvJ-all-the-things/raw/refs/heads/main/previous_winners_notes.txt
- Past game discussions: https://github.com/t3cht0n1c/PvJ-all-the-things/raw/refs/heads/main/discussions_from_past_games.txt
- BSidesNYC 2025 Pro vs Joes writeup: https://info.theflunky.com/posts/pros-vs-joes-at-bsides-nyc-2025/
- B4FFL3G4P 2025 team experience: https://forgetfulelephant.net/blog/ctf_experience_merged.html
- PvJ RedTools defensive-awareness repo: https://github.com/iDigitalFlame/PvJ-CTF-RedTools/blob/main/BSidesLV-2022/README.md?plain=1
- ICMP backdoor awareness repo: https://github.com/droberson/icmp-backdoor
- NIST SP 800-123, Guide to General Server Security: https://csrc.nist.gov/pubs/sp/800/123/final
- NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy: https://csrc.nist.gov/pubs/sp/800/41/r1/final
- NIST SP 800-61 Rev. 2, Computer Security Incident Handling Guide: https://csrc.nist.gov/pubs/sp/800/61/r2/final
- CIS Controls list: https://www.cisecurity.org/controls/cis-controls-list

## Signup Rules From Provided Excerpt

The user-provided sign-up/rules excerpt confirms the current game model and commitment. During this pass, the public BSidesLV page confirmed that the 2026 calls are open and that the environment uses Windows/Linux systems with web, DNS, mail, obscure systems, and surprises. The public BSidesLV page did not expose the exact date table below, and the linked Pros V Joes site was not reachable during this pass, so re-confirm these dates from the Google Form, Discord, or event packet.

| Date | Event | Meaning for preparation |
| --- | --- | --- |
| Monday, August 3, 2026 | Day 1: full defense | Red Cell attacks your network all day. Your priority is service uptime, host ownership, Red Cell eviction, and preventing re-entry. |
| Tuesday, August 4, 2026 | Day 2: defense and offense | Keep defending your own network while going after other Joe teams. Do not let offense drain the people needed for DNS, firewall, Linux, Windows, and service monitoring. |
| Wednesday, August 5, 2026 | Extended post-game debrief and activities | Bring notes, timelines, IOCs, and lessons learned. This is part of the commitment, not an optional footnote. |

Confirmed game/environment details:

- Joes are split into teams, each with a Pro captain.
- Each team gets its own network to defend.
- The networks include services, servers, and desktops common to an organization.
- The environment is isolated inside the Gaming Grid.
- Players connect over VPN.
- Personal machines should not be in the line of fire if rules are followed.
- The environment is under active construction and will include surprises.
- Blue-team networks will be a mix of Windows and Linux.
- Expected services include typical internet services such as web, DNS, and mail, plus obscure systems and services.
- For Blue Pros, the mission is to help secure services and systems, find Red Cell, expel them, and keep them from getting back in.
- For two days, players attack and defend live networks, breaking into other teams' systems to steal flags.
- Pros are expected to be courteous and teach Joes throughout the event.

## Technical Requirements

Confirmed from the sign-up page:

- Bring a laptop.
- The laptop must connect to the Pros V Joes game environment through VPN.
- Work equipment is strongly discouraged because corporate hardening can interfere with installing or running required VPN software.

Prep checklist for your laptop:

- Use a personal or dedicated competition laptop if possible.
- Confirm you have local admin rights.
- Make sure VPN clients can be installed and network adapters can be added.
- Bring charger, spare cable, USB Ethernet adapter if useful, and privacy screen.
- Pre-stage offline notes, approved scripts, SSH client, terminal, browser, password manager, and text editor.
- Avoid relying on cloud-only notes or tools in case conference network or VPN routing gets weird.
- Do not expose local services from your laptop into the Gaming Grid unless rules explicitly allow it.

## Open Questions To Resolve Before Game Day

Ask the organizers or pull from the official rules as soon as possible:

- What is this year's exact scoring window for day one and day two?
- When does scoring start relative to team access and red team access?
- Are scoring checks run from fixed IPs, a scoring subnet, or changing/randomized source IPs?
- Are teams allowed to block source ranges, geoblock, rate-limit, or temporarily disable services?
- Does the scoreboard penalize downtime only, compromise only, or both?
- Are outbound internet access and package installs allowed?
- Are teams allowed to bring scripts, binaries, containers, offline packages, or reference notes?
- Are default credentials part of the game or are credentials given at kickoff?
- Are there required business users that must not be disabled?
- Are there required injects such as adding users, hosting a file, setting up email, or changing DNS?

## Classic BSidesLV Flow

Use this as the working model:

| Phase | Main objective | Practical priority |
| --- | --- | --- |
| Before start | Prep notes, roles, scripts, keys, credential tracking, comms. | Rehearse the first-hour plan and make sure every tool is practiced. |
| Monday, August 3, 2026: Day 1 opening | Take ownership of systems under active Red Cell attack. | Inventory, preserve scored paths, secure SSH/users, stabilize DNS/firewall, hunt obvious beacons. |
| Monday, August 3, 2026: Day 1 midgame | Reduce Red persistence while keeping services up. | Work host by host; do not let cleanup break Scorebot, DNS, ICMP, mail, or web. |
| Tuesday, August 4, 2026: Day 2 | Continue defense while also attacking other Joe teams. | Keep service defense staffed; any offensive work should not starve DNS/firewall/Linux monitoring. |
| Wednesday, August 5, 2026: debrief | Learn from staff, Red Cell, Pros, and other teams. | Bring clean notes, incident timelines, IOCs, what worked, what failed, and questions. |

Personal takeaway for your Linux role: be the person who can rapidly answer "what is this host, what does it score, who can access it, what is talking out, and what will break if I touch it?"

## PvJ Source Inventory

| Source | What it adds to prep |
| --- | --- |
| System Overlord Blue Team guide | Baseline PvJ strategy: scoring, day-one defense, day-two blue-on-blue offense, firewall rules, passwords, SSH keys, Nmap baselines, and service-scoring gotchas. |
| System Overlord 2016 recap | First hour matters. Poor coordination left systems untouched, and blocking ICMP caused scored services to show down. |
| System Overlord 2017 recap | DNS/BIND is a recurring crown jewel. A BIND 9 issue was used to break DNS, which prevented Scorebot from reaching services. |
| Information Security Analytics 2018 | Scoring categories included host uptime, beacons, flags, and tickets. Self-inflicted downtime during remediation caused compounded score loss. |
| BSidesLV 2021 after-action | Red Cell gets early access and uses persistence, C2, web shells, privilege escalation, and Linux/web persistence. |
| PVJCTF BlueStreak 2021 | DNS and Scorebot dependency, pfSense priority, Linux tooling, and three malware levels: obvious files/outbound connections, hidden scripts/PHP, and low-level rootkits. |
| BlueStreak Linux toolkit | Practical Linux triage commands around LinEnum, `lsof`, `netstat`, sudoers, processes, passwd/shadow, cron, logs, open files, and UID 0 users. |
| blog_wingz 2021 | Linux lessons around bogus binaries, immutable files via `chattr`, `pstree`, `ss -tupn`, beacon identification, and aggressive tool/log/service-binary cleanup by Red. |
| ProjectDiscovery | Confirms the two-day flavor and mixed Windows/Linux defense against professional attackers. |
| ip3c4c 2023 | Good chaos model: shared data repository, role organization, Red persistence, and keeping the approach simple. |
| ip3c4c 2024 | Modern scale and services: subteams, Discord tradeoffs, Linux admins, LinPEAS, 25 servers, Ubuntu services, mail, Kubernetes, puzzles, DNS/firewall failures. |
| PvJ-all-the-things 2024 | Concrete game plan: credential tracking, SSH keys, authorized keys cleanup, cron/systemd timers, active connections, processes, web shells, `/tmp`, `.bashrc`, service scripts, and "do not trust binaries." |
| Previous winners' notes | Automation, memory scanning, BIND focus, local host firewalls, persistent patching, PSSH, iptables automation, SSH private keys, and one fast script per box. |
| Past game discussions | Defensive paranoia: modified `ls`/`cat`/package managers spawning C2, suspicious sudoers for `www-data`/`apache`/`httpd`, cron jobs restoring web shells, malicious `ld.so.preload`, and C2 hidden in TLS. |
| BSidesNYC 2025 | Fast ownership, default creds, mapping, Linux UID 0 account problems, parallel remediation, and practicing Ansible/remote tools before game day. |
| B4FFL3G4P 2025 | Mail/Postfix, BIND9, user management, universal SSH keys, process/network monitoring, IOC collection, auth logs, Wazuh, and the rule tension around service accessibility. |
| PvJ RedTools | Defensive awareness of expected red-side classes: userland hooking, user-add persistence, privilege/elevation tooling, implants, beacons, and web shells. |
| ICMP backdoor repo | Awareness that ICMP may be used for unusual backdoor behavior, while PvJ scoring has also depended on ICMP reachability. Do not treat ICMP as simply safe or unsafe. |

## Overview Lessons Carried Into This Guide

These are the strongest lessons from `overview.md`, with confidence separated from prep judgment.

| Lesson | Confidence | Prep action |
| --- | --- | --- |
| Have a real first-hour plan. | High confidence | The 2016 recap says the team prepared hardening scripts and a first-hour plan, but still suffered when coordination slipped. Rehearse the opening sequence before game day. |
| Assign ownership immediately. | High confidence | Multiple sources converge on fast role splits: Linux, Windows, DNS, firewall, web/app, injects, and documentation. |
| Keep one shared inventory and credential source of truth. | High confidence | Record hosts, services, owners, passwords, SSH keys, service dependencies, and risky changes in one place. |
| Preserve service uptime while hardening. | High confidence | The 2018 scoring analysis and later writeups show that self-inflicted downtime can cost more than a partial compromise. |
| Treat DNS and firewall as crown jewels. | High confidence | DNS/Scorebot dependency, BIND issues, pfSense priority, and firewall outages recur across the source set. |
| Coordinate SSH keys and password-auth changes. | High confidence | SSH keys are useful, but disabling passwords before team keys, scoring accounts, or organizer access are understood can strand people or break checks. |
| Use local host firewalls when rules allow. | Medium to high confidence | Prior winners called host firewalls valuable, but exact anti-Red filtering rules and scoring paths must be confirmed each year. |
| Practice parallel remediation before the event. | High confidence | Sources call out PSSH, Ansible, scripts, and the pain of trying to parse/run one-liners under pressure without rehearsal. |
| Hunt persistence, not just malware files. | High confidence | Repeated persistence locations include cron, systemd timers, shell startup files, authorized keys, sudoers, UID 0 accounts, modified binaries, `ld.so.preload`, web shells, and rootkits. |
| Keep the approach simple under chaos. | High confidence | Multiple player writeups emphasize that practiced basics beat elaborate tools that are not already muscle memory. |

Common failure patterns from the overview:

| Failure pattern | Confidence | Avoidance rule |
| --- | --- | --- |
| Poor coordination leaves machines untouched. | High confidence | Assign owners within minutes and keep a visible host tracker. |
| Blocking scoring dependencies breaks points. | High confidence | Do not block ICMP, DNS, service accounts, or scoring paths unless the current rules and scoreboard behavior are known. |
| Blindly changing scored credentials breaks checks. | High confidence | Identify scoring accounts before password rotation or account lockdown. |
| Reusing one team password everywhere spreads compromise. | High confidence | Use unique passwords or a coordinated key strategy. |
| Trusting binaries on compromised hosts hides persistence. | High confidence | Cross-check with package verification, hashes, alternate tools, `/proc`, and known-good references. |
| Unrehearsed tools slow people down. | High confidence | Practice the exact scripts and commands you plan to run. |
| DNS/firewall updates without rollback cause outages. | High confidence | Back up configs, assign an owner, validate changes, and keep rollback steps ready. |
| Trying to fully "win" against Red can lose the service game. | High confidence | Prioritize keeping required services green while reducing unauthorized access. |

## Technical Themes by Confidence

These are the strongest recurring items from the PvJ-specific notes. The confidence level tells you whether to treat something as an event fact, a repeated pattern, or a prep target.

| Category | Confidence | Evidence | Prep meaning |
| --- | --- | --- | --- |
| Operating systems | Confirmed for Windows/Linux mix; medium for Ubuntu specifically | Signup rules confirm a Windows/Linux mix; 2024 notes mention Ubuntu services. | You need repeatable Linux triage, but the team needs Windows/AD ownership too. |
| Workstations/desktops | Confirmed | Signup rules confirm desktops common to an organization, not only servers. | Expect endpoint-style issues: users, local admin, shares, RDP/SSH, browser artifacts, scheduled tasks, and persistence. |
| DNS | High confidence | Signup rules mention DNS; multiple writeups mention BIND, BIND 9/BIND9, and Scorebot dependency. | DNS is a crown jewel. Breaking DNS can make healthy services score down. |
| Firewall/router | High confidence for firewall importance; medium for pfSense specifically | pfSense is specifically called out in 2021 notes; firewall outages appear in 2024 lessons. | Firewall changes need an owner, backups, and rollback. Do not improvise big firewall updates mid-game. |
| Mail | Confirmed for mail service family; medium for Postfix specifically | Signup rules mention mail; Postfix appears in recent writeups. | Know basic Postfix checks, logs, queue inspection, open-relay risk, and how not to break scoring. |
| Web | Confirmed for web service family; high confidence for web-shell risk | Signup rules mention web; past writeups mention hidden PHP, web shells, web persistence, Apache/httpd/www-data. | Webroot diffing, suspicious PHP search, permissions, and service validation are high-value. |
| SSH | High confidence | Multiple sources mention SSH keys, authorized keys cleanup, password-auth timing, and private-key strategy. | Keys are powerful, but disabling passwords too early can strand teammates or break required access. |
| Containers/app services | Medium confidence | Kubernetes is mentioned in 2024 services only. | Be ready to identify Docker/Kubernetes quickly, but do not assume containers are guaranteed this year. |
| Monitoring/logging | Medium to high confidence | Auth logs, IOC collection, and process/network monitoring recur; Wazuh appears in one 2025 writeup. | Lightweight monitoring matters; noisy or unfamiliar tooling can waste time. |
| Persistence | High confidence | Cron, systemd timers, `.bashrc`, `.profile`, authorized_keys, UID 0 users, sudoers, `ld.so.preload`, modified binaries, web shells, and rootkits appear across sources. | Hunt persistence broadly. Do not assume removing one file means the host is clean. |
| Network oddities | High confidence for ICMP caution; medium for ICMP backdoor likelihood | ICMP scoring dependency is reported in PvJ notes; the ICMP backdoor repo is defensive-awareness context. | Do not block ICMP blindly; correlate ICMP with processes/pcaps when suspicious. |
| Tools | Medium confidence | LinEnum, LinPEAS, PSSH, Ansible/remote tools, iptables automation, and memory scanning appear in team notes. | Practice before game day. Unrehearsed tools become drag under pressure. |

## Version-Specific Inventory

Public notes contain sparse exact versioning. This is the version-specific inventory available from your current source set:

| Item | Confidence | Notes |
| --- | --- | --- |
| BIND 9 / BIND9 | High confidence | System Overlord 2017 mentions a BIND 9 bug affecting DNS/Scorebot reachability; 2025 notes mention BIND9. |
| pfSense | Medium confidence | BlueStreak 2021 calls out DNS and pfSense as top priorities. Treat firewall importance as high confidence, but pfSense itself as event-specific until confirmed. |
| Postfix | Medium confidence | B4FFL3G4P 2025 mentions mail/Postfix. Mail is confirmed as a service family; Postfix is not guaranteed. |
| Ubuntu | Medium confidence | ip3c4c 2024 mentions Ubuntu services, but not exact Ubuntu release numbers. |
| Kubernetes | Medium confidence | ip3c4c 2024 mentions Kubernetes among services, without exact version. |
| Windows and Linux | Confirmed | The signup rules state the Blue Team networks will be a mix of Windows and Linux. Exact Windows Server or Linux distro versions are not published. |
| Web, DNS, mail | Confirmed | The signup rules explicitly name typical internet services including web, DNS, and mail. |
| Servers and desktops | Confirmed | The signup rules say each network includes services, servers, and desktops common to an organization. |
| Apache/httpd/www-data | Medium confidence | Past-game discussions mention web/service users like `www-data`, `apache`, and `httpd`; this is more about expected web stacks than exact versions. |
| Wazuh | Medium confidence | B4FFL3G4P 2025 mentions Wazuh as monitoring/logging context, not necessarily a scored service. |

Gaps to keep open in your inventory spreadsheet:

- Exact Linux distro releases.
- Exact Windows Server versions.
- Exact pfSense/OPNsense version.
- Exact router/network OS if not pfSense.
- Exact BIND, Postfix, Apache/nginx, PHP, Docker, Kubernetes, database, and application versions.

## Practice Watchlist, Not Confirmed Inventory

Assumption / practice target: practice version discovery and hardening for these because they match the public PvJ pattern or common enterprise environments. This is not a claim that the 2026 environment will contain these exact platforms or versions.

| Area | Practice targets | Why it matters |
| --- | --- | --- |
| Ubuntu Server | 18.04, 20.04, 22.04, 24.04 | Different `netplan`, `ufw`, package names, PHP versions, and service paths. |
| Debian | 10, 11, 12 | Common base for web, DNS, mail, and appliance-like VMs. |
| RHEL family | CentOS 7, CentOS Stream, Rocky/Alma 8 and 9 | `firewalld`, SELinux, `dnf/yum`, Apache path differences. |
| Windows Server | 2012 R2, 2016, 2019, 2022 | AD, DNS, IIS, file shares, GPO, event logs. |
| BSD/appliance | pfSense, OPNsense, FreeBSD | Firewall/router web UI, NAT, pf rules, config backups. |
| Network OS | Cisco IOS/IOS XE, VyOS, MikroTik RouterOS | Interfaces, ACLs, NAT, routing, management services. |
| Web servers | Apache 2.4, nginx 1.x, IIS | Virtual hosts, TLS, modules, directory permissions, access logs. |
| App stacks | PHP 7.x/8.x, Node.js, Python, Java/Tomcat | Web app dependency risk and service manager differences. |
| Databases | MySQL/MariaDB, PostgreSQL, MSSQL | Bind address, local users, app credentials, backups. |
| Directory/auth | OpenLDAP, Samba, AD DS, Kerberos | Avoid breaking auth while removing unauthorized access. |
| Mail | Postfix, Exim, Dovecot, Exchange | Mail checks are fragile; understand ports and queue behavior. |
| DNS | BIND, Unbound, Windows DNS | Zone correctness matters; blocking DNS can cascade failures. |
| File sharing | Samba, NFS, Windows SMB | Common credential and permissions surface. |
| Containers | Docker, Compose, Kubernetes light installs | Hidden services and persistence can live in containers. |

## Fast Version Discovery Commands

Run these early and copy output into your notes.

```bash
date -Is
hostnamectl
cat /etc/os-release
uname -a
ip -brief addr
ip route
resolvectl status 2>/dev/null || cat /etc/resolv.conf
```

Service versions:

```bash
sshd -V 2>&1 || /usr/sbin/sshd -V 2>&1
apache2 -v 2>/dev/null || httpd -v 2>/dev/null
nginx -v 2>&1
php -v
python3 --version
node --version
mysql --version || mariadb --version
psql --version
named -v
postconf mail_version
dovecot --version
smbd -V
docker version --format '{{.Server.Version}}' 2>/dev/null || docker version
```

Firewall state:

```bash
ufw status verbose 2>/dev/null
firewall-cmd --state 2>/dev/null
firewall-cmd --list-all 2>/dev/null
nft list ruleset 2>/dev/null
iptables-save 2>/dev/null
ip6tables-save 2>/dev/null
```

Router/firewall appliances:

```text
Cisco:     show version, show running-config, show ip interface brief, show access-lists
VyOS:      show version, show configuration, show interfaces, show firewall
pfSense:   Diagnostics > Backup & Restore, Status > Interfaces, Firewall > Rules
OPNsense:  System > Configuration > Backups, Interfaces > Overview, Firewall > Rules
```

## Scoring Model Breakdown

You need the real rulebook for exact scoring, but the PvJ-specific sources point to these buckets:

| Score bucket | What earns points | What loses points |
| --- | --- | --- |
| Host/service uptime | Required hosts and services respond to Scorebot. | Ports closed, app broken, DNS wrong, ICMP blocked if Scorebot needs it, firewall outage, broken routing. |
| Service integrity/flags | Expected service content, flags, banners, credentials, or app behavior remain correct. | Defacement, changed flags, missing service banners, wrong DNS/mail/web behavior. |
| Beacons/compromise | Red-team beacons and persistence are removed or suppressed without breaking service. | Active beacons, C2, web shells, UID 0 backdoors, rootkits, recurring persistence. |
| Tickets/injects | Business tasks and reports are completed accurately and on time. | Missed tickets, incomplete proof, poor documentation, changes that violate business needs. |
| Rules/policy | Team follows allowed tooling, network boundaries, and game-specific constraints. | Blocking prohibited traffic, attacking out of bounds, using banned tools, unsafe offensive actions. |

PvJ-specific scoring gotchas from the notes:

- DNS can be part of the scoring path. If Scorebot depends on DNS, DNS failure can make other healthy services score down.
- ICMP has mattered before. A 2016 firewall mistake blocking ICMP caused services to score down, and BlueStreak notes warn not to block ICMP when it is required for scoring.
- Scorebot may use service credentials. Changing scored account passwords blindly can make services fail even though the daemon is running.
- Self-inflicted downtime compounds. The 2018 analysis specifically called out teams losing score while trying to remediate beacons.
- Firewall and DNS outages can be catastrophic. 2024 notes describe a firewall update/revert problem where traffic stopped and services stopped scoring.

## Firewall Strategy: Should You Block Everything First?

High-confidence recommendation: no, not as a default plan. The exact allowlist, scoring sources, and allowed filtering rules are unknown / need confirmation for the current event.

Blocking everything can buy time, but it can also zero out service availability, break injects, hide whether a service is healthy, and break Scorebot dependencies. PvJ writeups specifically warn about ICMP, DNS, firewall, and service-account mistakes causing score loss.

Prefer this sequence:

1. Identify required services, scoring source IPs, DNS dependency, ICMP expectations, team management IPs, and business user paths.
2. Back up pfSense/firewall config before changes.
3. Apply default-deny inbound at the edge only after allowlisting required scoring and business traffic.
4. Restrict management ports such as SSH/RDP/WinRM to team IPs.
5. Keep required service ports open to required scoring/business sources.
6. Keep DNS and required ICMP reachable if the rules or prior scoring behavior require them.
7. Tighten outbound traffic in phases: DNS, NTP, package repos if allowed, then app-specific egress.
8. Quarantine individual hosts only when compromise risk is worse than the service loss.

Use a full block only as a timed emergency action:

- Red team is already active and scoring has not started.
- You have proof of active compromise and cannot isolate a single path.
- The rules explicitly allow downtime as a valid trade.
- Your team has a timer, owner, and rollback plan.

Suggested emergency cap: 5 to 10 minutes, then move to allowlisted service restoration.

The better first move is usually "deny management exposure and known-bad egress, preserve scored paths, then tighten per host."

## Firewall Allowlist Template

Customize this per box. Do not paste blindly.

```text
Inbound:
  Allow scoring subnet to required service ports.
  Allow business subnet to required business ports.
  Allow team subnet to SSH/admin ports.
  Deny internet or untrusted ranges to management ports.
  Deny everything else inbound.

Outbound:
  Allow DNS to approved resolver.
  Allow NTP to approved time source.
  Allow package repositories only if updates are allowed.
  Allow app-specific egress only when required.
  Deny or log suspicious outbound connections.

Logging:
  Log denied management attempts.
  Log unusual outbound attempts.
  Avoid flooding logs so badly that the box suffers.
```

## Privacy and Shoulder-Surfing Tips

Fast wins:

- Put high-value operators with their backs to a wall or corner.
- Use privacy filters on laptops handling credentials, scoring dashboards, or exploit notes.
- Lower brightness enough that side viewing is harder but not so low that the operator struggles.
- Keep password managers and terminal prompts on private screens, not shared monitors.
- Do not type passwords into visible terminals. Use masked prompts, password managers, or copy from a private source.
- Use short-lived paper notes for credentials, face down when not used, then destroy them.
- Keep a designated "public display" for scoreboard, chat, and task tracking.
- Lock screens when stepping away, even inside the team area.
- Avoid saying credentials, hostnames, or strategy out loud near mixed teams.
- Use role names in open speech: "mail lead," "firewall lead," "Linux 2," not secret values.

Privacy screen buying checklist:

- Match exact laptop diagonal size and aspect ratio.
- Choose magnetic or slide-mount filters if you will remove them often.
- Matte filters reduce glare but can make small text fuzzier.
- Test at 30 to 45 degrees from both sides.
- Bring spare adhesive tabs, microfiber cloth, and tape.
- Practice with the filter before competition day; privacy screens change brightness and color.

## Linux Guide: Operating Principles

The goal is not to make the box "secure" in the abstract. The goal is to keep scored services working while removing unauthorized access and reducing attack surface.

Rules:

- Read the rules and host brief before making changes.
- Take a baseline before edits.
- Change one risky thing at a time.
- Keep a rollback path for firewall, SSH, DNS, web, and mail changes.
- Do not disable unknown users until you know whether they are business users, service accounts, or scoring accounts.
- Do not run full upgrades unless rules and time allow it.
- Prefer service-specific fixes over broad destructive cleanup.
- Log what you changed, when, and why.

## Linux First 10 Minutes

Assign one person per box if possible.

```bash
sudo -v
mkdir -p ~/pvj-notes
date -Is | tee ~/pvj-notes/start-time.txt
hostnamectl | tee ~/pvj-notes/host.txt
cat /etc/os-release | tee -a ~/pvj-notes/host.txt
ip -brief addr | tee ~/pvj-notes/network.txt
ip route | tee -a ~/pvj-notes/network.txt
ss -tulpn | tee ~/pvj-notes/listening-ports.txt
systemctl --type=service --state=running | tee ~/pvj-notes/running-services.txt
```

Then answer:

- What is this host supposed to do?
- Which ports are listening?
- Which ports are scored?
- Which users are allowed?
- Which services can be safely stopped?
- Where are logs?
- Is the box already beaconing or being accessed?

## Linux Opening Sweep From Overview

High-confidence prep guidance: your first Linux job is not to harden everything. It is to understand what the host is, what it scores, who can access it, what is listening, what is talking out, what persistence exists, and what must not break.

Use this order before remediation:

1. Identify host, IPs, routes, DNS, time, and OS.
2. Identify scored or important services.
3. Snapshot users, sudoers, UID 0 accounts, and SSH keys.
4. Snapshot network listeners and outbound connections.
5. Snapshot processes and parent/child relationships.
6. Snapshot persistence: cron, systemd, timers, and shell startup files.
7. Snapshot suspicious writable/temp/web locations.
8. Snapshot logs and recent auth events.
9. Hash or record key files before changing them.
10. Start cleanup and hardening only after you know the blast radius.

Commands from the overview that are worth having at your fingertips:

```bash
hostname -f 2>/dev/null || hostname
date -u
whoami
id
uname -a
cat /etc/os-release 2>/dev/null
uptime
```

```bash
ip -br addr
ip route
ip neigh
cat /etc/resolv.conf
ss -tulpen
ss -tanp
lsof -nP -iTCP -iUDP 2>/dev/null
```

```bash
ps auxwwf
pstree -ap 2>/dev/null
systemctl --type=service --state=running --no-pager 2>/dev/null
systemctl list-timers --all --no-pager 2>/dev/null
```

```bash
awk -F: '$3==0 {print}' /etc/passwd
cat /etc/passwd
cat /etc/group
grep -R "NOPASSWD\|ALL=(ALL" /etc/sudoers /etc/sudoers.d 2>/dev/null
find /root /home -path '*/.ssh/authorized_keys' -type f -exec sh -c 'echo "=== $1"; sed -n "1,120p" "$1"' sh {} \; 2>/dev/null
```

```bash
crontab -l 2>/dev/null
for u in $(cut -d: -f1 /etc/passwd); do crontab -u "$u" -l 2>/dev/null | sed "s/^/[cron:$u] /"; done
ls -la /etc/cron* /var/spool/cron /var/spool/cron/crontabs 2>/dev/null
```

```bash
find /tmp /var/tmp /dev/shm -maxdepth 3 -ls 2>/dev/null
find /var/www /srv /opt -maxdepth 4 -type f -mtime -7 -ls 2>/dev/null
last -a | head -50
lastlog | grep -v "Never logged in" 2>/dev/null
journalctl --since "-2 hours" --no-pager 2>/dev/null | tail -200
grep -R "Accepted\|Failed\|sudo\|session opened\|session closed" /var/log/auth.log /var/log/secure 2>/dev/null | tail -200
```

Companion tool: `outputs/linux-pvj-recon.sh` is the local read-only-ish recon snapshot script. Assumption / practice target: it should be tested in your own Linux lab before game day, and only run during the event if scripts are allowed by the current rules.

## Linux Discovery Checklist

Identity and OS:

```bash
hostnamectl
cat /etc/os-release
uname -a
uptime
timedatectl
who
w
last -a | head -50
```

Network:

```bash
ip -brief addr
ip route
ss -tulpn
ss -tunap
arp -an 2>/dev/null || ip neigh
resolvectl status 2>/dev/null || cat /etc/resolv.conf
```

Processes and services:

```bash
ps auxww --forest
systemctl --type=service --state=running
systemctl --failed
systemctl list-timers --all
crontab -l 2>/dev/null
sudo ls -la /etc/cron.* /var/spool/cron /var/spool/cron/crontabs 2>/dev/null
```

Users and auth:

```bash
getent passwd
getent group
awk -F: '($3 == 0) {print}' /etc/passwd
awk -F: '($2 == "" || $2 == "!" || $2 == "*") {print $1 ":" $2}' /etc/shadow 2>/dev/null
sudo ls -la /root/.ssh /home/*/.ssh 2>/dev/null
sudo find /root /home -name authorized_keys -o -name config 2>/dev/null
sudo grep -R "PermitRootLogin\|PasswordAuthentication\|AllowUsers\|AllowGroups" /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null
```

Packages and updates:

```bash
dpkg -l 2>/dev/null | tee ~/pvj-notes/packages-dpkg.txt
rpm -qa 2>/dev/null | tee ~/pvj-notes/packages-rpm.txt
apt list --upgradable 2>/dev/null | tee ~/pvj-notes/upgradable-apt.txt
dnf check-update 2>/dev/null | tee ~/pvj-notes/upgradable-dnf.txt
```

Persistence and suspicious paths:

```bash
sudo find / -perm -4000 -type f 2>/dev/null | tee ~/pvj-notes/suid.txt
sudo getcap -r / 2>/dev/null | tee ~/pvj-notes/capabilities.txt
sudo find /tmp /var/tmp /dev/shm -xdev -type f -ls 2>/dev/null | tee ~/pvj-notes/temp-files.txt
sudo find /etc/systemd/system /lib/systemd/system -type f -mtime -30 2>/dev/null | tee ~/pvj-notes/recent-systemd.txt
```

Logs:

```bash
journalctl -p warning -n 200 --no-pager
journalctl --since "1 hour ago" --no-pager
sudo tail -n 100 /var/log/auth.log 2>/dev/null
sudo tail -n 100 /var/log/secure 2>/dev/null
sudo tail -n 100 /var/log/syslog 2>/dev/null
```

## Linux Hardening Priority Order

1. Preserve scored service availability.
2. Lock down remote administration.
3. Rotate known/default credentials.
4. Remove unauthorized users and keys.
5. Enable host firewall with required allowlist.
6. Fix obvious vulnerable service configs.
7. Hunt persistence.
8. Improve logging and monitoring.
9. Patch carefully if allowed.
10. Document and report.

## SSH Hardening

Baseline first:

```bash
sudo cp -a /etc/ssh/sshd_config ~/pvj-notes/sshd_config.backup
sudo sshd -t
```

High-value settings:

```text
PermitRootLogin no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
AllowUsers <approved users>
```

Only set `PasswordAuthentication no` if keys are confirmed working and rules allow it. In many competitions, password auth may be needed for injects or organizer access.

Validate and reload:

```bash
sudo sshd -t && sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd
```

Keep one existing SSH session open while testing a new login.

## User and Credential Hardening

Inventory:

```bash
getent passwd | sort
awk -F: '($3 >= 1000 || $3 == 0) {print}' /etc/passwd
sudo awk -F: '($2 == "" ) {print $1}' /etc/shadow
sudo find /root /home -name authorized_keys -print -exec sed -n '1,5p' {} \; 2>/dev/null
```

Actions:

- Change known/default passwords for approved users.
- Lock unknown human users only after checking rules and business requirements.
- Remove unauthorized SSH keys.
- Remove UID 0 backdoor users.
- Check sudoers and sudoers.d.

Commands:

```bash
sudo passwd <user>
sudo passwd -l <unauthorized_user>
sudo usermod -L <unauthorized_user>
sudo deluser <user> sudo 2>/dev/null || sudo gpasswd -d <user> wheel
sudo visudo -c
sudo ls -la /etc/sudoers.d
```

## Host Firewall Examples

Ubuntu UFW example:

```bash
sudo ufw status verbose
sudo ufw default deny incoming
sudo ufw default deny routed
sudo ufw allow from <team_subnet> to any port 22 proto tcp
sudo ufw allow from <scoring_subnet> to any port 80 proto tcp
sudo ufw allow from <scoring_subnet> to any port 443 proto tcp
sudo ufw enable
sudo ufw status numbered
```

RHEL firewalld example:

```bash
sudo firewall-cmd --state
sudo firewall-cmd --get-active-zones
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<team_subnet>" port port="22" protocol="tcp" accept'
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --reload
sudo firewall-cmd --list-all
```

Raw nftables idea:

```text
Default drop inbound.
Allow established,related.
Allow loopback.
Allow team subnet to SSH.
Allow scoring subnet to scored service ports.
Log and drop the rest.
```

Do not deploy raw firewall rules without a console or rollback timer.

## Web Server Hardening

Discovery:

```bash
apache2ctl -S 2>/dev/null || httpd -S 2>/dev/null
nginx -T 2>/dev/null | head -200
sudo find /var/www -maxdepth 3 -type f | head -100
sudo find /var/www -type f -name '*.php' | head -100
```

Actions:

- Back up virtual host configs.
- Remove default/test sites only if not scored.
- Disable directory listing.
- Check web root ownership and write permissions.
- Ensure app config files are not world-readable.
- Check upload directories for executable scripts.
- Confirm required scoring content still works.

Common checks:

```bash
sudo grep -R "Options Indexes" /etc/apache2 /etc/httpd 2>/dev/null
sudo find /var/www -type d -perm -0002 -ls 2>/dev/null
sudo find /var/www -type f -perm -0002 -ls 2>/dev/null
sudo find /var/www -type f \( -name '*.php' -o -name '*.jsp' -o -name '*.aspx' \) -mtime -14 -ls 2>/dev/null
```

## Database Hardening

Discovery:

```bash
ss -tulpn | grep -E ':(3306|5432|1433)\b'
mysql --version 2>/dev/null || mariadb --version 2>/dev/null
psql --version 2>/dev/null
```

Actions:

- Confirm which app depends on the database.
- Back up configs before changing bind addresses.
- Remove anonymous/default users if present.
- Rotate database passwords only if you can update the app config immediately.
- Prefer binding to localhost if the app is local.
- Do not break remote scoring if database itself is a scored service.

## DNS Hardening

Discovery:

```bash
named -v 2>/dev/null
sudo named-checkconf 2>/dev/null
sudo find /etc/bind /var/named -type f 2>/dev/null
ss -tulpn | grep ':53'
```

Actions:

- Confirm expected zones and records.
- Disable recursion for untrusted clients unless recursion is required.
- Allow zone transfers only to approved secondaries.
- Keep DNS open to scoring/business sources if it is scored.

## Mail Hardening

Discovery:

```bash
postconf -n 2>/dev/null
dovecot -n 2>/dev/null
mailq 2>/dev/null || postqueue -p 2>/dev/null
ss -tulpn | grep -E ':(25|465|587|110|143|993|995)\b'
```

Actions:

- Do not close mail ports until you know scoring requirements.
- Check open relay risk.
- Restrict admin interfaces.
- Preserve local delivery and required test accounts.
- Watch mail logs during scoring checks.

Useful logs:

```bash
sudo tail -f /var/log/mail.log 2>/dev/null
sudo tail -f /var/log/maillog 2>/dev/null
```

## Samba and File Sharing

Discovery:

```bash
smbd -V 2>/dev/null
testparm -s 2>/dev/null
ss -tulpn | grep -E ':(139|445)\b'
sudo pdbedit -L 2>/dev/null
```

Actions:

- Confirm which shares are required.
- Remove guest write unless required.
- Tighten share paths and file permissions.
- Do not break business users.

## Containers

Discovery:

```bash
docker ps -a 2>/dev/null
docker images 2>/dev/null
docker compose ps 2>/dev/null
sudo find / -name docker-compose.yml -o -name compose.yaml 2>/dev/null
```

Actions:

- Treat containers as live services.
- Check exposed ports.
- Check mounted host paths.
- Check container restart policies.
- Do not delete containers until you know what they serve.

## Persistence Hunt

Check:

```bash
sudo find /etc/systemd/system /lib/systemd/system -type f -mtime -30 -ls 2>/dev/null
systemctl list-timers --all
sudo ls -la /etc/cron.d /etc/cron.hourly /etc/cron.daily /var/spool/cron /var/spool/cron/crontabs 2>/dev/null
sudo find /root /home -name authorized_keys -ls 2>/dev/null
sudo find / -perm -4000 -type f 2>/dev/null
sudo getcap -r / 2>/dev/null
sudo find /etc/profile.d /etc/ld.so.preload /etc/rc.local -maxdepth 1 -type f -ls 2>/dev/null
```

Look for:

- Recently modified systemd services.
- Cron jobs using `curl`, `wget`, `nc`, `bash -i`, `python -c`, or unknown binaries.
- SSH keys you did not place.
- UID 0 users besides root.
- World-writable scripts executed by privileged services.
- Suspicious SUID binaries outside normal paths.
- Unexpected capabilities like `cap_setuid+ep`.

## Beacon, Web Shell, and Binary-Trust Triage

High-confidence prep guidance: prior PvJ sources repeatedly mention beacons, C2, web shells, modified tools, and persistence that comes back after obvious cleanup. Use these checks to investigate before deleting.

Network and process triage:

```bash
ss -tulpen
ss -tanp
lsof -nP -iTCP -iUDP 2>/dev/null
```

Investigate suspicious PIDs:

```bash
PID=1234
readlink -f /proc/$PID/exe
ls -la /proc/$PID/exe
tr '\0' ' ' < /proc/$PID/cmdline; echo
pstree -sp $PID
lsof -p $PID 2>/dev/null | head -100
```

Look especially for:

```text
Outbound connections to unexpected hosts
Long-running shell/perl/python/php processes
Processes running from /tmp, /var/tmp, /dev/shm, /var/www, or /opt
Service-looking names with strange paths
Listeners that do not match scored services
Open deleted files from lsof +L1
```

Web shell sweep:

```bash
find /var/www /srv /opt -maxdepth 5 -type f -mtime -14 -ls 2>/dev/null
grep -RInE 'eval\s*\(|base64_decode\s*\(|shell_exec\s*\(|system\s*\(|passthru\s*\(|proc_open\s*\(|popen\s*\(|assert\s*\(' /var/www /srv /opt 2>/dev/null | head -500
find /var/www /srv /opt -type f \( -name "*.php" -o -name "*.phtml" -o -name "*.phar" -o -name "*.asp" -o -name "*.aspx" \) -ls 2>/dev/null
```

Do not delete first. Copy suspicious files, note paths, check service health, and coordinate with the service owner or captain before replacing anything.

"Do not trust binaries" checks:

```bash
for b in ls cat ps ss netstat lsof find bash sh apt yum dnf rpm dpkg; do
  p=$(command -v "$b" 2>/dev/null) || continue
  echo "=== $b -> $p"
  ls -l "$p"
  sha256sum "$p" 2>/dev/null
done
```

```bash
cat /etc/ld.so.preload 2>/dev/null
lsof +L1 2>/dev/null
dpkg -V 2>/dev/null | head -200
rpm -Va 2>/dev/null | head -200
```

## Monitoring During the Game

Use lightweight monitoring that will not break the host.

```bash
watch -n 5 'ss -tunap | head -60'
journalctl -f
sudo tail -f /var/log/auth.log 2>/dev/null
sudo tail -f /var/log/secure 2>/dev/null
```

Quick service probes:

```bash
curl -I http://127.0.0.1/
curl -kI https://127.0.0.1/
dig @127.0.0.1 example.com
nc -vz 127.0.0.1 25
```

From another team host, test the same ports through the network path.

## Documentation Template

Use one note per host.

```text
Host:
IP:
OS:
Owner:
Expected services:
Scored ports:
Business users:
Admin path:
Changes made:
Backups created:
Risks:
Next actions:
```

Every risky change should have:

```text
Time:
Command/config:
Reason:
Validation:
Rollback:
```

## Game-Day Role Split

If team size allows:

- Firewall/network lead: edge rules, routing, scoring source allowlist, packet captures.
- Linux lead: Linux discovery, SSH, services, host firewalls, logs.
- Windows/AD lead: domain, GPO, event logs, Windows services.
- Web/app lead: HTTP/HTTPS, CMS, app configs, database dependencies.
- Inject/documentation lead: business tasks, reports, screenshots, timeline.
- Floater: validates from another subnet and helps whoever is on fire.

## Game-Day Personal Rules

High-confidence prep guidance from repeated PvJ lessons:

Do these:

```text
1. Snapshot before changing.
2. Keep scored services up.
3. Coordinate before touching DNS, firewall, SSH, or service credentials.
4. Use unique passwords or a team-approved key strategy.
5. Record every credential change immediately.
6. Validate config before restart.
7. Use absolute paths and multiple commands when output looks suspicious.
8. Prefer targeted fixes over broad destructive cleanup.
9. Ask Gold/captains before changes that might affect scoring or rules.
10. Remember: removing Red is good; keeping points green is better.
```

Do not do these:

```text
1. Do not block ICMP unless rules and scoring clearly allow it.
2. Do not block all Red/scoring access.
3. Do not change scored service credentials blindly.
4. Do not use one shared password everywhere.
5. Do not restart critical services without config tests.
6. Do not trust a single binary's output on a compromised box.
7. Do not run heavy scripts you have never tested.
8. Do not let one Linux person silently own every Linux host.
```

## Practical Training Plan

Before the event, build a small lab with:

- Ubuntu 22.04 web server with Apache/nginx and SSH.
- Debian DNS server with BIND.
- Rocky or Alma Linux mail or database server.
- Windows Server domain controller if your team covers Windows.
- pfSense, OPNsense, or VyOS as the edge firewall.
- A scoring-like script that checks ports and expected page/banner/DNS responses.

Practice rounds:

1. Baseline and inventory each host in 10 minutes.
2. Apply firewall allowlist without breaking scoring.
3. Rotate credentials without breaking apps.
4. Harden SSH and preserve access.
5. Fix web permissions and remove a web shell.
6. Find persistence in cron, systemd, authorized_keys, and SUID files.
7. Write a one-page incident report from notes.

## Seven-Day Linux Study Track

Assumption / practice target: this is a practical ramp for a Linux-focused Joe. Adjust it once the official packet names exact services.

| Day | Focus | What to practice |
| --- | --- | --- |
| 1 | Linux triage muscle memory | Run the recon script and first-sweep commands on Ubuntu and RHEL-family hosts. Practice `ss`, `lsof`, `ps`, `pstree`, `journalctl`, `find`, `grep`, `awk`, `systemctl`, `crontab`, `lsattr`, and `chattr`. |
| 2 | SSH, users, and sudoers | Remove unknown authorized keys, add team keys, disable password auth safely, find UID 0 users, check shells, lock users, and validate sudoers with `visudo -c`. |
| 3 | Web server defense | Triage Apache/nginx/PHP, diff webroots, search suspicious PHP patterns, review logs, and restart services without breaking scoring. |
| 4 | DNS and mail basics | Learn BIND config paths, `named-checkconf`, `dig`, Postfix basics, and how to distinguish service failure from DNS/firewall/routing failure. |
| 5 | Persistence lab | Create benign test persistence in cron, systemd, shell startup files, authorized_keys, `/tmp`, and a webroot, then practice finding and removing it. |
| 6 | Parallel operations | Practice `pssh`, `pdsh`, Ansible ad-hoc commands, or a safe SSH loop across multiple VMs. |
| 7 | Timed mock round | Dirty a VM, start a timer, and run inventory, users, network, processes, persistence, webroot, logs, service validation, and notes. |

## Immediate Next Steps

1. Get the actual Pros Vs Joes rulebook or event packet.
2. Ask organizers for scoring-source behavior if rules do not say.
3. Add confirmed past event links to `overview.md` or a separate source file.
4. Build a local "confirmed inventory" table once exact OS/service versions are known.
5. Turn the Linux checklist into a printable one-page runbook and a longer command reference.
