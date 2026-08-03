# GroupGuard

Windows privileged-group monitoring with automated remediation. It detects additions to privileged security groups, removes members that do not belong, proves it is still running while nobody is watching, and can undo everything it did.

PowerShell 5.1. No modules, no compiled binaries to ship, no Internet access at runtime. Dry run by default; live removal requires `-Enforce`.

Built for a defensive competition: a range that stays open for two days, a defending team of two, roughly half the adversary contact happening with no operator present.

---

## Status

Every component here has been installed and exercised on a French-language Windows 11 (build 26100) host running PowerShell 5.1, in a workgroup, with an adversary account created and added to Administrators for real.

| Measurement | Result |
|---|---|
| Removal, event-trigger path | 27 ms |
| Removal, service path alone (all scheduled tasks disabled) | 20.7 s |
| Service reaches Running, virtual and dedicated account alike | 5 s |
| Declared service identity survives enforcement | 90 s+, while an intruder in the same group fell in 6.7 s |
| Rollback of a removal | exit 0, member restored, hash chain intact |
| Removal, from a host deployed by the bundle alone | 26.5 s on the reconcile cadence, 1.9 s on the event path |
| Service survives a real Windows reboot | Running, `-Verify` exit 0, unattended |
| Uninstall leaves no privileged account behind | `gg_svc` deleted, virtual identity out of Administrators |
| Static analysis | 0 findings, PSScriptAnalyzer, every file |

The full deployment path has been rehearsed end to end from the bundle: teardown, install with the service, baseline, Layer 1, live intruder removal, `-Verify` exit 0.

Twenty defects were found and fixed on that host that no amount of reading on the build machine had surfaced. The ones that still matter to an operator are in [Troubleshooting](#troubleshooting).

---

## What is in this repository

| Path | Goes to | Purpose |
|---|---|---|
| `GroupGuard.ps1` | every defended host | The agent. Detection, removal, service, rollback, allowlist verbs. |
| `GroupGuard.Core.ps1` | every host | Shared library: SID resolution, config, records, journal, sinks. |
| `GroupGuard-Collector.ps1` | one collector host | Variant B. Aggregates over Windows Event Forwarding. |
| `GroupGuard-Console.ps1` | one operator machine | Terminal read plane: fleet, interrupts, handled feed, attack shape. |
| `GroupGuard-Gui.ps1` | one operator machine | The same read plane as a window. Never on a defended host. |
| `Build-GGBundle.ps1` | the build machine | Packs each role into one self-verifying file. |
| `Configure-WefSource.ps1` | forwarding hosts | Points a source host at the collector over HTTPS. |
| `groupguard.config.json` | every host | Every tunable. |
| `baseline.example.json` | reference | Shape only. Generate the real one with `-Baseline`. |
| `restricted.example.inf` | reference | Restricted Groups policy template. |
| `GroupGuard-Subscription*.xml` | the collector | WEF subscriptions, primary and secondary. |
| `test-groupguard.ps1` | a throwaway VM | Functional plan, 79 cases. |
| `test-groupguard-security.ps1` | anywhere | Security suite, OWASP WSTG mapped. Needs no privilege. |
| `alert-card.md` | the wall | One page for whoever is nearest the laptop. |
| `docs/DAY-OF.md` | the operator | One page to follow on the day. Read this one first. |
| `docs/SPEC.md` | reference | Full specification. |
| `dist/` | generated | Bundles produced by `Build-GGBundle.ps1`. |

---

## Requirements

- Windows with PowerShell 5.1. PowerShell 7 is fine for the console and the tests; the agent targets 5.1 because that is what a defended host has.
- Local administrator on each defended host. Windows has no finer right for managing local group membership; that is a floor, not a shortcut.
- Nothing else. No modules, no Internet, no management server.

---

## Quick start

Run this in order. It is the shortest path from a fresh host to a defensible state. On the day itself, follow `docs/DAY-OF.md` instead: it is the same sequence with the failure cases attached.

```powershell
# 1. Harden the host by hand first. The tool defends the state you give it.
#    Remove known-bad accounts, reset credentials, read the group membership yourself.

# 2. On the build machine, produce one file per role.
.\Build-GGBundle.ps1

# 3. On the defended host, check the account you are about to use.
.\GroupGuard.ps1 -CheckPrivilege     # what is missing, AND what is held but not needed
.\GroupGuard.ps1 -CheckCompat        # what this Windows build supports

# 4. Install in dry run, read the log, then go live with the service.
.\GroupGuard-Agent-Bundle.ps1
.\GroupGuard.ps1 -Report -Hours 1
.\GroupGuard-Agent-Bundle.ps1 -Enforce -WithService

# 5. Capture the baseline. Read what it prints before answering.
.\GroupGuard.ps1 -Baseline

# 6. Derive Layer 1 from the baseline, then check the whole thing.
.\GroupGuard.ps1 -ExportPolicy
.\GroupGuard.ps1 -Verify             # exit 0 means every check passed
```

A pre-existing unauthorized member captured in step 5 becomes an account the tool will defend. Anything unexpected in that list is a reason to stop, not a reason to continue.

`-Baseline` asks for confirmation before it writes. Over a remote session with no console the answer reads as empty and nothing is written, which is the safe outcome — `-Force` is the non-interactive form, and it is for after you have read the list, not instead of reading it. **Without a baseline there is no enforcement at all**, so check that step 5 actually wrote one.

Layer 1 is derived from the baseline and therefore cannot exist before step 5. Until `-ExportPolicy` runs, `-Verify` simply says nothing about it rather than failing.

---

## Installation, in full

### The agent

```powershell
.\GroupGuard.ps1 -Install                          # tasks only, dry run
.\GroupGuard.ps1 -Install -Enforce                 # tasks, live removal
.\GroupGuard.ps1 -Install -WithService -Enforce    # plus the service, recommended
```

The bundle takes the same two switches, so a host can be brought up in one command:

```powershell
.\GroupGuard-Agent-Bundle.ps1 -Enforce -WithService
```

`-Install` is idempotent. It creates the install root with an explicit ACL, registers the scheduled tasks, enables the audit subcategories it needs, and copies the running scripts into place.

**The service identity must not end up outside the baseline.** It has to be a member of Administrators to manage groups, which is exactly the condition this tool removes members for, so one of two things has to be true. Either the baseline already exists when the service is installed — the install then declares the identity in the allowlist for you — or the baseline is captured afterwards, while the identity is already in the group, so it is captured as an ordinary member. Both orders are proven. The order that breaks is capturing a baseline, adding the service by some other route, and never re-capturing: the agent then removes its own service account, repeatedly, seconds after each install.

### Uninstall

```powershell
.\GroupGuard.ps1 -Uninstall
```

Removes the four tasks, stops and deletes the service, restores the audit policy from the pre-install backup, and **takes the service identity back out of local Administrators and out of the allowlist**. With `-ServicePassword`, the dedicated `gg_svc` account is deleted outright. Leaving a privileged account behind on a host that no longer has an agent watching it is the exact thing this tool exists to find.

Logs, the baseline and the rollback journal are left in place on purpose: they are the record of what happened, and uninstall is not the moment to destroy it.

### The service identity

The service never runs as LocalSystem. Running as SYSTEM hands SYSTEM to anyone who can influence what the service runs, which is the escalation this tool exists to deny.

| Option | Identity | When |
|---|---|---|
| default | `NT SERVICE\GroupGuardSvc`, a virtual account | Almost always. No password exists to steal, no interactive or network logon, bound to this host. |
| `-ServicePassword` | `gg_svc`, a dedicated local account | When you want a named account in the Security log. A 30-plus character password is generated at install time, used once for the service registration, and never stored by us: Windows keeps it as an LSA secret. Interactive, network and remote logon are denied through secedit. Nobody needs to know that password, including you. |

Verify what it actually got:

```powershell
sc.exe qc GroupGuardSvc        # SERVICE_START_NAME must not be LocalSystem
.\GroupGuard.ps1 -CheckPrivilege
```

### The collector, optional

Variant B watches the fleet through Windows Event Forwarding. Run it in `-DryRun` alongside the local agents in `-Enforce`: it gives one pane across the fleet without becoming load-bearing.

```powershell
# on the collector
.\GroupGuard-Collector.ps1 -Install -DryRun
# on each source host
.\Configure-WefSource.ps1 -CollectorFqdn <collector-fqdn>
```

Variant B fails closed the moment an adversary disables WinRM, blocks the port or edits the firewall on a source host. Variant A has no such dependency. Enforce locally; aggregate remotely.

### The console

The console holds no privilege and needs none. It runs on an operator machine, in that operator's own user context, unelevated.

```powershell
.\GroupGuard-Console.ps1 -Fleet  -Ingest <path>       # fleet, interrupts and handled feed
.\GroupGuard-Console.ps1 -Feed   -Ingest <path> -Follow
.\GroupGuard-Console.ps1 -Interrupts -Ingest <path>
.\GroupGuard-Console.ps1 -AttackShape -Ingest <path>  # the same records ranked by reach
.\GroupGuard-Console.ps1 -Host <hostname> -Ingest <path>
.\GroupGuard-Gui.ps1 -Ingest <path>                   # the same, as a window
```

Narrow the window when the feed is busy: `-Hours 1`, or `-Since (Get-Date).AddMinutes(-5)`.

There is no graphical interface on a defended host and there will not be one. An interactive window owned by a system account is an escalation primitive.

---

## Getting records to the console

Agents do not talk to the console. They write to sinks; the console reads sources. No decision an agent makes depends on the console being reachable, which is why losing the console costs the fleet view and nothing else.

| An agent writes | The console reads |
|---|---|
| `file` — JSONL under the install root, rotated | `ingestPaths` — a file, or a directory of them |
| `eventlog` — the Application log, source GroupGuard | `eventLogName` — a Windows log on the console's own host |
| `syslog` — a remote collector, off by default | `syslogPort` — a UDP listener |
| `dns` — the heartbeat beacon, off by default | not an ingest source; it is the channel of last resort |

### The inbox, the intended route

One file per host, copied to the console's inbox directory. No listener, no credential held by the console, no agent configuration.

```powershell
Copy-Item \\WEB01\C$\ProgramData\gg\gg.log C:\ProgramData\gg\inbox\gg.WEB01.jsonl
.\GroupGuard-Console.ps1 -Fleet -Ingest C:\ProgramData\gg\inbox
```

**The name matters.** A directory is scanned for `gg.*.jsonl`. A file copied in as `gg.log` is skipped, and the header still reads `ingest 1/1`, because what was checked is that the directory could be read, not that anything in it was. A fleet count of zero with a healthy ingest count means the files are there under the wrong name.

### Syslog

```powershell
# on each agent
.\GroupGuard.ps1 -SetConfig 'sinks.syslog.enabled=true'
.\GroupGuard.ps1 -SetConfig 'sinks.syslog.server=<console-host>'
.\GroupGuard.ps1 -SetConfig 'sinks.syslog.protocol=udp'
.\GroupGuard.ps1 -SetConfig 'sinks.syslog.port=514'
```

```json
"console": { "syslogPort": 514 }
```

**Known gap.** The agent sends syslog over TLS on 6514 by default, and the console listens on UDP only. Pointing an agent straight at the console therefore means dropping to cleartext UDP, for records that carry the name of every privileged account and every subject that touched a monitored group. Treat the direct syslog path as a lab convenience. For real account names, send TLS to an actual syslog server and let the console ingest that server's file, or use the inbox route, which never puts the records on the wire.

---

## Operating

### Agent verbs

| Verb | What it does |
|---|---|
| `-Baseline [-Force]` | Capture what is legitimate now. Prints everything it found first. |
| `-Discover -Hours 24` | Candidates for `-ProtectedSids`. |
| `-QuickStart` | Guided first run: capture, review, enforce. |
| `-Verify` | Every check. Exit 0 means all passed. |
| `-HealthCheck` | One health record, for a monitoring system. |
| `-Report -Hours 24` | What happened, in reading order. |
| `-ShowConfig` / `-SetConfig 'key=value'` | Read or change one setting. No text editor on a host under attack. |
| `-TestConfig` | Validate the config file without applying it. |
| `-CheckPrivilege` / `-CheckCompat` | What the account holds; what this Windows supports. |
| `-AllowSid <sid\|name> -ForGroup <groupSid>` | Declare a legitimate member. Rewrites and rehashes the baseline. |
| `-DenySid <sid\|name> -ForGroup <groupSid>` | Undeclare it. It becomes removable again. |
| `-Rollback [-Since <time>\|-Id <n>\|-All]` | Undo removals, in reverse order, refusing a tampered journal. |
| `-Uninstall` | Remove tasks and service. Logs, baseline and reference copies are left in place. |

### Allowlist, the normal way to say "this account belongs"

```powershell
.\GroupGuard.ps1 -AllowSid 'CORP\svc_backup' -ForGroup 'S-1-5-32-544'
.\GroupGuard.ps1 -DenySid  'CORP\svc_backup' -ForGroup 'S-1-5-32-544'
```

The group must be one this host monitors and the principal must resolve to a real SID; both are checked before anything is written. The baseline is rehashed exactly as a `-Baseline` run would, so the watchdog does not read the change as tampering. A running service picks it up on its next pass.

### Rollback

Every removal is journalled before it happens: append-only, hash-chained, written first so that an unjournalled removal does not proceed.

```powershell
.\GroupGuard.ps1 -Rollback -All
.\GroupGuard.ps1 -Rollback -Since (Get-Date).AddHours(-8)
.\GroupGuard.ps1 -Rollback -Id 14
```

A modified journal is detected and the rollback refuses to run. Reversibility is what permits aggression: an action that can be undone at 8am does not need to be hesitant at 2am.

---

## How it works

Three independent layers plus a service, each of which keeps working when the ones above it have been disabled.

| Layer | Mechanism | Latency |
|---|---|---|
| 1 | Native policy, Restricted Groups reapplied by `GG-Policy` with secedit, derived from the baseline by SID | 120 s |
| 2 | Event trigger on the Security log, primary control | under 5 s |
| 3 | Reconciliation, reads live membership, authoritative | 20 s |
| — | Service, an internal loop independent of the Task Scheduler | 20 s |

Layer 3 matters most and is the least glamorous: it reads live membership rather than replaying events, so it survives log clearing, audit disabling, and any technique that produces no group-addition event at all. Stopping the Task Scheduler kills all four tasks in one action, which is what the service exists for; the watchdog task recreates the service and the service recreates the tasks.

Everything is driven by SID, never by name. Groups get renamed, group names are localized, and on a local group addition the member name is frequently absent from the event entirely.

---

## Verification and testing

```powershell
.\GroupGuard.ps1 -Verify                  # on a defended host, exit 0 means healthy
.\test-groupguard-security.ps1            # security suite, no privilege needed
.\test-groupguard.ps1 -List               # print the 79-case plan
.\test-groupguard.ps1                     # the automated subset
.\test-groupguard.ps1 -Destructive        # cases that modify the host. Throwaway VM only.
```

`Build-GGBundle.ps1` prints each bundle's SHA256. Two hosts reporting different bundle hashes are not running the same build, which is the same question the console answers as DRIFT.

---

## Troubleshooting

Everything below was met on a real host, not imagined.

**The bundle will not extract.** Default execution policy blocks it. The bundle launches its entry script with `-ExecutionPolicy Bypass`; if you are running a raw script, `Set-ExecutionPolicy Bypass -Scope Process -Force` first.

**The service will not start, error 1053.** A service whose binary is `powershell.exe` directly is never started at all on Windows 11 26100 — no process, no output, the service control manager times the start out. The service is installed behind `cmd.exe /c` for exactly this reason. If you edited `binPath`, put it back.

**`sc stop GroupGuardSvc` answers 1061.** The control handler lives in the child process, not the one the service control manager launched. Stop it through the tool: `-Uninstall` stops it properly, and a reinstall stops it before recreating it.

**The service stays Stopped, and the System log shows event 7041.** The identity has lost the "log on as a service" right. The cause worth knowing about is that `secedit /configure` **replaces** a privilege list rather than adding to it: any tool — including an older build of this one — that writes `SeServiceLogonRight` without first reading it destroys every other holder, `NT SERVICE\ALL SERVICES` included, and then no virtual service account on the host can log on. This build reads, merges and re-asserts `S-1-5-80-0`, so a reinstall repairs a host in that state. To see what a host currently holds:
`secedit /export /areas USER_RIGHTS /cfg out.inf` then read the `SeServiceLogonRight` line.

**The service shows Running but nothing is being enforced.** The service control manager's status is not evidence here — the handshake is completed by a process it did not launch, which is why `sc stop` answers 1061, and the status can stay Running after the loop is gone. `-Verify` and the watchdog both judge on the live loop process instead. Trust `-Verify`, not `sc query`.

**The console says "Access denied" before printing anything.** You are reading an install root that predates this version. The directory grants authenticated users read and execute; older installs granted only SYSTEM and Administrators, and User Account Control filters an administrator's token, so even an administrator is denied. Reinstall, or grant it by hand:
`icacls C:\ProgramData\gg /grant "*S-1-5-11:(OI)(CI)(RX)"`

**The console shows `ingest 1/1` and `fleet 0`.** The ingest files are under the wrong name. See [Getting records to the console](#getting-records-to-the-console).

**A scheduled task interval below one minute is rejected.** Task Scheduler on modern builds refuses anything under `PT1M`. The agent clamps to one minute and subdivides internally to keep the 20-second cadence.

**Group or account names do not resolve.** On a non-English host the local Administrators group is not called "Administrators". Everything in the tool resolves from the SID at the moment of use; if you script around it, do the same.

**A setting you changed took its neighbours with it.** Fixed here, but worth recognising: setting a three-level key such as `sinks.syslog.enabled` used to write the value one level too high and replace the whole section, leaving a file that still parsed. If a config predates this version, re-set the keys in that section and check with `-ShowConfig`.

**The window says CONSOLE IS BLIND.** It names the path it could not read. Nine times out of ten it is reading a path you did not ask for.

**A `-Mode` run by hand does nothing and exits 0.** The live agent holds the re-entry lock, and a second run standing aside is correct: two processes removing the same member produce a spurious failure on the second. It says so on stdout. Stop the service and disable the tasks first if you need to run a mode by hand.

---

## Design rules

These are properties of the code, not advice.

1. **No decision path traverses the network.** Every detection, decision and removal happens on the host from local state. An agent that must reach a management server before acting fails precisely when the network is contested.
2. **The console is the least trusted component**, because it is the one with reach across the fleet. Agents accept no policy from it. Its control plane is off unless explicitly enabled, and the verbs it can send are a closed, compiled-in list.
3. **No GUI on a defended host.** The agent runs headless as a service.
4. **Everything is reversible.** The rollback journal is append-only and hash-chained.
5. **Unattended is a posture, not a closed period.** Anything that waits for human confirmation is a disarm primitive an adversary can trigger deliberately.
6. **Least privilege, measured.** Each component reports what it requires, what is missing, and what is held but not needed. Excess is the half that matters.

---

## Known gaps

Stated so nobody discovers them during an event.

- **The console's syslog listener is UDP only** while the agent prefers TLS 6514. See above.
- **Tier 2 partly built**: Layer 1 (`GG-Policy` with secedit) is built and proven — an intruder was removed in 14.2 s with every scheduled task disabled and the service killed. Still missing: reference copies mirrored to a second location, `-ShiftStart` / `-ShiftEnd` / `-Unattended` verbs, the `-Watch` dashboard, and the console's remote control plane for managing allowlists and adding hosts.
- **Tier 3 not built**: closed-loop service probes with auto-revert, enforcement from Variant B, and identity-anomaly detection (RID hijacking, SID history, primary group) beyond reporting.
- **The GUI cannot be tested headlessly.** Its defects only appear when a window actually renders; four were found that way. Open it once before an event.

---

## Provenance

Internal team tool. No third-party code, no dependencies, no telemetry. Nothing leaves a host except through the sinks you configure.
