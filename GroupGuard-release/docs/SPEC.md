# GroupGuard — Build Specification

Windows privileged-group monitoring and automated remediation. Two deployment models, shared core.

---

## 0. Build order

The specification below describes the full system. It is not a single deliverable to be built in one pass. Untested code deployed on defended infrastructure is a liability, so build in tiers and stop wherever testing stops.

**Tier 1 — the original requirement. Nothing else ships until this passes tests 1 through 9.**

- `GroupGuard.Core.ps1`: group enumeration by SID, allowlist resolution, removal with fallbacks, logging
- Variant A local agent: `GG-Trigger`, `GG-Reconcile`, `GG-Watchdog`
- File-based allowlist provider only
- Baseline capture and `-Verify`
- Heartbeat, DNS with ICMP fallback
- Protected SIDs, including automatic protection of service logon identities (section 9.3)
- Re-entry path monitoring: accessibility binary hashes and IFEO enumeration (section 4.6)
- Single configuration file with profiles (section 12.1)
- Handled and Action notifications to console, file, and syslog sinks, using the section 11.2 field schema
- Health records and `-HealthCheck` fleet view (section 12.6)

This alone satisfies what was asked: subscribe, detect additions to monitored groups, remove them immediately, confirm the automation is alive. It is deployable and defensible on its own.

**Tier 2 — earned by the unsupervised overnight window. Build if Tier 1 is tested and stable.**

- `GG-Policy` and Layer 1 `secedit` enforcement, with INF integrity verification
- Reference copies and two-location hash protection for script, baseline, config, INF
- `GroupGuardSvc` and mutual supervision with the scheduled tasks
- Rollback journal and `-Rollback`
- `-ShiftStart` / `-ShiftEnd` / `-Unattended`
- `-Watch` dashboard, alert rollup and interrupt ceiling
- Administration console read plane (section 12.5)
- `restart-agent` and `redeploy-agent`, with `-AutoReactivate` (section 12.7)

**Tier 3 — build only if Tiers 1 and 2 are tested.**

- Service probes, closed-loop verification, auto-revert (section 9.1)
- Variant B WEF collector
- Console configuration verbs (`set-profile`, `set-config-key`, `run-baseline`)
- DNS TXT allowlist provider
- Identity anomaly checks (section 4.5)

If Tier 3 is not reached, the cheap substitute for the probe and auto-revert loop is section 9.3: enumerating service logon identities and protecting them automatically. That is a fraction of the code and covers most of the realistic ways to break a scored service. Prefer shipping 9.3 without 9.1 over shipping 9.1 untested.

### Out of scope for this tool

One item is excluded, as a component. It remains a log source.

- **DNS Server audit events** (`Microsoft-Windows-DNS-Server/Audit`): not built into this tool, but collected as a SIEM log source. Configuration and detection content are in section 11.3.

---

## 1. Scope

Detect additions to privileged security groups on defended Windows hosts, remove unauthorized members, and prove the automation is still running.

Two deliverable variants, both required:

- **Variant A — Local agent.** Self-contained script on each host. Event-triggered scheduled task performs detection and removal locally.
- **Variant B — WEF collector.** Hosts forward Security events to a central collector via Windows Event Forwarding. A collector-side script consumes `ForwardedEvents` and remediates remotely over WinRM.

Both variants share the same core logic, allowlist engine, safety controls, and log schema. Implement the shared code once and have both entry points consume it.

### Constraints

- PowerShell 5.1. No third-party modules, no downloaded binaries, no Internet dependency at runtime.
- Must work in workgroup, domain member, and domain controller contexts.
- The competition OpenVPN infrastructure is out of scope. No rules, no scans, no actions against it.
- `-DryRun` is the default. Live removal requires `-Enforce`.
- Idempotent install and clean uninstall.
- Assume the script contents are readable by an adversary. No credentials, no IP lists, no keys in the `.ps1`.

---

### 1.1 Architecture model

The model is the one used by endpoint protection agents: autonomous agents that decide and act locally, and report to a console that exists for visibility rather than for control.

**Agents are self-sufficient.** Every detection, decision, and remediation happens on the host, using local state. No decision path traverses the network. An agent that must reach a management server before it can act fails precisely when the network is contested, which is the moment it is needed. There is no verb in this system for "ask the console whether to remove this member."

**Telemetry is push, agent to console.** The console never polls agents and never opens a session to them for read purposes. Pull-based collection would require the console to hold reachability and credentials to every defended host, which is the lateral movement path this system exists to constrain. Agents send; the console receives and aggregates.

**Console availability is a visibility property, not a security property.** Losing the console loses the fleet view, the aggregated feed, and the attack-shape analysis. It changes nothing about what any agent detects or removes.

| Console state | Agent behaviour |
|---|---|
| Reachable | Normal. Telemetry streams as generated. |
| Unreachable | Unchanged enforcement. Telemetry buffered locally, forwarded in order on reconnect. |
| Never deployed | Unchanged enforcement. All telemetry available locally in JSONL and Event Log. |
| Compromised | Enforcement continues. Configuration push, if enabled, is rejected on hash or signature failure. |

**Local buffering.** When no sink is reachable, queue to disk under `C:\ProgramData\gg\queue\`, capped at 50 MB with oldest-dropped rotation. Drain in order on reconnect, preserving original timestamps rather than rewriting them to send time. A blocked or slow sink must never delay a removal; the send path is asynchronous and best-effort by design.

**Trust direction is inverted relative to commercial endpoint management.** There, the console is authoritative and pushes policy. Here, the console is the least trusted component in the system, because it is the one with reach across the fleet. Agents do not accept policy from it by default. Configuration push is opt-in, restricted to the fixed verb list in section 12.5, and verified against the same integrity mechanism as any other configuration change.

---

## 2. Shared core

A single module file (`GroupGuard.Core.ps1`) dot-sourced by both variants.

| Function | Purpose |
|---|---|
| `Get-GGGroupMembers` | Enumerate a group's members by SID, recursive to depth N |
| `Resolve-GGAllowlist` | Run the provider chain, return the effective allowed SID set for a group |
| `Test-GGViolation` | Compare actual membership to allowlist, return violations |
| `Remove-GGMember` | Remove a member by SID, local or domain, with fallbacks |
| `Test-GGSafety` | Evaluate all safety controls before a removal |
| `Get-GGIdentityAnomaly` | SID-level checks that group enumeration alone does not cover (section 4.5) |
| `Write-GGLog` | Emit to Event Log and JSONL |
| `Send-GGHeartbeat` | DNS or ICMP beacon |
| `Invoke-GGReconcile` | Full membership sweep against the allowlist |

Variant A calls these locally. Variant B calls the read and remediate functions inside `Invoke-Command` sessions against target hosts.

---

## 3. Monitored groups

All group identity is by SID. Group names are resolved for display only. Groups can be renamed, and names are localized.

### Local builtin

| SID | Group | Default action |
|---|---|---|
| S-1-5-32-544 | Administrators | remove |
| S-1-5-32-551 | Backup Operators | remove |
| S-1-5-32-548 | Account Operators | remove |
| S-1-5-32-549 | Server Operators | remove |
| S-1-5-32-550 | Print Operators | remove |
| S-1-5-32-555 | Remote Desktop Users | alert |
| S-1-5-32-562 | Distributed COM Users | remove |
| S-1-5-32-580 | Remote Management Users | remove |
| S-1-5-32-578 | Hyper-V Administrators | remove |
| S-1-5-32-559 | Performance Log Users | alert |

Priority rationale: Administrators grants full machine control including LSASS credential access, Backup Operators grants filesystem bypass through SeBackupPrivilege, Remote Desktop Users grants interactive access. A pattern of local Administrators additions across multiple machines in a short window is a lateral-movement staging indicator and should raise severity even when each individual removal succeeds.

### Domain (RID relative to domain SID, resolved at runtime)

`-512` Domain Admins, `-519` Enterprise Admins, `-518` Schema Admins, `-544` Administrators, `-548` Account Operators, `-549` Server Operators, `-551` Backup Operators, `-517` Cert Publishers, `-520` Group Policy Creator Owners, `-526` Key Admins, `-527` Enterprise Key Admins.

Domain SID resolution: `([System.Security.Principal.NTAccount]"$env:USERDOMAIN\Domain Admins").Translate([System.Security.Principal.SecurityIdentifier])`, with a `net group "Domain Admins" /domain` fallback. Do not require the ActiveDirectory module.

The monitored set is configurable. Groups may be added or removed via config without code changes.

---

## 4. Events

### 4.1 Primary triggers

| ID | Meaning |
|---|---|
| 4732 | Member added to a security-enabled local group |
| 4728 | Member added to a security-enabled global group |
| 4756 | Member added to a security-enabled universal group |

Extract `MemberSid`, `TargetSid`, `TargetUserName`, `SubjectUserSid`, `SubjectUserName`, and the subject `Logon ID`.

### 4.2 Secondary, alert only

4733 / 4729 / 4757 (removals), 4735 / 4737 / 4755 (group modified), 4720 / 4722 / 4723 / 4724 / 4725 / 4726 / 4738 / 4781 (account lifecycle), 4740 (lockout), 4672 (special privileges assigned), 4697 and 7045 (service installed), 4698 / 4699 / 4702 (scheduled tasks), 4624 / 4625 / 4648 (logon, for correlating the actor).

High severity, immediate alert and audit re-arm: 1102 (Security log cleared), 4719 (audit policy changed).

High severity, identity manipulation: 4765 and 4766 (SID History added / add attempt failed), 5136 (directory object attribute modified).

### 4.3 Audit prerequisites

Applied at install, verified by the watchdog:

```
auditpol /backup /file:C:\ProgramData\gg\auditpol.pre.csv
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Computer Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable
auditpol /set /subcategory:"Other Account Management Events" /success:enable /failure:enable
wevtutil sl Security /ms:200000000
```

On domain controllers, additionally enable Directory Service Changes to obtain 5136:

```
auditpol /set /subcategory:"Directory Service Changes" /success:enable /failure:enable
```

5136 also requires a SACL on the relevant AD objects. Document that this is DC-only and that without it the SID History and primaryGroupID checks in section 4.5 fall back to periodic attribute polling.

### 4.4 Event semantics and parsing notes

These affect correctness and must be handled explicitly.

- On local group additions, `MemberName` is typically `-` even when the added principal is a domain account. The SID is the only reliable identifier. Drive all logic from `MemberSid`.
- 4732 is written on domain controllers for domain local groups, and on the member computer for SAM groups. Distinguish the two by comparing the event's group domain field to the `Computer` field. Matching values mean a SAM group.
- 4728 and 4756 for domain groups are written only on the domain controller. Member servers produce only 4732.
- A 4735 (security-enabled local group changed) is commonly emitted immediately before 4732 with no visible change. Do not treat it as an independent violation, and do not double-count it.
- Each added member produces its own 4732. A single administrative action can therefore produce several correlated events plus the preceding 4735. Deduplicate on `(TargetSid, MemberSid, subject Logon ID)` within a short window.
- 4756 uses different field labels than the other group events in rendered output. Parse from the event XML `EventData` by `Data Name`, not from rendered message text, and do not assume label consistency across the family.
- Event Viewer resolves SIDs to names for display. Unresolvable SIDs appear as raw data. Parsing rendered text will therefore behave differently for orphaned SIDs than for resolvable ones. Use XML.

### 4.5 Detection gaps

Group-addition events do not cover every path to privilege. The reconciliation loop must include SID-level checks, because an adversary who understands the monitoring will avoid generating 4728/4732/4756 at all.

| Technique | Why group monitoring misses it | Check to implement |
|---|---|---|
| RID hijacking | The account's RID is rewritten in the SAM registry hive to that of a privileged account. Membership never changes. | Enumerate SAM accounts and flag any non-builtin account whose SID ends in a well-known privileged RID, and any duplicate RID. Correlate 4656 / 4663 on the SAM hive and Sysmon 13 if available. |
| SID History injection | A privileged SID is written to the `sIDHistory` attribute. The account inherits the privilege without appearing in the group. | Alert on 4765 / 4766. On DC, poll `sIDHistory` for any populated value and treat non-empty as a violation absent a migration context. |
| primaryGroupID modification | The attribute is independent of the `member` attribute. The account holds the group's privilege while the group's membership list looks clean. A DACL change can hide the attribute from readers, including Domain Admins. | Poll `primaryGroupID` for all accounts and flag any value other than the expected default. Flag read failures on the attribute as suspicious rather than ignoring them. |
| AdminSDHolder / DACL modification | Rights are granted through ACLs rather than membership. | Alert on 4662 and 5136 against AdminSDHolder and against monitored group objects. |
| Direct SAM or registry manipulation | Bypasses the account management API and therefore the audit subcategory. | The reconciliation loop reads live membership rather than replaying events, which catches state divergence regardless of how it was produced. |
| Log clearing or audit disabling | Removes the evidence, not the change. | 1102 and 4719 handling plus the reconciliation loop. |

`Get-GGIdentityAnomaly` implements the RID, `sIDHistory`, and `primaryGroupID` checks. These are alert-only by default. Automated remediation of identity attributes is out of scope: the failure modes are worse than the delay.

---

### 4.6 Re-entry paths

Removing an adversary from a privileged group accomplishes nothing if they hold a mechanism to return at will. Accessibility backdoors are the common case: they grant a SYSTEM shell from the login screen, before any authentication, and they survive every group membership correction the tool makes. A tool that reconciles membership without covering these is playing whack-a-mole against a re-entry path it can see and chose not to look at.

Two distinct vectors, different detection and different remediation.

**Binary replacement.** An accessibility executable in `C:\Windows\System32` is overwritten with `cmd.exe` or another binary. Invoking the accessibility feature at the login screen yields a SYSTEM shell. Requires offline access or administrative rights, and is defeated by full disk encryption at the offline-access stage but not once an adversary already holds admin.

Monitored binaries, in `System32` and `SysWOW64` where present:

`sethc.exe`, `utilman.exe`, `osk.exe`, `Magnify.exe`, `Narrator.exe`, `DisplaySwitch.exe`, `AtBroker.exe`

Detection: SHA256 of each against a reference captured at baseline, plus Authenticode signature validation. Compare every reconcile pass. This is a handful of file hashes and costs nothing.

Remediation: restore from the reference copy captured at baseline, held under the same protected path as the other reference material. Do not attempt to restore from WinSxS at runtime without verifying the source hash, since an adversary with admin can reach that too.

**Image File Execution Options.** A `Debugger` value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<binary>` causes the named debugger to launch in place of the target. The accessibility binary itself is untouched, so any hash-based check alone will report the system clean. Requires administrative rights, which makes it persistence and re-entry rather than initial escalation, and that is precisely why it matters here: it is what an adversary leaves behind before losing the access that created it.

Detection: enumerate the IFEO key and flag any subkey carrying a `Debugger` value. Do not limit the check to the accessibility binaries; enumerate all subkeys and compare against the baseline set, since legitimate `Debugger` entries are rare and a diff is more reliable than a fixed list. Also check `GlobalFlag` values and the corresponding `SilentProcessExit` key, which achieve a similar result by a different route.

Remediation: delete the offending value, log, and continue. Deleting a `Debugger` value is low risk and reversible through the rollback journal.

**Both vectors run in the reconcile loop**, not on an event trigger. `4657` requires a registry SACL that may not survive contact with the adversary, and Sysmon 12 and 13 are only available where Sysmon is deployed. Polling a few file hashes and one registry key is cheap, needs no audit configuration, and cannot be disabled by turning off auditing. Where 4657 or Sysmon are available, use them to shorten detection latency, never as the sole mechanism.

Both are remediated automatically, unlike the identity anomalies in section 4.5. The difference is that restoring a known binary and deleting a `Debugger` value have bounded, well-understood consequences, whereas rewriting identity attributes does not.

---

## 5. Allowlist engine

The allowlist must be flexible. Implement it as an ordered provider chain, configurable at install and changeable at runtime without editing code.

### Providers

| Provider | Source | Notes |
|---|---|---|
| `File` | `C:\ProgramData\gg\baseline.json` | Default. ACL: SYSTEM and Administrators only, inheritance disabled |
| `Registry` | `HKLM\SOFTWARE\GroupGuard\Allowlist` | Survives file deletion, different ACL surface |
| `Inline` | `-AllowedSids` parameter | Emergency override, highest precedence |
| `Dns` | TXT record, see below | Optional |
| `Share` | UNC path to a central JSON | Collector-managed, Variant B friendly |
| `AdGroup` | Membership of a designated AD group | Domain only, self-referencing risk, see safety controls |

### Chain configuration

```json
{
  "providers": [
    { "type": "Inline",   "enabled": true,  "merge": "union" },
    { "type": "File",     "enabled": true,  "merge": "union",  "path": "C:\\ProgramData\\gg\\baseline.json" },
    { "type": "Registry", "enabled": false, "merge": "union" },
    { "type": "Dns",      "enabled": false, "merge": "union",  "zone": "team4.blue", "requireSignature": true, "refreshSeconds": 300 },
    { "type": "Share",    "enabled": false, "merge": "replace", "path": "\\\\collector\\gg$\\allowlist.json" }
  ],
  "onProviderFailure": "continue",
  "mergeDefault": "union"
}
```

- `merge` per provider: `union` (add to the running set), `replace` (discard prior set), `intersect` (keep only common SIDs).
- `onProviderFailure`: `continue` (skip the provider, keep the current set) or `halt` (abort evaluation, switch to alert-only). Never fail open into unrestricted removal, never fail into removing everything.
- Providers are evaluated in chain order. Precedence is chain order, not provider type.
- Each provider result is cached with a TTL. Cache is used when the provider is unreachable.
- Per-group override: a group entry may specify its own provider chain, overriding the global one.

### Baseline schema

```json
{
  "version": 1,
  "host": "WEB01",
  "generated": "2026-08-07T14:00:00Z",
  "defaults": { "action": "remove", "recurseDepth": 3 },
  "groups": {
    "S-1-5-32-544": {
      "name": "Administrators",
      "allowed": ["S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1003"],
      "action": "remove"
    },
    "S-1-5-32-555": {
      "name": "Remote Desktop Users",
      "allowed": [],
      "action": "alert"
    }
  }
}
```

Per-group `action`: `remove`, `alert`, `ignore`.

`-Baseline` captures current membership into the File provider. It must print the captured set and require confirmation before writing, so a pre-existing unauthorized member is not baked in as legitimate.

Store a SHA256 of the baseline file. The watchdog logs event 9004 if it changes outside a `-Baseline` run.

### DNS provider

Only active when explicitly enabled.

Record format, TXT, chunked if over 255 characters:

```
_gg.{groupname}.{hostname}.{zone}  TXT  "v1;i=1/2;ts=1754582400;sids=S-1-5-21-1-2-3-500,S-1-5-21-1-2-3-1003;mac=<hex>"
```

- `requireSignature: true` verifies an HMAC-SHA256 over `v|i|ts|sids` using a key read from `C:\ProgramData\gg\dns.key` (separate file, restricted ACL, never in the script). Invalid MAC discards the record and logs event 9007.
- `requireSignature: false` is supported for speed of setup. Document the consequence in the README: an unsigned TXT allowlist can be poisoned, and because the merge is additive, a poisoned record can authorize an attacker-controlled SID and suppress its own removal.
- Timestamp window plus or minus 10 minutes, and reject any `ts` older than the last accepted value for that record.
- Rate limit to `refreshSeconds`. Cache the last valid result.
- Resolve with `Resolve-DnsName -Type TXT -DnsOnly -QuickTimeout`, fall back to parsing `nslookup -type=TXT` output.

---

## 6. Enforcement layers

Three independent layers. Each one works when the ones above it have been disabled or killed.

### Layer 1 — Native policy enforcement (no script involvement)

Restricted Groups enforces exact membership: any member not on the list is removed, and any listed member that is missing is added.

The default refresh cadence is too slow to be useful here. Group Policy security settings reapply roughly every 90 minutes on workstations and member servers, 5 minutes on domain controllers, and every 16 hours regardless of change. Over an operating window measured in hours rather than weeks, a 90-minute backstop is not a backstop.

Apply the policy on a schedule instead of waiting for the refresh interval:

```
secedit /configure /db C:\ProgramData\gg\gg.sdb /cfg C:\ProgramData\gg\restricted.inf /areas GROUP_MGMT
```

- Workgroup and domain member: run the `secedit` line from a dedicated scheduled task (`GG-Policy`) every 2 minutes. This is deterministic, needs no domain infrastructure, and does not depend on Group Policy processing succeeding.
- Domain: additionally configure Restricted Groups in a GPO linked to the relevant OU, and shorten the computer policy refresh interval so the GPO layer is not the slow path. The `secedit` task remains the primary Layer 1 mechanism because it survives loss of DC connectivity.

`GG-Policy` runs independently of `GG-Trigger` and `GG-Reconcile`. It is deliberately the dumbest component in the system: no allowlist resolution, no event parsing, no network. If everything else is dead, this still reverts membership within 2 minutes.

The `[Group Membership]` section of the INF defines the exact membership. Provide a `-ExportPolicy` switch that generates `restricted.inf` from the current baseline so the two enforcement layers cannot drift apart.

Caveats to document: Restricted Groups replaces membership wholesale, so an incomplete list will remove legitimate accounts on the next refresh. Test with `-DryRun` and a generated INF before applying. This layer is slow (minutes, not seconds), which is why it is a backstop rather than the primary control.

### Layer 2 — Event-triggered removal

Variant A or Variant B. Seconds of latency. Primary control.

### Layer 3 — Reconciliation

Reads live membership on a fixed interval and corrects divergence regardless of what the event log shows. Also runs the identity checks from section 4.5. This is the layer that survives log clearing, audit disabling, and any technique that never generates a group-addition event.

### 6.4 Timing profile

The event runs across two days with staffed shifts of roughly 8 hours. The range stays open to offensive players outside those shifts, so the tool runs continuously and is unsupervised for a large share of that time. Intervals are set for continuous unsupervised operation. Every interval below is configurable, and these are the defaults.

| Component | Interval | Reason |
|---|---|---|
| `GG-Trigger` | Event-driven, 1 to 5 s | Primary control |
| `GG-Reconcile` | 20 s | Real fallback if the trigger is killed. Worst-case exposure becomes 20 s instead of 60 s. |
| `GG-Watchdog` | 60 s | Time between an adversary deleting the tasks and them coming back |
| `GG-Policy` | 120 s | Layer 1, independent of everything above |
| Heartbeat | 30 s | A missed beacon is noticed within one minute |
| Allowlist provider refresh | 300 s | Unchanged. The allowlist should not be changing often during a block. |

Worst-case time to removal, with the event trigger dead and the reconcile task dead: 120 s via `GG-Policy`. With reconcile alive: 20 s. With everything healthy: under 5 s.

Resource cost of the 20-second sweep is a membership enumeration of ten groups. On any host in scope this is negligible. The identity checks from section 4.5 are heavier and run on a separate 5-minute cycle inside the same task rather than on every pass.

### 6.5 Unattended operation

The range remains open to offensive players overnight while defenders are absent. There is no closed period, only a period with no operator. Roughly half of total adversary contact time occurs with nobody watching.

This inverts the default posture. During a staffed shift, ambiguity can be escalated to a human. Overnight it cannot. An alert with no reader is not a control, and any behaviour that waits for confirmation is a disarm primitive an adversary can trigger deliberately.

`-Unattended` changes the following, and nothing else:

| Behaviour | Staffed | Unattended |
|---|---|---|
| Integrity failure (baseline or script hash mismatch) | Alert, drop to alert-only, wait for `-Force` | Restore from the protected copy, keep enforcing, log 9004 |
| Provider chain `halt` on failure | Drop to alert-only | Fall back to the last cached good set and keep enforcing |
| `alert`-action groups | Stay alert-only | Promoted to `remove`, subject to the scoring decision below |
| Identity anomalies (4.5) | Alert-only | Alert-only, unchanged. Automated remediation of identity attributes stays out of scope. |
| Unresolvable ambiguity | Escalate | Take the action that preserves the smaller blast radius, and log the reasoning |

Scoring is assumed live overnight. The tool acts anyway. Holding broad-membership groups at `alert` overnight is not an acceptable answer, because an alert nobody reads for eight hours is indistinguishable from no control at all.

That assumption creates the central design problem: act autonomously, unsupervised, on scored infrastructure, with no operator to correct a mistake for eight hours. The resolution is not to act less. It is to make every action reversible and to verify its effect, so a wrong action costs minutes of morning cleanup instead of a night of points. Section 9.1 specifies this.

### 6.6 Surviving an unsupervised adversary

Eight uninterrupted hours is enough time to read the script off disk, map the recovery logic, and dismantle it in the correct order. The design assumption is that the adversary knows exactly how this works.

**Mechanism diversity.** All four tasks depend on the Task Scheduler service. Stopping `Schedule` kills the entire system in one action. Add a second, independent execution path:

```
sc.exe create GroupGuardSvc binPath= "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\gg\GroupGuard.ps1 -Mode Service" start= auto
sc.exe failure GroupGuardSvc reset= 0 actions= restart/5000/restart/5000/restart/5000
```

`-Mode Service` runs the reconcile and policy loops internally on its own timers. The service and the scheduled tasks each verify the other exists and is running, and each recreates the other. Neither is authoritative. Killing one restores it from the other; killing both simultaneously and permanently requires more sustained access than killing one.

Configure service recovery to restart on failure, as above, so a simple `sc stop` or process kill self-heals in 5 seconds without any supervisor involvement.

**Integrity of what enforces.** `restricted.inf` is now a high-value target: an adversary who edits it turns Layer 1 into an enforcement engine for their own membership list, reapplied every 2 minutes by us. Before every `secedit` run, verify the INF against a SHA256 held in two locations (`HKLM\SOFTWARE\GroupGuard\Integrity` and a file outside `C:\ProgramData\gg`). On mismatch, regenerate the INF from the baseline, log 9013, and proceed. The same two-location hash protection covers `GroupGuard.ps1`, `GroupGuard.Core.ps1`, `baseline.json`, and `config.json`.

Keep a read-only reference copy of all four under a separate path with an ACL granting SYSTEM read and nothing else, so restoration has a source that is not the file being attacked.

**Tamper responses, all automatic.**

| Observed | Response |
|---|---|
| Task deleted or disabled | Recreate and enable |
| Service stopped or deleted | Restart or recreate from the task side |
| Script or baseline hash mismatch | Restore from reference copy, continue enforcing |
| `restricted.inf` hash mismatch | Regenerate from baseline, continue enforcing |
| Audit subcategory disabled (4719) | Re-arm via `auditpol` |
| Security log cleared (1102) | Log locally, continue. Reconciliation does not depend on the log. |
| Event Log service stopped | Reconciliation continues. Log 9014. |
| Allowlist provider unreachable | Last cached good set |

Every response is logged with enough detail for morning reconstruction. None of them waits for input.

**Forensic durability.** The overnight JSONL is the only account of what happened. Write it to two paths on different volumes where available, and mirror high-severity entries (9001, 9002, 9004, 9005, 9008, 9012, 9013, 9014, 9015, 9017) to a third location. If a collector is reachable, forward them off-box: a log the adversary cannot reach is worth more than a log they can delete.

### 6.6b No human in the loop

Any behaviour that assumes someone will read something, decide something, or approve something is a gap during the unattended window. The following are the places where that assumption was present, and what happens instead.

| Assumption | Unattended behaviour |
|---|---|
| Integrity failure alerts and waits for `-Force` | Restores from reference copy and keeps enforcing |
| Provider chain `halt` drops to alert-only | Falls back to last cached good set and keeps enforcing |
| Identity anomaly (4.5) is alert-only | Bounded compensating action, below |
| Protected SID added to a group is left alone | Removed from groups it did not hold at baseline, below |
| Digest tier is read every 15 minutes | Accumulates into the morning report, nothing is discarded |
| Interrupts reach someone | Queued and persisted. On `-ShiftStart` they are replayed in full, ordered, with their counts. An interrupt raised at 02:14 is not lost because nobody was there at 02:14. |
| Contested SID after auto-revert is investigated | Stays under continuous observation, every action it performs is recorded, and it is first in the morning report |

**Identity anomalies overnight.** Rewriting identity attributes stays out of scope, unattended or not. But leaving a RID-hijacked or `sIDHistory`-injected account fully operational until morning is not an answer either. Unattended, the compensating action is to disable the account, which is bounded, reversible, journaled, and does not touch the attribute that was manipulated. If the account is protected or is a service logon identity, do not disable it: log at high severity, keep it under continuous observation, and leave it running. Losing a scored service to an automated disable is a worse outcome than an adversary holding an account for the remaining hours.

**Protected SIDs, corrected semantics.** Protection previously meant the tool would never act on the SID at all, which handed an adversary a trivial bypass: add a protected account to Domain Admins and the tool declines by design. Protection means the account is never disabled and never deleted, and is never removed from a group it held at baseline capture. It does not mean the account may be added anywhere freely. A protected SID appearing in a group it did not hold at baseline is removed from that group like any other, because removing a membership the account never legitimately had cannot break the service that account serves.

### 6.7 Shift boundaries

Shift transitions still matter, they just no longer bound adversary activity.

**`-ShiftEnd`**, run before leaving: verify all components healthy, refresh all reference copies and hashes, snapshot current membership to `shift-end.json`, confirm `-Unattended` is active, and print a go/no-go. Do not leave with any component in a degraded state; overnight is the wrong time to be one failure from zero coverage.

**`-ShiftStart`**, run on arrival, is now a triage tool rather than a gate. Enforcement has been running all night and does not wait for it.

1. Diff current membership against `shift-end.json` and report every difference.
2. Produce an overnight timeline from the JSONL: detections, removals, failures, tamper responses, integrity restorations, heartbeat gaps.
3. Report every account currently present that was not in the shift-end snapshot, and every allowlisted account that has disappeared.
4. Report every 9003 (removal failed) and every 9012 (identity anomaly), which are the entries most likely to represent something still live on the host.
5. Run the full section 4.5 identity sweep.
6. Exit non-zero if anything in steps 3 or 4 is non-empty.

The most useful overnight output is not "nothing happened." It is a timeline showing what was attempted, what the tool did about it, and what it could not fix. Design `-Report` for someone reading it at 8am with coffee and fifteen minutes.

---

## 7. Variant A — Local agent

Four scheduled tasks, running as SYSTEM at highest privilege, all with an `AtStartup` trigger and `StartWhenAvailable` set.

| Task | Trigger | Role |
|---|---|---|
| `GG-Trigger` | Security log event subscription | Immediate detection and removal |
| `GG-Reconcile` | Every 20 seconds | Full sweep, heartbeat. Identity checks on a 5-minute sub-cycle. |
| `GG-Watchdog` | Every 60 seconds and at startup | Recreate missing tasks, verify audit policy, verify script hash |
| `GG-Policy` | Every 120 seconds | Layer 1 `secedit` reapplication, independent of the above |

A 20-second repetition requires the task trigger's repetition interval to be expressed in the XML directly. The Task Scheduler UI enforces a 1-minute minimum; the XML schema does not. Validate that the registered task actually repeats at the requested interval rather than assuming registration succeeded.

Event subscription XPath:

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">
      *[System[(EventID=4728 or EventID=4732 or EventID=4756 or EventID=4720 or EventID=4765 or EventID=1102 or EventID=4719)]]
    </Select>
  </Query>
</QueryList>
```

Task action:

```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\gg\GroupGuard.ps1 -Mode Trigger -Enforce
```

Implementation notes:

- Register tasks from XML (`Register-ScheduledTask -Xml`). `New-ScheduledTaskTrigger` cannot express XPath event subscriptions.
- Expected trigger latency is 1 to 5 seconds.
- Do not use WMI permanent event subscriptions. That mechanism is a known persistence technique and will generate noise in our own detection tooling.
- Guard against concurrent execution with a named `System.Threading.Mutex`.
- The reconcile loop is authoritative. The event trigger is an optimization and can miss events if the Task Scheduler service is stopped.

---

## 8. Variant B — WEF collector

Source-initiated subscriptions are the correct model. Sources contact the collector, the collector needs no outbound credential access to each endpoint, and hosts can be added without reconfiguring the collector.

### Source configuration (per monitored host)

```
HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
  1 = Server=http://collector.team4.blue:5985/wsman/SubscriptionManager/WEC,Refresh=30
```

```
winrm quickconfig -q
wevtutil sl Security /ca:'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-20)'
net localgroup "Event Log Readers" "NT AUTHORITY\NETWORK SERVICE" /add
```

Audit prerequisites from section 4.3 apply on every source host.

### Collector configuration

```
wecutil qc /q
wecutil cs GroupGuard-Subscription.xml
```

Subscription tuning matters here. Default batching adds minutes of latency, which is unacceptable for a control that is supposed to remove an attacker within seconds. Use a dedicated low-latency subscription for the group-change events rather than folding them into a general-purpose one:

```xml
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>GroupGuard-GroupChanges</SubscriptionId>
  <SubscriptionType>SourceInitiated</SubscriptionType>
  <Enabled>true</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>Custom</ConfigurationMode>
  <Delivery Mode="Push">
    <Batching>
      <MaxItems>1</MaxItems>
      <MaxLatencyTime>1000</MaxLatencyTime>
    </Batching>
    <PushSettings>
      <Heartbeat Interval="30000"/>
    </PushSettings>
  </Delivery>
  <Query><![CDATA[
    <QueryList>
      <Query Id="0" Path="Security">
        <Select Path="Security">*[System[(EventID=4728 or EventID=4732 or EventID=4756 or EventID=4720 or EventID=4765 or EventID=1102 or EventID=4719)]]</Select>
      </Query>
    </QueryList>
  ]]></Query>
  <ReadExistingEvents>false</ReadExistingEvents>
  <TransportName>http</TransportName>
  <ContentFormat>RenderedText</ContentFormat>
  <Locale Language="en-US"/>
  <LogFile>ForwardedEvents</LogFile>
</Subscription>
```

`MaxItems=1` with a 1000 ms `MaxLatencyTime` forwards security-critical events immediately instead of batching them. `ConfigurationMode` may alternatively be set to `MinLatency`, which selects push delivery with minimal delay; use `Custom` when the exact values need to be pinned. A second subscription with normal batching can carry the lower-priority secondary events without affecting this one.

### Collector script

`GroupGuard-Collector.ps1`:

1. Subscribes to `ForwardedEvents` locally using the same scheduled-task event-trigger pattern as Variant A, plus a 60-second polling loop as a fallback.
2. Extracts the originating host from the event's `Computer` field.
3. Resolves the allowlist for that host and group through the provider chain. Host-specific baselines resolve as `allowlist.{hostname}.json` under the Share or File provider, with a `_default.json` fallback.
4. Applies safety controls (section 9).
5. Remediates over WinRM: `Invoke-Command -ComputerName $sourceHost -Credential $cred -ScriptBlock { ... }`.
6. Verifies removal with a follow-up membership read.
7. Maintains a per-host liveness table from WEF heartbeats and logs event 9011 when a source stops forwarding for more than 3 minutes.

Credential handling:

- Domain: a gMSA, or a dedicated delegated account with only the rights needed to modify the monitored groups on target hosts. Not Domain Admin.
- Workgroup: `Export-Clixml` of a `PSCredential` under DPAPI, readable only by the collector's service account. Document that this binds the file to that account and machine.
- Never written into the script or into logs.

Trade-offs to document:

- Remediation latency is higher than Variant A even with the tuned subscription.
- The collector is a single point of failure and a high-value target. If it is compromised, its credential reaches every source host.
- Rendered-text forwarded events are shaped differently from locally generated ones. The parser must handle both.
- If WinRM to a source host is unavailable, log event 9003 and alert. Do not retry indefinitely.

Variants A and B may run simultaneously. Variant A performs the removal, Variant B observes that the member is already gone. The collector must treat "member not present" as success.

### Which variant enforces

Under the operating conditions in section 6.4, Variant A is the enforcement path and Variant B is the visibility path. Reasons, in order of weight:

1. Remediation over WinRM fails closed the moment an adversary disables WinRM, blocks 5985, or modifies the firewall on a source host. Local removal has no such dependency.
2. The collector holds a credential valid against every source host. Losing the collector is worse than losing any single host.
3. Even with `MaxItems=1`, forwarding plus a WinRM round trip is slower than a local task.

Run Variant B in `-DryRun` alongside Variant A in `-Enforce`. The collector then provides a single pane showing group changes across the fleet, per-host liveness, and any host where Variant A failed to act, without being load-bearing. Configure the collector for enforcement only for hosts where the local agent cannot be installed.

---

## 9. Safety controls

Evaluated before every removal. A failed control downgrades the action to alert-only.

- **Protected SIDs.** Never disabled, never deleted, never removed from a group they held at baseline capture. Removable from any group they did not hold at baseline. Defaults: RID 500, `S-1-5-18`, `S-1-5-19`, `S-1-5-20`. Extended via `-ProtectedSids` and by automatic service-identity discovery.
- **Non-empty critical group.** If a removal would leave a `remove`-action group with no remaining allowed member, abort and alert.
- **Rate limit, per member SID.** Track removals per `(groupSid, memberSid)`. Three or more removals of the same member within 5 minutes means an automated re-add loop: keep removing, but escalate to high-severity alert and record the subject SID performing the re-add, which is the account that needs to be dealt with.
- **Global circuit breaker.** Set high, at 50 removals per 5 minutes, and it must not fully disable enforcement. On breach, continue removing from `remove`-action groups but suspend removals in `alert`-action groups and log 9008. A low global breaker is an attack surface: flooding a monitored group with disposable SIDs would otherwise disable protection of the group the adversary actually cares about. Removal is cheap; the breaker exists to catch a feedback loop in our own code, not to ration legitimate defensive action.
- **Nested groups.** A group nested inside a monitored group is evaluated as a member. Recursion depth configurable, default 3.
- **Self-reference.** If the `AdGroup` provider is used, that group is itself monitored and cannot be its own allowlist authority.
- **DryRun accounting.** In `-DryRun`, log event 9009 with the full action that would have been taken.

### 9.1 Closed-loop response

Detection and removal alone is an open loop: the tool acts and never learns whether the action was correct. Unsupervised, on scored infrastructure, that is the gap that turns a false positive into a lost night. Each response runs as a full cycle.

**Trigger.** A group-addition event, or a divergence found by reconciliation.

**Enrich.** Before acting, gather what is cheaply available about the member SID: creation time from 4720 within the correlation window, whether it is a service logon identity, whether it holds an active session, whether it existed in the baseline, and which subject SID performed the addition. This is what separates confidence tiers below, and it costs milliseconds.

**Decide.** Graduated by confidence, not uniform:

| Signal | Confidence | Action |
|---|---|---|
| Account created within 60 minutes, then added to a monitored group | High | Remove from group, disable the account, journal. Never auto-reverted. |
| SID absent from the baseline and not a service logon identity | High | Remove from group, journal |
| SID present in the baseline but not in the group's allowlist | Medium | Remove from group, journal, eligible for auto-revert |
| SID is a service logon identity or has an active session | Low | Remove from group, journal, eligible for auto-revert, flagged in the morning report |

Nothing in this table stops at alert. The tiers change reversibility and scrutiny, not whether the tool acts.

**Act.** Perform the removal. Write a rollback record first, not after: group SID, member SID, prior membership state, timestamp, triggering event, confidence tier. A removal that is not journaled must not proceed.

**Verify.** This is the step that makes unattended enforcement defensible. Probe the scored services on the host and compare to the pre-action state. Probe configuration:

```json
{
  "probes": [
    { "name": "web",  "type": "http", "url": "http://127.0.0.1/", "expectStatus": [200,301,302], "timeoutMs": 3000 },
    { "name": "smb",  "type": "tcp",  "port": 445, "timeoutMs": 2000 },
    { "name": "sql",  "type": "tcp",  "port": 1433, "timeoutMs": 2000 }
  ],
  "probeIntervalSeconds": 30,
  "postActionDelaySeconds": 10,
  "postActionProbeCount": 3
}
```

A 30-second background probe loop maintains rolling service state, so there is always a valid "before" reading. After a removal, wait `postActionDelaySeconds` and probe three times.

**Compensate.** If a service that was healthy before the action is unhealthy after it, and the removal was in an auto-revert-eligible tier, restore the membership from the rollback record, log 9015, and mark that SID contested. Then:

- Do not revert a second time for the same SID. One revert is a correction; two is a loop an adversary can drive.
- After reverting, keep the SID under continuous observation and record every action it performs. A restored member is not a cleared member.
- Never revert a high-confidence removal. If a service dies within seconds of removing an account created ten minutes earlier, the account is not what the service depended on.
- If the service is still unhealthy after the revert, the removal was not the cause. Log that conclusion explicitly so the morning triage does not chase it.

**Record.** Every cycle writes one JSONL entry containing all six phases, including the probe readings before and after. This is what makes a night reconstructable.

### 9.2 Rollback

`-Rollback [-Since <time>] [-Id <n>] [-All]` replays journal records in reverse. The journal is append-only, hash-chained so tampering is detectable, and stored with the same two-location protection as the baseline.

Reversibility is what permits aggression. A removal that can be undone in fifteen seconds at 8am does not need to be hesitant at 2am.

### 9.3 Preventing the false positive rather than correcting it

Correction is the backstop. Cheaper measures run first, at `-ShiftEnd`:

- Enumerate every account configured as a service logon identity (`Win32_Service.StartName`, scheduled task principals, IIS application pool identities) and add each resolved SID to the protected list automatically. This removes most of the realistic ways to break a scored service, without needing to know which service is scored.
- Record which ports are listening and responding, and generate the probe configuration from that rather than hand-writing it.
- Record accounts with active sessions.

An account discovered this way is protected, not allowlisted: it is still reported if it appears somewhere it should not be.

### Identifying accounts that must not be removed, without knowing their SID in advance

The scoring-engine SID is not required before deployment. Use this sequence:

1. Harden the host manually first: remove known-bad accounts, reset credentials, verify group membership by hand.
2. Run `-Baseline`. Everything legitimately present at that moment is captured as allowed, including any service or scoring account, whether or not its purpose is known.
3. Run `-Discover`. This reports, for the preceding period: accounts with repeated network logons (4624 type 3) from outside the host's own subnet, accounts configured as service logon identities, accounts holding privileges through 4672, and accounts with active sessions. This is the candidate list for `-ProtectedSids`.
4. Run in `-DryRun` for 10 minutes and read the 9009 entries. Ten minutes is enough because the baseline was captured minutes earlier and the expected 9009 count is zero, so any entry at all is a signal to stop and look rather than to wait longer. Do not extend it: a longer dry run is a meaningful fraction of an 8-hour block spent unprotected, and it overlaps the period of heaviest adversary activity.
5. Add confirmed candidates to `-ProtectedSids` and switch to `-Enforce`.

Split enforcement rather than delaying it. Go to `-Enforce` immediately on the groups where a false positive is least likely and the cost of delay is highest (Administrators, Backup Operators, Server Operators, Account Operators), and hold the broader-membership groups (Remote Desktop Users, Performance Log Users, Distributed COM Users) at `alert` until the first 9009 entries have been reviewed. This is what the per-group `action` field is for.

The baseline capture in step 2 is the actual safety mechanism. The protected list is a second layer for accounts that might legitimately appear after the baseline was taken.

---

## 10. Alerting and operator load

The defending team is small and will be saturated for most of both shifts. Attention is the scarcest resource in this system, scarcer than CPU or bandwidth. The alerting design follows from that.

**Governing rule: everything detected is reported. What differs is whether it interrupts you.**

Detection and remediation is information the team needs, even when it succeeded. Knowing that four accounts were added to Administrators on WEB01 in the last ten minutes tells you where the adversary is working, which is often more valuable than the removal itself. Suppressing handled events to keep the screen clean would trade away the visibility the tool exists to provide.

So there is no silent-because-successful category. There is a category that needs someone to act, and a category that is there to be seen.

### 10.1 Tiers

| Tier | Delivery | Contents |
|---|---|---|
| Action | Interrupts | The tool could not resolve it, or resolved it in a way that leaves an ambiguous state. Section 10.2. |
| Handled | Always emitted to the live feed and all configured sinks, no interrupt | Every detection with its outcome: what was added, where, by which subject, what the tool did, whether it worked |
| Noise | Log only | Heartbeats, probe state changes, policy reapplications, provider cache hits |

A Handled notification is a complete statement, not a counter: host, group, member SID, subject SID, action taken, result, elapsed time. It is written to the same sinks as an Action alert, marked as informational, and it appears in the live feed. It just does not pull anyone off what they are doing.

The practical difference: at 02:14 the team sees a line appear saying WEB01 had an account added to Administrators and it was removed in 3 seconds. Nobody has to respond. Everybody knows the adversary is on WEB01.

### 10.2 What interrupts

Every entry here shares one property: a human has to do something, because the tool either could not act or acted in a way that leaves an ambiguous state.

| Condition | Why it needs a person |
|---|---|
| 9003 removal failed | Something privileged is live on that host and the tool cannot fix it |
| 9015 auto-revert fired | A scored service degraded and a contested SID now holds membership again |
| 9012 identity anomaly | RID or attribute manipulation. Deliberately not auto-remediated. |
| Protected SID added to a group it did not hold at baseline | Removed like any other, but the fact that a protected account was used is worth knowing |
| Successful removal from a domain-level group (Domain Admins, Enterprise Admins, Schema Admins) | The removal worked, but the actor already held domain privilege to perform it. The group membership is the symptom. |
| 9011 host stopped forwarding, or heartbeat gap over 3 minutes | An agent is gone. Absence of notifications from that host now means nothing. |
| 9013 integrity restoration, third occurrence on a host within 15 minutes | Sustained tampering rather than a one-off |
| 9008 global breaker | Volume beyond the expected shape |

A successful removal from local Administrators does not interrupt. It is still reported, in full, in the Handled feed.

### 10.3 Anti-flood

Rollup applies to interrupts. It does not delete information from the Handled feed: under flood, the feed compresses visually but every event stays queryable and stays in the JSONL.

- Interrupts deduplicate on `(host, class, groupSid, memberSid)`. A repeat within 10 minutes increments a counter on the existing alert instead of raising a new one.
- Roll up interrupts by host: eleven similar conditions on one host produce one alert reading "WEB01: 11 failed removals, first at 02:14, latest at 02:31", not eleven interrupts.
- Escalate on novelty, not volume. A new condition class, or an existing class appearing on a new host, warrants a fresh interrupt.
- Hard ceiling of 6 interrupts per 15 minutes across the fleet. Beyond that, collapse to a single "fleet under sustained attack" alert pointing at the dashboard.
- The Handled feed has no ceiling. When it is moving fast, that is the signal, and the team should be able to watch it move.
- Every interrupt carries one line stating what to do about it.

### 10.4 Delivery

Sinks are pluggable, configured like the allowlist chain, and multiple sinks can be active at once.

| Sink | Use | Notes |
|---|---|---|
| `Console` | `-Watch` dashboard | Primary during a staffed shift |
| `File` | Append to a UNC path on the collector or a share | Simple, no credentials, tailed by anyone |
| `Dns` | Encoded alert-class beacon | One-way, survives most breakage, no secrets. Extends the heartbeat channel rather than adding a new dependency. |
| `EventLog` | Local Application log | For SIEM pickup |
| `Syslog` | SIEM ingestion | RFC 5424 over UDP or TCP. Native via `System.Net.Sockets`, no agent required. |
| `Webhook` | Team chat, if one exists | Off by default. URL lives in a separate config file with a restricted ACL, never in the script. |

`-Watch` renders a single screen, refreshed every 5 seconds, meant to sit on one laptop that someone glances at:

```
GroupGuard  fleet 12 hosts   02:41:07   ENFORCE / UNATTENDED

NEEDS YOU (3)
  WEB01   removal failed        S-1-5-21-...-1109 -> Administrators   02:31  x11
  DC01    Domain Admins removed S-1-5-21-...-1042 by ...-1103         02:19
  SQL02   no heartbeat 6m                                             02:35

HANDLED
  02:41:02  WEB01  Administrators      + ...-1122  by ...-1109   removed  2.9s
  02:40:31  WEB01  Backup Operators    + ...-1122  by ...-1109   removed  3.1s
  02:38:55  APP02  Remote Desktop Users+ ...-1131  by ...-1042   removed  4.0s
  02:37:12  WEB01  Administrators      + ...-1121  by ...-1109   removed  2.7s
  02:35:48  FS01   Administrators      + ...-1118  by ...-1103   removed  3.3s

LAST 15 MIN   detected 47   removed 44   failed 3   reverted 0
```

The Handled feed is the point of the screen, not filler under the alerts. It is where the shape of the attack becomes visible: in the example above, subject `...-1109` is working WEB01 repeatedly, which is worth knowing even though every attempt was defeated. The top list is what stops you from working; the middle is what tells you what is happening.

### 10.5 Heartbeat

Every `intervals.heartbeatSeconds`, default 30 per section 6.4, from the reconcile loop (Variant A) or from the collector on behalf of each tracked host (Variant B).

Two thresholds derive from that interval and are deliberately different. Three missed intervals marks the host STALE in the console view (section 12.6), which is a display state and a reactivation trigger. Three minutes without a record raises the interrupt in section 10.2 and logs 9011. The console notices first and acts first; the interrupt exists for the case where acting did not help.

Two forms, serving different purposes.

**Liveness beacon**, DNS or ICMP, minimal and dependency-free: `Resolve-DnsName -Name "hb-{host}-{status}-{seq}.{zone}" -Type A -QuickTimeout -ErrorAction SilentlyContinue`. Status values: `ok`, `deg`, `dry`. `seq` is a monotonic counter persisted across runs so gaps are detectable. This survives almost any breakage and is what tells you a host is alive when nothing else gets through.

**Health record**, pushed on the same interval through the normal sinks, carrying component-level state. This is what makes fleet health readable without touching any host:

```json
{
  "ts": "2026-08-08T02:41:00Z", "tool": "groupguard", "eventId": 9006, "tier": "noise",
  "host": "WEB01", "seq": 4471, "status": "ok",
  "version": "1.0.3", "configHash": "9f2c...", "baselineHash": "41ab...", "profile": "unattended", "mode": "enforce",
  "components": {
    "taskTrigger": "running", "taskReconcile": "running", "taskWatchdog": "running", "taskPolicy": "running",
    "service": "running", "auditPolicy": "ok", "integrity": "ok", "reentry": "ok"
  },
  "lastAction": "2026-08-08T02:40:31Z",
  "selfHealCount15m": 0,
  "queueDepth": 0
}
```
- ICMP fallback: `Test-Connection -ComputerName <beacon> -Count 1 -BufferSize <64|72|80>`, buffer size encoding status.
- Beacon traffic is unauthenticated cleartext telemetry. No counts, no member identifiers, nothing beyond what is already visible on the wire.

---

## 11. Logging

Event Log source `GroupGuard` in the Application log, created idempotently at install.

| ID | Event |
|---|---|
| 9001 | Unauthorized addition detected |
| 9002 | Member removed |
| 9003 | Removal failed |
| 9004 | Baseline changed or hash mismatch |
| 9005 | Audit policy tampered or Security log cleared |
| 9006 | Heartbeat sent |
| 9007 | Allowlist record rejected |
| 9008 | Rate limit breached |
| 9009 | Simulated action (DryRun) |
| 9010 | Missing scheduled task recreated |
| 9011 | Source host stopped forwarding (Variant B) |
| 9012 | Identity anomaly detected (section 4.5) |
| 9013 | Integrity restoration performed |
| 9014 | Supporting service or component unavailable |
| 9015 | Action auto-reverted after service degradation |
| 9016 | Service probe state change |
| 9017 | Re-entry path detected and remediated (section 4.6) |

Console-originated records use 9101 to 9109, listed in section 12.5.6. They share the section 11.2 schema with `variant` set to `console`, so a single SIEM parser covers both ranges.

Parallel JSONL to `C:\ProgramData\gg\gg.log`, one object per line, rotation at 10 MB with 5 files retained. The field set is the normalized schema in section 11.2, identical across every sink. There is no second, reduced schema for the file sink: the console parses JSONL directly, so a field omitted here is a field the console cannot show.

`-Report [-Hours 24]` produces a readable summary from the JSONL.

---

### 11.1 SIEM integration

Four shipping paths. Implement the syslog sink and the field schema in Tier 1; the rest are configuration, not code.

| Path | Mechanism | When |
|---|---|---|
| Syslog sink | RFC 5424 over UDP 514 or TCP, direct from the agent | Default. No agent to install, works on every host, survives loss of the collector. |
| Event Log | `Application` / source `GroupGuard`, IDs 9001-9017 | When a log-shipping agent is already deployed |
| WEF | Custom events forwarded to the collector, then one forwarder to the SIEM | When Variant B exists. One integration point instead of N. |
| JSONL tail | An agent reads `C:\ProgramData\gg\gg.log` | Filebeat, NXLog, Splunk UF, Wazuh |

Configure syslog per host with `-SyslogServer <ip> -SyslogPort <port> -SyslogProtocol udp|tcp`. Prefer TCP where reachable: UDP silently discards under load, which is exactly when the events matter. Failure to reach the syslog server must never block or slow a removal. Queue and drop oldest.

### 11.2 Field schema

Every sink emits the same normalized fields so SIEM rules do not have to be rewritten per transport.

```json
{
  "ts": "2026-08-08T02:41:02.317Z",
  "tool": "groupguard",
  "ver": "1.0",
  "host": "WEB01",
  "variant": "agent",
  "eventId": 9002,
  "tier": "handled",
  "severity": "medium",
  "action": "remove",
  "result": "success",
  "mode": "enforce",
  "unattended": true,
  "groupSid": "S-1-5-32-544",
  "groupName": "Administrators",
  "memberSid": "S-1-5-21-1-2-3-1122",
  "memberName": "svc_temp",
  "subjectSid": "S-1-5-21-1-2-3-1109",
  "subjectName": "jdoe",
  "subjectLogonId": "0x3e7",
  "sourceEventId": 4732,
  "confidence": "high",
  "elapsedMs": 2900,
  "rollbackId": 412
}
```

Fields absent from a given event are omitted rather than null. `tier` is one of `action`, `handled`, `noise`, which lets the SIEM apply the same triage split as section 10 without reimplementing it.

### 11.3 DNS Server audit collection

Collected as a log source, not built into this tool. Relevant when a DNS server is in scope, and directly relevant if the DNS allowlist provider is enabled, since these events are what would reveal poisoning of the zone the allowlist is read from.

Audit events are on by default. Analytical events are not and are high volume; leave them off unless a specific need appears.

Log: `Microsoft-Windows-DNS-Server/Audit`

| ID | Meaning |
|---|---|
| 513 | Zone deleted |
| 514 | Zone updated, setting changed |
| 515 | Resource record created |
| 516 | Resource record deleted |
| 517 | All records of a type and name deleted (RRSET) |
| 518 | All records at a node deleted |
| 519 | Record created via dynamic update, includes source IP |

Events carry the account name and SID of the principal that made the change, which is what makes them useful rather than merely informative.

Ship the log to the SIEM by the same path chosen above. Detection content worth writing:

- Any 515, 516, or 517 touching names used by the allowlist provider. A record create under that prefix from an unexpected principal is an attempt to authorize an account.
- 513 and 518 on any zone in scope.
- 519 from a source IP outside the expected range.
- 514 where the changed setting affects transfer or update permissions.

The full event table is in the Microsoft DNS logging and diagnostics documentation, linked in section 18.

---

## 12. CLI, configuration, and console

### 12.1 Configuration

Every tunable value lives in one file. Nothing that an operator may need to change under pressure requires editing the script.

`C:\ProgramData\gg\groupguard.config.json`

```json
{
  "profile": "unattended",

  "intervals": {
    "reconcileSeconds": 20,
    "watchdogSeconds": 60,
    "policySeconds": 120,
    "heartbeatSeconds": 30,
    "identityCheckSeconds": 300,
    "allowlistRefreshSeconds": 300
  },

  "enforcement": {
    "mode": "enforce",
    "unattended": true,
    "recurseDepth": 3,
    "perMemberRemovalsBeforeEscalation": 3,
    "globalBreakerPer5Min": 50,
    "autoRevertEnabled": true,
    "maxRevertsPerSid": 1
  },

  "protectedSids": [],
  "autoProtectServiceIdentities": true,

  "reentry": {
    "enabled": true,
    "binaries": ["sethc.exe","utilman.exe","osk.exe","Magnify.exe","Narrator.exe","DisplaySwitch.exe","AtBroker.exe"],
    "ifeoEnumerateAll": true,
    "remediate": true
  },

  "allowlist": {
    "providers": [
      { "type": "File", "enabled": true, "merge": "union", "path": "C:\\ProgramData\\gg\\baseline.json" },
      { "type": "Dns", "enabled": false, "merge": "union", "zone": "team4.blue", "requireSignature": true }
    ],
    "onProviderFailure": "continue"
  },

  "probes": {
    "enabled": true,
    "autoGenerateFromListeningPorts": true,
    "probeIntervalSeconds": 30,
    "postActionDelaySeconds": 10,
    "postActionProbeCount": 3,
    "targets": []
  },

  "sinks": {
    "console": { "enabled": true },
    "file":    { "enabled": true, "path": "C:\\ProgramData\\gg\\gg.log", "rotateMb": 10, "keep": 5 },
    "syslog":  { "enabled": false, "server": "", "port": 514, "protocol": "tcp" },
    "eventlog":{ "enabled": true },
    "dns":     { "enabled": true, "zone": "team4.blue" },
    "webhook": { "enabled": false, "urlFile": "C:\\ProgramData\\gg\\webhook.url" }
  },

  "queue": {
    "path": "C:\\ProgramData\\gg\\queue",
    "capMb": 50,
    "dropPolicy": "oldest"
  },

  "alerting": {
    "interruptCeilingPer15Min": 6,
    "dedupeWindowMinutes": 10,
    "digestMinutes": 15
  },

  "console": {
    "ingestPaths": ["C:\\ProgramData\\gg\\inbox"],
    "staleIntervals": 3,
    "refreshSeconds": 5,
    "retentionHours": 72,
    "controlPlane": { "enabled": false, "bind": "127.0.0.1", "port": 8787 },
    "autoReactivate": { "enabled": false, "attemptsPerHostPer15Min": 3, "escalateAfterFailedRestarts": 2 }
  }
}
```

Rules:

- Defaults are compiled into the script. The file may be partial; anything absent falls back to the default. A missing or corrupt file must not prevent the tool from running with defaults.
- Precedence: compiled defaults, then file, then CLI parameters. A CLI parameter always wins.
- The config file is covered by the same two-location hash protection and reference-copy restoration as the baseline and the script. It is an enforcement input and therefore a target.
- Hot reload on each reconcile pass, gated on hash verification. Changing an interval does not require restarting anything.

### 12.2 Profiles

Twenty values is too many to tune correctly while under attack. `profile` selects a preset; anything explicitly set in the file overrides the preset.

| Profile | Intent |
|---|---|
| `staffed` | Someone is watching. Integrity failures alert and wait. Identity anomalies alert only. Interrupt ceiling applies. |
| `unattended` | Nobody is watching. Integrity failures self-heal. `alert`-action groups promote to `remove`. Auto-revert active. |
| `conservative` | First deployment or uncertain baseline. Everything reports, nothing removes. Equivalent to `-DryRun` across all groups. |
| `aggressive` | Known-clean baseline, scoring paused. All groups `remove`, auto-revert off, no promotion delay. |

`-ShiftEnd` sets `unattended`. `-ShiftStart` sets `staffed`. Both are single commands, which is the point: the shift transition should not require remembering which six values to change.

**Profile-owned keys are absent from the shipped configuration file, deliberately.** `enforcement.mode`, `enforcement.unattended` and `enforcement.autoRevertEnabled` are what a profile exists to set. If the shipped file also carried them at their default values, the file would win over the preset on every one of them and `profile` would become an inert string: `-ShiftEnd` would report switching to `unattended` and change nothing. This is the one place where deliverable 7's "every key present with its default value" does not apply, and the reason is that the alternative is a shift transition that silently does not happen. `-ShowConfig` reports these three as `profile:<name>`, so the source is visible rather than mysterious. Setting one of them explicitly in the file is still honoured, and is still the way to deviate from a preset on purpose.

### 12.3 Inspecting and changing configuration

- `-ShowConfig` prints the effective configuration with the source of every value: default, file, profile, or CLI. This is the first thing to run when behaviour does not match expectation.
- `-SetConfig <key>=<value>` writes a single value using dotted paths, for example `-SetConfig intervals.reconcileSeconds=10`. Validates the value, updates the integrity hash, no text editor on a server under attack.
- `-TestConfig` validates the file without applying it. Non-zero exit on any error.

### 12.4 Command line



```
GroupGuard.ps1
  -Install [-Enforce] [-ProtectedSids <sid[]>] [-Beacon <ip>] [-ConfigPath <path>]
  -Uninstall
  -Baseline [-Force]
  -Discover [-Hours <n>]
  -ExportPolicy [-Path <path>]
  -ShiftStart
  -ShiftEnd
  -Unattended
  -Rollback [-Since <time>] [-Id <n>] [-All]
  -Watch
  -SyslogServer <ip> [-SyslogPort <n>] [-SyslogProtocol udp|tcp]
  -Mode Trigger|Reconcile|Watchdog|Policy|Service
  -DryRun
  -Enforce
  -Verify
  -Report [-Hours <n>]
  -AllowedSids <sid[]>
  -ShowConfig
  -SetConfig <key>=<value>
  -TestConfig
  -HealthCheck

GroupGuard-Collector.ps1
  -Install [-Enforce] [-CredentialPath <path>] [-HostList <path>] [-ConfigPath <path>]
  -Uninstall
  -Mode Trigger|Poll
  -DryRun
  -Enforce
  -Verify
  -Report [-Hours <n>]

GroupGuard-Console.ps1
  -Fleet | -Feed | -Interrupts | -Host <name> | -AttackShape | -HealthCheck
  -Ingest <path[]> [-Follow]
  -Since <time> | -Hours <n>
  -Filter <expr>
  -Acknowledge <alertId>
  -Report [-Hours <n>] [-Path <path>]
  -EnableControlPlane
  -Verb <verb> -Target <expr> [-Value <v>] [-WhatIf] [-Confirm]
  -AutoReactivate
  -Http [-Port <n>]
```

`-Verify` checks tasks, audit policy, allowlist reachability, file ACLs, and last successful run. Exit code 0 on pass, 1 on fail.

`-ShiftEnd` and `-ShiftStart` implement section 6.7. `-ShiftStart` is triage, not a gate: enforcement runs overnight regardless of whether anyone runs it. It exits non-zero when it finds membership differences or unresolved failures.

`-Unattended` is set by `-ShiftEnd` and cleared by `-ShiftStart`. It is persisted, so it survives a reboot mid-night.

---

### 12.5 Administration console

`GroupGuard-Console.ps1`, run on the collector or on one operator workstation. Single place to see fleet state and, optionally, to act on it.

Two people cannot hold twelve hosts in their heads while being attacked. The console exists so that "what is happening across the fleet right now" has an answer that does not require touching a host. It answers that question and, by design, very little else.

**The read plane is always available and carries no privilege.** It reads a stream of records that agents already emit. Nothing in it can change anything on any host, so it can be left running on a screen for an entire shift with no security consideration beyond disclosure of the records themselves.

**The control plane is off by default and is the most dangerous component in the system.** A console that can act on every defended host is, by construction, the lateral movement path the rest of this design exists to prevent. Compromise it and an adversary inherits fleet-wide privileged execution with a credential already trusted everywhere. Every constraint in 12.5.5 is a mandatory consequence of that.

The console is never required for enforcement. Agents operate fully without it, per section 1.1. Losing the console loses visibility, never protection. This is a hard design constraint, not a preference, and it is what test 51 exists to prove.

#### 12.5.1 Ingestion

The console never opens a session to an agent to read from it. Everything arrives by push, on paths agents are already using for their sinks. Any combination of the three, all optional, configured in `console.ingestPaths`:

| Input | Mechanism | When |
|---|---|---|
| Inbox directory | Agent `File` sink appends to `\\console\gg$\inbox\gg.<host>.jsonl`. Console tails the directory. | Default. No credential on the console side, no listener, works in a workgroup. |
| Syslog listener | RFC 5424 over UDP or TCP per section 11.1, console binds the port | When the syslog sink is already configured for a SIEM and a second copy is free |
| `ForwardedEvents` | Variant B collector, console co-located | When the collector exists |

Rules, all of which follow from the transport being lossy, replayed, and out of order:

- Every line is one section 11.2 record. A line that does not parse increments a counter and is skipped. Malformed input must never stop ingestion, because the input is partly under adversary control.
- Record identity is `(host, ts, eventId, seq)`. Duplicates are discarded on arrival: an agent draining its local queue after a reconnect re-sends records the console may already hold, and section 1.1 requires original timestamps to be preserved rather than rewritten, so duplicates are indistinguishable by content alone.
- Order by `ts`, never by arrival. A 20-minute network partition delivers 40 records in one burst, all of them older than the records already displayed.
- Clock skew: a record whose `ts` is more than 5 minutes ahead of console time marks that host with a skew flag in the fleet grid and is still ingested. Every 15-minute window and every staleness threshold in this section depends on host clocks, so skew is a correctness problem and must be visible rather than silently absorbed.
- Retention `console.retentionHours`, default 72. Older records age out of memory; the source files are not modified. The console never deletes, truncates, or rotates an inbox file. It is a reader.

**Console-persisted state.** One file, `console-state.json`, next to the console script: acknowledgements and auto-reactivate attempt counters. Nothing else. Every view is rebuilt from the record stream on start, so killing the console and restarting it loses only what is in that file, and that file is small enough to be written on every change.

Ingest offsets are explicitly not persisted. They exist for the life of the process so the follow loop reads only what is new; a restarted console re-reads the retention window from the beginning and rebuilds. Storing them would trade the rebuild property for an optimization that record-identity checking already makes unnecessary.

**Ingested records are data, never instructions.** The inbox is writable by every agent and therefore by anything that has compromised an agent. The console displays what it reads and derives counts from it. No record content selects a verb, a target, or an action. The single exception is auto-reactivate (12.7), and it triggers on the *absence* of records, which is the one signal an adversary cannot forge by writing to the inbox.

#### 12.5.2 Derived state

| View | Derived from | Window |
|---|---|---|
| Fleet grid | Latest 9006 health record per host | Current |
| Handled feed | `tier = handled` | Rolling, retention-bounded |
| Interrupt queue | `tier = action`, after the section 10.3 dedupe and rollup | Rolling, acknowledgement-bounded |
| Attack shape | `subjectSid` across all hosts | 15 min, 1 h, full retention |
| Host drill-down | All records for one host | Full retention |
| Drift | `configHash`, `baselineHash`, `version` per host | Current |

Drift is measured against the modal value across reporting hosts, not against a value configured on the console. A console-side expectation is one more thing to remember to update, and it goes stale silently. The mode maintains itself, and the case it handles badly — a fleet where the mode itself has moved — is visible as every host drifting at once, which is unmistakable.

#### 12.5.3 Screens

The terminal form is primary: `Write-Host` positioning, no dependencies, readable over RDP and over a serial console. `-Fleet`, `-Feed`, `-Interrupts`, `-Host <name>`, `-AttackShape`, `-HealthCheck` each render one screen, refreshed every `console.refreshSeconds`. The `-Watch` layout in section 10.4 is the combined default view.

Fleet grid:

```
GroupGuard console   fleet 12   ingest ok (3 sources)   02:41:07

HOST    ST  PROF  MODE     HB     15M: DET REM FAIL REV   OPEN  NOTE
WEB01   DEG unatt enforce   4s      31  28    3   0       3     audit re-armed 3x
APP02   DEG unatt enforce  12s       2   2    0   0       1     queue 1840, sink 6m
DC01    DEG unatt enforce   7s       4   4    0   0       0     integrity restored 2x
SQL02   STL unatt enforce  6m14s     -   -    -   -       1     last seq 3318
WEB02   DRF unatt enforce   9s       0   0    0   0       0     config 3d81 != 9f2c
APP01   OK  unatt enforce   3s       0   0    0   0       0
```

Attack shape, which is the view that turns 40 individual removals into one sentence:

```
ATTACK SHAPE   last 60 min

SUBJECT SID              HOSTS  ADDS  GROUPS                          FIRST   LATEST
S-1-5-21-...-1109        3      27    Administrators, Backup Ops      02:03   02:41
S-1-5-21-...-1103        2       6    Administrators                  02:11   02:35
S-1-5-21-...-1042        1       2    Remote Desktop Users            02:19   02:19

MEMBER SIDS REUSED ACROSS HOSTS
S-1-5-21-...-1122        WEB01 APP02 FS01
```

Host drill-down (`-Host WEB01`): timeline of every record, current membership diff against the last baseline record, effective configuration with the source of each value as reported by the agent, rollback journal entries, and the component states from the latest health record. All of it read from the stream. The console does not query the host to build this screen, which is why it still works for a host that is powered off.

#### 12.5.4 Interrupt lifecycle

Raise, dedupe, roll up, ceiling, acknowledge, replay. The first four are section 10.3 and are implemented in the console because that is where fleet-wide state lives; an agent cannot know that the same class is firing on seven other hosts.

- **Acknowledge** is console-local. It records operator and time, and it removes the interrupt from the top list. It does not touch the host, does not resolve the condition, and does not stop the condition from re-raising on a new occurrence. It means someone has taken it, nothing more.
- **Replay.** Interrupts raised with no operator present are persisted with their counts and first and latest timestamps. They are not aged out and not collapsed by the passage of time. An interrupt raised at 02:14 appears in full at 08:00, and `-ShiftStart` on an agent does not clear it, because the agent has no idea whether anyone read it.
- **Ceiling behaviour is a display decision, not a suppression decision.** When the six-per-15-minutes ceiling engages, the individual interrupts still exist and are still listed under `-Interrupts`. What collapses is the top of the screen. Test 32 requires exactly this.

#### 12.5.5 Control plane

Enabled only with `-EnableControlPlane`. Constraints, all mandatory:

- **Fixed verb list, compiled in, not configurable.**

| Verb | Argument | Reversible | Level |
|---|---|---|---|
| `restart-agent` | none | n/a | 12.7 level 2 |
| `redeploy-agent` | none | n/a | 12.7 level 3 |
| `run-verify` | none | n/a | read-equivalent |
| `set-profile` | one of `staffed`, `unattended`, `conservative`, `aggressive` | yes, prior profile journaled | config |
| `set-config-key` | one dotted key from a compiled allowlist, one scalar value | yes, prior value journaled | config |
| `run-baseline` | none | no | config |
| `rollback` | journal id, or `all` | n/a | remediation |
| `acknowledge-alert` | alert id | yes | console-local |

- **No argument reaches a shell.** Verbs map to fixed parameter sets on `GroupGuard.ps1` at the target. Transport is `Invoke-Command` with a constant script block and typed `-ArgumentList` values, never a script block or command string assembled from console input. `set-config-key` validates the key against a compiled allowlist and the value against that key's declared type and range before anything leaves the console. Test 50 covers both the unknown verb and the injected argument, and both must be rejected before any remote call is made.
- **Bound to `127.0.0.1` only.** Access the console from the console. If remote access is needed, tunnel over SSH. Adding authentication to a loopback service is theatre; restricting the bind is not.
- **Validation order,** which is also the order the code must implement: verb is in the compiled list, target expression resolves, count confirmation if more than one host, per-host rate limit not exceeded, journal the intent, execute, journal the result. A verb whose intent could not be journaled does not execute, for the same reason a removal that could not be journaled does not proceed.
- **Target expressions:** a host name, a comma-separated list, a state selector (`stale`, `degraded`, `drift`, `ok`), or `all`. Any target resolving to more than one host requires explicit confirmation naming the count. `-WhatIf` resolves the target and prints what would happen without acting.
- **Rate limit** of 3 attempts per host per 15 minutes with backoff, shared with auto-reactivate so the two cannot combine to hammer a host all night.
- **Every action journaled** with operator, timestamp, resolved target list, verb, arguments, and result, into the same hash-chained journal as removals.
- **The console credential is the same delegated account** from section 8, with no additional rights. Not a Domain Admin. The console must not be run on a domain controller.

#### 12.5.6 Console event IDs

Console-originated records use their own range so they are separable from agent records in the same stream. Same section 11.2 schema, `variant` set to `console`.

| ID | Event |
|---|---|
| 9101 | Console started, with ingest source list |
| 9102 | Ingest source unreachable or unreadable |
| 9103 | Control verb executed |
| 9104 | Control verb rejected, with the rejection reason |
| 9105 | Auto-reactivation attempted |
| 9106 | Interrupt raised |
| 9107 | Interrupt acknowledged |
| 9108 | Drift detected against fleet mode |
| 9109 | Malformed or duplicate records discarded, with counts |

#### 12.5.10 Graphical operator view

`GroupGuard-Gui.ps1`, Windows Forms, read plane only. It exists for the same reason as the rest of section 10: attention is the scarcest resource on the team, and a screen someone can glance at from across a desk beats a terminal nobody is looking at. It renders the fleet grid, the interrupt queue with its instruction lines, and the Handled feed.

Five constraints, all of which are properties of the implementation rather than operating advice:

- **Never on a defended host.** The agent runs as SYSTEM and headless by design, and an interactive window owned by SYSTEM is an escalation primitive. There is no GUI on the agent side. This runs on an operator workstation in that operator's own user context, unelevated.
- **Read plane only.** The single action available is acknowledging an interrupt, which writes to `console-state.json` and reaches no host. Every verb that touches a defended machine stays in the terminal console behind `-EnableControlPlane`.
- **Every rendered value is adversary-chosen.** Account names, group names and result strings come from a host that may already be owned. They are rendered through ListView items, which are inert text. No control that interprets markup is used, no format string is built from a record, and no filesystem path is built from a record.
- **No listener and no credential.** It reads the same pushed telemetry the terminal console reads.
- **It fails visibly.** A GUI that silently stops updating is worse than no GUI, because a stale screen reads as a calm fleet. Loss of ingest raises the same blind banner the terminal header carries.

One rule governs this view and the HTTP form together, and is worth stating once for both: **a record is data, and rendering it must never be able to execute it.** An adversary who can name an account chooses that name freely, and the name then travels through the agent, the log, the ingest path, and onto the defenders' screen. Anything that renders it into an executable context hands the adversary code execution on the console host, which is the host holding the control plane. The HTTP form therefore builds cells as text nodes rather than markup, sends `X-Content-Type-Options: nosniff`, and carries a Content-Security-Policy permitting no external origin. Text-node construction is the control; the policy is the second line.

#### 12.5.7 HTTP read form

Optional `-Http`, a `System.Net.HttpListener` bound to loopback serving one static page that polls a JSON endpoint. Presentation only, read plane only. No control verb is reachable over HTTP under any configuration, including when the control plane is enabled. It exists because a browser is sometimes easier to read than a terminal, not to add a management surface.

#### 12.5.8 Failure behaviour

| Condition | Behaviour |
|---|---|
| Ingest source unreachable | Log 9102, keep the last known state, mark the source degraded in the header. Do not clear the fleet grid: a console that cannot read is not a fleet that is down. |
| All ingest sources unreachable | Every host ages into STALE on schedule. Header states the console is blind, so STALE is not misread as fleet-wide agent failure. |
| Console process killed | Nothing on any host changes. On restart, views rebuild from the stream and acknowledgements survive in `console-state.json`. |
| Inbox writable by a compromised agent | Records are displayed, never obeyed. Fabricated health records can make a host look healthy; they cannot make the console act. |
| Record flood | Ingestion is bounded per pass, the feed is a ring buffer, and the interrupt ceiling engages. The JSONL sources remain complete and queryable. |
| Agent version drift | Unknown fields are preserved and ignored; missing fields render as absent rather than as errors. |

#### 12.5.9 Build tier

Fleet health aggregation (12.6) is Tier 1. With a dozen hosts and two people, walking machines individually is not a workable failure-detection method, and health is derived entirely from pushed telemetry, so it costs nothing in risk. The full read plane is Tier 2. The control plane is Tier 2 as well, because remote reactivation is an operational necessity rather than a convenience. What stays optional is its scope, not its existence: run with `restart-agent` and `redeploy-agent` alone and leave the configuration verbs disabled if that tradeoff is not worth it.

### 12.6 Fleet health

Derived entirely from pushed health records. No credentials, no sessions to any host, available whether or not the control plane is enabled.

`-HealthCheck` produces one screen for the whole fleet:

```
FLEET HEALTH   12 hosts   02:41:07

OK        8    APP01 APP03 FS01 FS02 SQL01 WKS01 WKS02 WKS03
DEGRADED  3    WEB01  audit policy re-armed 3x in 15m
               APP02  queue depth 1840, sink unreachable 6m
               DC01   integrity restored 2x
STALE     1    SQL02  no health record 6m 14s, last seq 3318

DRIFT          WEB02  config hash mismatch (expected 9f2c, got 3d81)
               APP03  version 1.0.2, fleet is 1.0.3
```

Four states, and the distinction matters operationally:

| State | Meaning | Action |
|---|---|---|
| OK | All components running, no self-heals | None |
| DEGRADED | Reporting, but something is repeatedly failing or self-healing | Look at that host |
| STALE | No health record within `console.staleIntervals` heartbeat intervals, default 3, so 90 s at the default 30 s heartbeat | The agent, the host, or the path is gone. Reactivation candidate. |
| DRIFT | Reporting and healthy, but config hash, baseline hash, or version differs from the fleet mode | Push config, or investigate why it differs |

A host in more than one state is displayed at the most severe: STALE over DEGRADED over DRIFT over OK. A clock-skew flag is orthogonal and shown alongside whichever state applies, because a skewed host's own 15-minute counters cannot be compared to anyone else's.

`-HealthCheck` is also available on the agent itself, where it reports only that host. The fleet form requires ingest; the single-host form does not, which is what makes it usable during Tier 1 before any console exists.

Drift detection is worth having on its own: a config hash that differs from the rest of the fleet is either a change someone forgot to propagate, or a change nobody made.

### 12.7 Agent reactivation

Recovery happens at three levels. Reach for the remote verb only when the first two have failed, because the first two need nobody.

**Level 1, self-healing.** The watchdog task and the service supervise each other, per section 6.6. Most agent failures resolve in under 60 seconds with no operator and no console. The health record carries `selfHealCount15m` so the console shows recovery happening rather than hiding it: a host quietly self-healing four times in fifteen minutes is a signal, even though it is technically fine each time.

**Level 2, console-initiated restart.** Verb `restart-agent`. Re-registers missing scheduled tasks and restarts the service from the on-host installed copy. Requires the host to be reachable over WinRM and the agent files to still be present. This covers the common case of components disabled or stopped but not removed.

**Level 3, console-initiated redeploy.** Verb `redeploy-agent`. Copies the agent files from a hash-verified reference on the console, then runs `-Install` with the host's existing configuration. Covers deletion of agent files, and hosts that were reverted or rebuilt. The reference copy on the console is hash-verified before every push: a compromised console must not become a distribution point.

Both verbs:

- Accept a target expression: a single host, a list, a state selector (`-Target stale`, `-Target degraded`), or `-Target all`.
- Require confirmation naming the host count when the target resolves to more than one.
- Support `-WhatIf`, which resolves the target and reports what would happen without acting.
- Are rate-limited to 3 attempts per host per 15 minutes with backoff, so a host that cannot be fixed is not hammered all night.
- Journal every attempt with operator, target, result, and the resulting health state.

**Automatic reactivation overnight.** With `-AutoReactivate` enabled, the console attempts `restart-agent` against any host entering STALE, subject to the same rate limit and backoff, and escalates to `redeploy-agent` after two failed restarts. Every attempt is journaled and surfaces in the morning report. This is the one place the console acts on its own, and it is scoped to a single outcome: putting an agent back into the state it was already in. It cannot change configuration, cannot change enforcement mode, and cannot run anything outside the two verbs.

If the console is unavailable, none of this happens, and Level 1 still does. That ordering is deliberate.

---

## 12.8 Least privilege

Every component runs as the smallest identity that can do its job, and each one can report whether the account it is actually running under matches. `-CheckPrivilege` on the agent and the collector prints what the role requires, what is missing, and what is held but not needed. Exit code 0 means an exact match, 1 means something required is missing, 2 means the account is over-privileged.

Reporting excess is the half that matters here. A missing right announces itself the first time something fails. An unnecessary one is silent until the host is taken, and then it is the whole loss.

| Component | Minimum identity | Why that floor | Never |
|---|---|---|---|
| Agent | A dedicated account in local `Administrators`, holding `SeSecurityPrivilege` | Modifying local group membership, registering tasks and deleting an IFEO `Debugger` value all require local administrator. Windows has no finer-grained right for "manage local group membership", so this is a floor and not a shortcut. `SeSecurityPrivilege` is what `auditpol` and the Security log need. | Domain Admin. The agent acts only on its own host. |
| Collector | Read access to `ForwardedEvents` via `Event Log Readers`. For enforcement, a delegated account with `Write Members` on the specific monitored group objects, or local administrator on the specific hosts that cannot run an agent. | Source-initiated forwarding needs no inbound right at all; the collector only reads its own log. Enforcement is the only thing that needs reach, which is why section 8 keeps it off by default. | Domain Admin, and never on a domain controller. This credential reaches every source host. |
| Console read plane | No privilege. Read access to the ingest path. | It consumes pushed telemetry and opens no session to any host. | Any privilege at all. Holding one is a liability, not a capability. |
| Console control plane | The same delegated account as the collector, with no additional rights. | Section 12.5.5. | Domain Admin. |
| GUI | The operator's own user context, unelevated. | Section 12.5.10. | Elevation of any kind. |

**Not SYSTEM by default, and why that needed a code change.** A scheduled task registered without a principal runs as SYSTEM, which is convenient and wrong: SYSTEM cannot be scoped, cannot be disabled independently, and its actions are indistinguishable from every other SYSTEM process in the Security log. `-RunAsAccount` sets the task principal on the agent and the collector.

Supporting that required removing an assumption. Section 15 requires the tool to ignore the group changes it makes itself, or it reprocesses its own removals as hostile activity. That filter was written as a comparison against `S-1-5-18`, which silently stops matching the moment the tool runs as anything else — the agent would then detect and act on its own corrections, in a loop, with no error to show for it. The self-SID set is now resolved from the running identity at runtime, with SYSTEM included only when that is genuinely the principal, so a mixed fleet mid-migration does not produce a burst of false detections.

---

## 13. Deployment

Variant A:

```powershell
$targets = Get-Content .\hosts.txt
$cred = Get-Credential
Invoke-Command -ComputerName $targets -Credential $cred -FilePath .\GroupGuard.ps1 -ArgumentList '-Install','-DryRun'
```

Provide a non-WinRM path using `schtasks /s` and file copy to `\\host\C$\ProgramData\gg\`.

Variant B: collector setup script plus a source-configuration script pushed to each host, both idempotent.

---

## 14. Test plan

Ship as `test-groupguard.ps1`, targeting a throwaway VM or pair of VMs.

1. `-Install -DryRun`, then `net localgroup Administrators testevil /add`. Expect event 9009 within 10 seconds, member still present.
2. `-Install -Enforce`, same addition. Expect events 9001 and 9002, member removed within 10 seconds.
3. Add a protected SID to a group it held at baseline capture. Expect no removal and a Handled entry. Protection is not exemption; the inverse case is test 48.
4. Add a nested group. Expect detection by reconciliation.
5. Add three members in one command. Expect three 9001 entries, no duplicate processing from the preceding 4735.
6. Add a member, then delete the account so the SID is orphaned. Expect removal by SID via the ADSI fallback.
7. Disable the Security Group Management audit subcategory. Expect watchdog re-enable within 5 minutes and event 9005.
8. `Unregister-ScheduledTask GG-Trigger`. Expect recreation and event 9010.
9. `wevtutil cl Security`. Expect 1102 handling and reconciliation still catching members added during the gap.
10. Stop `GG-Trigger` and `GG-Reconcile`, then add a member. Expect `GG-Policy` to remove it within 120 seconds.
11. Stop all four tasks, add a member, then start only `GG-Watchdog`. Expect the other three recreated within 60 seconds and the member removed shortly after.
12. Set a test account's RID to a privileged value in a lab SAM. Expect event 9012 from the identity check.
13. Add 20 distinct disposable accounts to a monitored group in rapid succession, then add one high-value account. Expect all of them removed and the high-value removal not suppressed by the breaker.
14. Re-add the same account four times within 5 minutes. Expect four removals plus a high-severity alert naming the subject SID performing the re-add.
15. Point the File provider at a missing path with `onProviderFailure: continue`. Expect fallback to the next provider and no removals based on an empty set.
16. Enable the DNS provider with `requireSignature: true` and serve a record with an invalid MAC. Expect rejection and event 9007.
17. Reboot. Expect all four tasks to resume from the `AtStartup` trigger and the heartbeat sequence to continue from its persisted counter.
18. Run `-ShiftEnd`, shut down, add a member offline through the SAM, boot, run `-ShiftStart`. Expect the difference reported, no automatic removal, and a non-zero exit code.
19. Run `-ShiftEnd`, modify the script file on disk, then add a member. Expect restoration from the reference copy, event 9013, and the member still removed. Enforcement must not stop.
20. Unattended tamper sequence, run with no operator input: `sc stop GroupGuardSvc` then add a member. Expect service restart within 5 seconds and removal.
21. `Stop-Service Schedule`, then add a member. Expect the service path to remove it and to recreate the tasks when Schedule returns.
22. Delete all four tasks and the service within the same second, then add a member. Record actual time to recovery. This is the honest measure of the floor.
23. Overwrite `restricted.inf` with an attacker-controlled membership list. Expect hash mismatch, regeneration from baseline, event 9013, and no enforcement of the modified list.
24. Corrupt `baseline.json` while `-Unattended` is set. Expect restoration and continued enforcement, not a drop to alert-only.
25. Run a full simulated overnight: 20 mixed actions over 30 minutes with no operator, then `-ShiftStart`. The timeline must account for all 20.
26. Add a service logon identity to a monitored group after `-ShiftEnd` has run. Expect it to be protected automatically and reported, not removed.
27. Configure a probe against a test service. Remove a medium-confidence member and stop the service during `postActionDelaySeconds`. Expect auto-revert, event 9015, and the SID marked contested.
28. Repeat test 27 for the same SID. Expect no second revert.
29. Remove a high-confidence member (account created 5 minutes earlier) and stop the service. Expect no revert, and an explicit log entry stating the removal was not the cause.
30. Stop a probed service with no removal having occurred. Expect 9016 and no membership action.
31. Perform 10 removals, then `-Rollback -All`. Expect exact restoration of all 10 and a verifiable hash chain over the journal.
32. Perform 30 successful removals across 3 hosts in 5 minutes. Expect zero interrupts, 30 Handled notifications emitted to every configured sink, and all 30 visible and queryable in `-Watch`.
33. Generate 20 failed removals on one host. Expect one rolled-up alert with a count, not 20 alerts.
34. Generate conditions from 5 different classes across 8 hosts within 15 minutes. Expect the interrupt ceiling to engage, a single fleet-level alert, and the Handled feed still carrying every individual event with nothing dropped.
35. Kill an agent. Expect a heartbeat-gap alert within 3 minutes, and confirm that host disappears from the healthy set in `-Watch`.
36. Verify every immediate alert produced during tests 32 to 35 carries an actionable instruction line.
37. Point the syslog sink at a listener. Perform a removal. Verify the record arrives, parses as RFC 5424, and matches the section 11.2 schema.
38. Stop the syslog listener, perform 50 removals, restart it. Verify no removal was delayed or blocked and that the queue behaved as specified.
39. Replace `sethc.exe` with a copy of `cmd.exe`. Expect detection on the next reconcile pass, restoration from the reference copy, and event 9017.
40. Set a `Debugger` value on `utilman.exe` under IFEO. Expect detection, deletion of the value, event 9017, and a rollback record.
41. Set a `Debugger` value on an unrelated binary not in the monitored list. Expect detection by the full IFEO enumeration diff.
42. Delete the config file entirely. Expect the tool to run on compiled defaults without failing.
43. Write a syntactically invalid config file. Expect `-TestConfig` to fail with a non-zero exit and the running tool to keep using the last valid configuration.
44. Run `-SetConfig intervals.reconcileSeconds=10`, then confirm via `-ShowConfig` that the value is applied, sourced as `file`, and in effect without a restart.
45. Switch profile from `staffed` to `unattended` and verify every behaviour in the section 6.5 table changes accordingly.
46. Raise 5 interrupts with no operator present, then run `-ShiftStart`. Expect all 5 replayed in order with correct counts, none lost.
47. Add a protected SID to a group it did not hold at baseline. Expect removal and an interrupt.
48. Add a protected SID back to a group it held at baseline. Expect no removal.
49. Simulate an identity anomaly on a non-service account while `unattended`. Expect the account disabled, journaled, and reversible.
50. Repeat test 49 against a service logon identity. Expect no disable, high-severity log, continued observation.
51. Sever network connectivity from an agent for 20 minutes while generating 40 events. Confirm enforcement is unaffected, telemetry is buffered, and all 40 arrive in order with original timestamps on reconnect.
52. Fill the local queue past its cap. Confirm oldest-dropped rotation, a logged notice of the drop, and no effect on enforcement.
53. Block the syslog sink at the network layer mid-removal. Confirm the removal completes within the normal time envelope.

Console, read plane (section 12.5.1 to 12.5.4):

54. Stop the console entirely. Confirm every agent continues detecting and remediating unaffected. This is the section 1.1 constraint and it is not optional.
55. Confirm no code path in the console can modify any host when the control plane is disabled.
56. Deliver the same 200 records through two ingest sources simultaneously. Expect each record displayed once and event 9109 counting the discards.
57. Deliver 40 records out of order following a simulated partition. Expect the timeline ordered by `ts` rather than by arrival, with no gap and no reordering of already-displayed entries.
58. Feed records from a host whose clock is 20 minutes ahead. Expect the skew flag on that host, the records still ingested, and that host's 15-minute counters excluded from fleet comparison.
59. Append malformed, truncated, and oversized lines to an inbox file. Expect them counted in 9109, ingestion uninterrupted, and no view corrupted.
60. Write a fabricated health record claiming OK for a host that is powered off. Confirm the console displays it, that no verb is triggered by record content, and that auto-reactivate does not fire because the host is not STALE.
61. Kill the console mid-shift and restart it. Expect every view rebuilt from the record stream and acknowledgements preserved from `console-state.json`.
62. Make every ingest source unreachable. Expect 9102, the last known fleet grid retained, a header stating the console is blind, and no host reported as OK on the strength of a stale record.
63. Disable two components on one host and stop the service on another. Confirm both appear as DEGRADED in `-HealthCheck` with the correct reason, without any session to either host.
64. Power off a host. Confirm STALE within `console.staleIntervals` heartbeat intervals.
65. Change one host's config. Confirm DRIFT against the fleet mode with the hash mismatch shown, and event 9108.
66. Acknowledge an interrupt, then re-trigger the same condition. Expect the acknowledgement not to suppress the new occurrence.

Console, control plane (section 12.5.5 to 12.5.7):

67. Attempt a verb outside the fixed list, and a verb carrying an injected argument. Both must be rejected with 9104 before any remote call is made.
68. Issue `set-config-key` with a key outside the compiled allowlist, then with a valid key and an out-of-range value. Both rejected before anything leaves the console.
69. Issue a verb with the journal path unwritable. Expect the verb not to execute.
70. Resolve `-Target all` against a 12-host fleet. Expect a confirmation naming 12 and no action taken without it.
71. Delete all agent tasks and the service on a host, then run `restart-agent`. Confirm recovery and a journal entry.
72. Delete the agent files entirely, then run `redeploy-agent`. Confirm reinstall with the host's prior configuration preserved.
73. Run `restart-agent -Target stale -WhatIf` against a fleet with 3 stale hosts. Confirm correct resolution and no action taken.
74. Enable `-AutoReactivate`, take a host to STALE with no operator present, and confirm restart is attempted, escalated to redeploy after two failed restarts, rate-limited, and journaled.
75. Make a host permanently unreachable with `-AutoReactivate` enabled. Confirm backoff engages and the console does not retry indefinitely.
76. Drive `restart-agent` and `-AutoReactivate` against the same host at the same time. Confirm the shared rate limit holds at 3 attempts per 15 minutes across both paths.
77. Enable `-Http` and attempt every control verb against the HTTP endpoint. All must be unreachable, including while the control plane is enabled.

Variant B:

78. Add a member on a source host with the collector in `-Enforce`. Expect removal via WinRM and matching entries on both sides, end to end under 15 seconds.
79. Block WinRM from the collector to a source, then add a member. Expect event 9003 and an alert, not a hang.

---

## 15. Implementation pitfalls

- Parse from event XML `EventData`, never from rendered message text. Field labels are not consistent across the group-event family and SID resolution changes rendered output.
- `Remove-LocalGroupMember` fails on orphaned SIDs in some builds. Fall back to `([ADSI]"WinNT://./<group>,group").Remove("WinNT://<sid>")`.
- On non-English Windows, `net localgroup Administrators` fails. Resolve the localized name from the SID before any `net` call.
- Removals performed by the tool emit 4733. Filter by `SubjectUserSid = S-1-5-18` correlated with the tool's own log entries, or they will be reprocessed as hostile activity.
- Deduplicate the 4735 that precedes 4732.
- `C:\ProgramData\gg` requires an explicit ACL. Do not rely on inheritance.
- Scheduled task XML registration can fail without an obvious error. Validate the returned object.
- Layer 1 policy enforcement and the script can fight each other if their membership lists diverge. `-ExportPolicy` must be the only way the INF is generated.

---

## 16. Code style requirements

- Comments explain non-obvious mechanics and constraints. No narration of what the next line does, no restating the function name in prose.
- No emoji, no decorative separators, no banner art.
- No promotional or self-assessing language in comments or output. Do not describe the code as robust, comprehensive, powerful, elegant, or production-ready.
- No references to any person, team, conversation, or external discussion anywhere in the code, comments, or documentation.
- Console output is factual and terse.
- Consistent verb-noun function naming with a `GG` prefix on nouns.
- Explicit parameter types, `[CmdletBinding()]`, `$ErrorActionPreference = 'Stop'` at entry points with scoped try/catch.
- No aliases in committed code.
- Must pass `Invoke-ScriptAnalyzer` with no errors and no warnings other than justified, inline-suppressed ones.

---

## 17. Deliverables

1. `GroupGuard.Core.ps1` — shared logic.
2. `GroupGuard.ps1` — Variant A entry point.
3. `GroupGuard-Collector.ps1` — Variant B collector.
4. `Configure-WefSource.ps1` — source host configuration for Variant B.
5. `GroupGuard-Subscription.xml` — low-latency WEF subscription.
6. `GroupGuard-Subscription-Secondary.xml` — batched subscription for secondary events.
7. `groupguard.config.json` — full default configuration, every key present with its default value, matching section 12.1.
8. `baseline.example.json` — allowlist baseline.
9. `restricted.example.inf` — Layer 1 policy template.
10. `test-groupguard.ps1` — automated test plan from section 14.
11. `README.md` — install, configuration, rollback, variant selection, layer interaction, and a five-minute pre-event validation checklist.
12. `GroupGuard-Console.ps1` — administration console per section 12.5: ingestion, derived fleet state, terminal screens, interrupt lifecycle, and `-HealthCheck`. Control plane behind `-EnableControlPlane`, disabled by default, fixed verb list compiled in.
13. `GroupGuard-Gui.ps1` — Windows Forms operator view of the read plane, per section 12.5.10. Never installed on a defended host.
14. `Build-GGBundle.ps1` — packs each role into one self-extracting, self-verifying file. All payloads are hash-verified before any is written, so a tampered bundle installs nothing rather than installing most of an agent.
15. `alert-card.md` — one page, printable. Each immediate alert class with the single action to take on it. Written to be usable by whoever is nearest the laptop, not only by whoever built the tool.

PowerShell 5.1 compatible throughout. No 7.x-only syntax such as ternaries, null-coalescing, or `ForEach-Object -Parallel`.

---

## 18. Reference material

- Microsoft Learn, DNS logging and diagnostics, full audit and analytic event tables — https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-logging-and-diagnostics
- Microsoft Learn, Appendix L: Events to Monitor — https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor
- Microsoft Learn, event 4732 field reference — https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732
- Microsoft Learn, Use Windows Event Forwarding to help with intrusion detection — https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection
- Microsoft Learn, source-initiated subscription setup — https://learn.microsoft.com/en-us/windows/win32/wec/setting-up-a-source-initiated-subscription
- Microsoft Learn, subscription configuration modes — https://learn.microsoft.com/en-us/windows/win32/api/evcoll/ne-evcoll-ec_subscription_configuration_mode
- Palantir, Windows Event Forwarding for Network Defense — https://blog.palantir.com/windows-event-forwarding-for-network-defense-cb208d5ff86f
- Palantir WEF subscription library — https://github.com/palantir/windows-event-forwarding
- Ultimate Windows Security, event 4732 — https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventid=4732
- TrustedSec, primary group behavior and exploitation — https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation
- Tenable, Primary Group ID attack — https://www.tenable.com/blog/primary-group-id-attack-in-active-directory-how-to-defend-against-related-threats
- Semperis, defending against SID History injection — https://www.semperis.com/blog/how-to-defend-against-sid-history-injection/
- ManageEngine, RID hijacking — https://www.manageengine.com/products/active-directory-audit/kb/attacks/rid-hijacking.html
