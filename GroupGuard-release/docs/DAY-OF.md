# Day of the event

One page. Follow it top to bottom. Everything here has been run on a real host.

---

## T-60: on the build machine

```powershell
.\Build-GGBundle.ps1
```

Write the three hashes on paper. Every teammate deploying must see the same hashes; two hosts running different bundles is the DRIFT question the console asks later.

---

## Per host, in this order

Order is not decoration. Capturing a baseline after the service exists, or enforcing before reading the dry run, is how legitimate accounts get removed.

```powershell
# 1. HARDEN BY HAND FIRST. The tool defends the state you give it.
#    Delete unknown accounts, reset credentials, read group membership yourself.
net localgroup Administrateurs        # or Administrators, per the host language

# 2. Does this host support what we need
.\GroupGuard.ps1 -CheckCompat
.\GroupGuard.ps1 -CheckPrivilege

# 3. Install, dry run first
.\GroupGuard-Agent-Bundle.ps1

# 4. Capture the baseline. READ THE LIST IT PRINTS.
#    An unauthorized account captured here becomes an account the tool defends.
#    It asks for confirmation. Over a remote session with no console the answer
#    reads as empty and nothing is written, which is the safe outcome: add
#    -Force only once you have read the list.
.\GroupGuard.ps1 -Baseline

# 5. Ten minutes of dry run. Expected count of simulated actions: zero.
.\GroupGuard.ps1 -Report -Hours 1

# 6. Go live, service included. One command, from the bundle.
.\GroupGuard-Agent-Bundle.ps1 -Enforce -WithService

# 7. Derive Layer 1 from the baseline. It cannot be derived before step 4
#    exists, so the install leaves it unwritten and -Verify stays silent
#    about it until this runs.
.\GroupGuard.ps1 -ExportPolicy
.\GroupGuard.ps1 -Verify              # exit 0, or do not move on
```

After step 7, `-Verify` must exit 0 and report `Layer 1 policy matches both recorded hashes`, and `sc.exe qc GroupGuardSvc` must show `SERVICE_START_NAME : NT SERVICE\GroupGuardSvc`. Anything else, stop and fix it here rather than during the event.

Rehearsed end to end on a French Windows 11 host: teardown, bundle install with the service, baseline, Layer 1, intruder removed, `-Verify` exit 0.

---

## On the operator laptop

```powershell
# one file per host, refreshed however you like
Copy-Item \\HOST\C$\ProgramData\gg\gg.log C:\ProgramData\gg\inbox\gg.HOST.jsonl

.\GroupGuard-Console.ps1 -Fleet -Ingest C:\ProgramData\gg\inbox
```

The file must be named `gg.<something>.jsonl`. `ingest 1/1` with `fleet 0` means the name is wrong, not that the hosts are quiet.

---

## Reading the screen

| What you see | What it means | What to do |
|---|---|---|
| `HANDLED` filling up | The tool is removing members as fast as they are added | Nothing. That is the tool working. |
| `NEEDS YOU: removal failed` | Something privileged is live on that host | Log on and remove by hand. This is the one that matters. |
| `NEEDS YOU: domain group removal` | The actor already held domain privilege | Membership is the symptom. Hunt the actor. |
| `STALE` | No health record for over three intervals | The agent or the host is gone. Absence of alerts from it now means nothing. |
| `DRIFT` | Config or version differs from the fleet | Either a change nobody propagated, or a change nobody made. |
| `DEG` with `taskPolicy=stopped` | A component was killed and recreated | Once is noise. Repeated is an adversary. |

---

## When something goes wrong

**A legitimate account keeps getting removed.** Declare it, do not disable enforcement:
```powershell
.\GroupGuard.ps1 -AllowSid 'DOMAIN\account' -ForGroup 'S-1-5-32-544'
```

**We removed something we should not have.**
```powershell
.\GroupGuard.ps1 -Rollback -Since (Get-Date).AddMinutes(-30)
```

**The service is gone.** The watchdog task recreates it within a minute. To force it:
```powershell
.\GroupGuard.ps1 -Mode Watchdog -Enforce
```

**A mode run by hand does nothing and exits 0.** The live agent holds the re-entry lock. That is correct behaviour, not a fault. Stop the service and disable the tasks first if you really need to run a mode by hand.

**The tasks are all gone and the Task Scheduler is stopped.** That is what the service and Layer 1 are for; both keep enforcing. Restart the Scheduler, then `-Install` again to recreate the tasks.

**Everything is gone and the host is still owned.** Reinstall from the bundle. Logs, baseline and the rollback journal are left in place by `-Uninstall` on purpose.

---

## End of shift

```powershell
.\GroupGuard.ps1 -Report -Hours 12
.\GroupGuard.ps1 -Verify
```

Hand over: what was attempted, what the tool handled, what is still open on the console, and any host showing STALE.

---

## What this build does not do

Know this before you rely on it, not during.

- No remote control plane. Allowlists, baselines and installs are done on the host, not from the console.
- No `-ShiftStart` / `-ShiftEnd` summary verb. Use `-Report -Hours 12`.
- No auto-refreshing dashboard. Re-run the console command, or use `-Feed -Follow`.
- The console's syslog listener is UDP only. Use the inbox route.
- Identity anomalies (RID hijacking, SID history) are reported, never auto-remediated.
