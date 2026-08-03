# GroupGuard alert card

One page. Print it and leave it next to the laptop. Written for whoever is nearest, not for whoever built the tool.

**The rule the whole tool runs on:** everything detected is reported, but only the eight conditions below interrupt you. If a line is not on this card, the tool already handled it and you can read about it later.

---

## The eight things that need a person

| You see | What it means | Do this |
|---|---|---|
| **9003 removal failed** | Something privileged is live on that host and the tool could not fix it. This is the most serious line on the card. | Log on to that host. Remove the member by hand: `Remove-LocalGroupMember -Group <group> -Member <SID>`. If that fails too, the account you are using is outranked — get off the host and treat it as owned. |
| **9015 auto-revert fired** | The tool removed someone, a scored service went down, so it put them back. That SID is now marked contested and is holding membership again. | Triage now, do not wait. Decide by hand whether the account is legitimate. It will not be reverted a second time, so the next removal stands. |
| **9012 identity anomaly** | RID hijacking, `sIDHistory` injection, or a `primaryGroupID` change. Privilege without membership. Deliberately never auto-remediated. | Do not try to fix the attribute. Check the account's RID, its `sIDHistory` and its `primaryGroupID`. Overnight the tool will have disabled it unless it is a service identity. |
| **9017 re-entry path** | An accessibility binary was replaced or an IFEO `Debugger` value was planted. Either one is a SYSTEM shell from the login screen, before any authentication. | The tool has already restored or deleted it. Assume the host was fully owned and look for what else was left: services, tasks, local accounts, autoruns. |
| **Domain group removal succeeded** | Someone was removed from Domain Admins, Enterprise Admins or Schema Admins. The removal worked. | The membership was the symptom. Whoever did it already held domain privilege to do it, and still does. Go find that account, not the one that was removed. |
| **9013 integrity restored, third time in 15 min** | Our own script, baseline, config or INF is being edited repeatedly. | One is noise. Three is somebody sitting on that host with a loop. Go to the host. |
| **9011 / heartbeat gap over 3 min** | An agent stopped reporting. | Absence of alerts from that host now means nothing at all. Confirm the host is up, then the agent, then the network path. `restart-agent` from the console is the first thing to try. |
| **9008 global breaker** | More than 50 removals in five minutes. | Removals are still happening on `remove` groups. Look at the Handled feed for the shape before touching any setting. |

---

## What does **not** interrupt you, on purpose

- A successful removal from local Administrators. It worked. It is in the Handled feed.
- Heartbeats, probe state changes, provider cache hits.
- Anything in `-DryRun`, which is the default. Nothing was removed.

**Watch the Handled feed anyway.** It is the point of the screen, not filler. Four removals on one host in ten minutes tells you where the adversary is working, even though every one of them was defeated. The `-AttackShape` view ranks subject SIDs across hosts and turns forty removals into one sentence.

---

## Three commands

```
GroupGuard.ps1 -Verify          did this host's agent survive the night
GroupGuard.ps1 -Report -Hours 8 what happened, readable, with the unresolved items last
GroupGuard-Console.ps1 -HealthCheck   which hosts are OK, DEGRADED, STALE or DRIFT
```

`-Report` exits non-zero when something is still unresolved. That exit code is the fastest answer to "is anything still wrong."

---

## If you are about to change something under pressure

- **Do not** set the global breaker low. Flooding a group with disposable accounts would then switch off protection of the group the adversary actually wants.
- **Do not** switch groups back to `alert` overnight. An alert nobody reads for eight hours is not a control.
- **Do** use `-Rollback` if the tool removed something it should not have. It is reversible in fifteen seconds and the journal is hash-chained.
- **Do** run `-ShiftEnd` before leaving. It refreshes the reference copies, snapshots membership, and prints a go/no-go. Do not leave with any component degraded.

---

## What losing things costs you

| Lost | Consequence |
|---|---|
| The console | Fleet view and aggregation. **No change to what any agent detects or removes.** |
| The GUI | The screen. Nothing else. |
| The collector | Cross-fleet visibility. Variant A on each host keeps enforcing. |
| An agent | That host is unprotected and silent. This is the one that matters. |
