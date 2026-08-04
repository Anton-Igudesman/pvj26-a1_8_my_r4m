# PvJ AI Triage Loop — §7–§12 implementation

Implements the Blue Team Field Primer's pipeline against **your actual 11-host
inventory** (100.80.4.0/24), wired to the **same alert sink** your Linux and Windows
monitors already append to.

```
COLLECTORS -> NORMALIZER -> DIFF ENGINE -> LLM TRIAGE -> FINDINGS
(raw facts)  (compact json) (typed events) (rank+explain) (JSONL + alert sink)
deterministic  deterministic  deterministic  probabilistic   human reads
```

## The design decision that matters

**The diff engine is the detector. The model only ranks and explains.** If LM Studio
is down, slow, or returns nonsense, every deterministic event *still* fires to the
alert sink. You are never blinded by an LLM failure — this is tested, and it's why
the loop is worth running at all.

The model has **no tools, no write access, and no ability to act**. Red controls the
content of your banners and logs, so they control part of the model's input. Text
in, ranked text out, a human decides.

## Files

| File | What |
|---|---|
| `pvj_ai_loop.py` | The loop. Python 3.10+, **stdlib only** — no `pip install` on game day. |
| `pvj_ai_config.json` | Static context block (§10): your 11 hosts, scored ports, benign noise. **Edit before use.** |

## Before first run — two edits

1. **`scanner_ip`** — set it to your analyst box IP, or you will alert on your own
   nmap all game. The loop warns you if it's still the placeholder.
2. **`output.alert_log`** — point it at the shared sink. On your Linux boxes that's
   `/root/pvj_alerts.log`; on the Mac analyst box use a local path or a mounted share.

Also check `collection.mode`: `ssh` (default, analyst box reaches out) or `local`
(running directly on a host). The `collect: false` flag is set on the Windows hosts —
they're covered by the PowerShell monitors instead.

## Run order

```bash
# 0. Prove the detector works — no network, no model needed. Run this first.
python3 pvj_ai_loop.py --self-test

# 1. Baselines (emits no alerts by design)
python3 pvj_ai_loop.py --fast --init
python3 pvj_ai_loop.py --slow --init        # includes the nmap baseline

# 2. Single passes to sanity-check
python3 pvj_ai_loop.py --fast --once
python3 pvj_ai_loop.py --fast --once --no-llm   # deterministic only

# 3. Continuous (primer §12 cadences)
python3 pvj_ai_loop.py --fast --interval 90 &     # local signals, 60-120s
python3 pvj_ai_loop.py --slow --interval 1200 &   # segment nmap, 15-30min
```

Watch everything — these monitors, the Linux suite, and the Windows suite — in one pane:

```bash
tail -F /root/pvj_alerts.log
```

## What the diff engine detects (and base severity)

| Event | Severity | Event | Severity |
|---|---|---|---|
| `scored_listener_down` | **critical** | `listener_added` | high |
| `uid0_account_added` | **critical** | `account_created` | high |
| `port_closed` (scored) | **critical** | `ssh_key_added` | high |
| `port_opened` (unexpected) | high | `sudo_rule_added` | high |
| `cron_entry_added` | high | `service_stopped` | high |
| `host_collection_failed` | high | `external_peer_new` | medium |

Severity ≥ medium writes to the alert sink; everything lands in the JSONL regardless.

## Validation (primer §14) — already proven

The `--self-test` covers the primer's tests 1, 3, 4 plus the validator, with no
network required. All 8 pass:

- new listener on 4444 → `listener_added`, severity ≥ high
- scored port 80 disappearing → `scored_listener_down` / critical
- uid-0 account added → critical
- **unchanged baseline twice → zero events** (the anti-hallucination check)
- nmap sees a new port → `port_opened` / high
- validator drops a hallucinated host, a bogus `event_ref`, and strips CVEs not in the input

End-to-end was also verified against a mock LM Studio endpoint: findings written,
hallucinated host rejected and logged, and — with the model killed — deterministic
alerts still fired.

Still do primer test #2 live before you trust it: stop a non-scored service on a real
host and confirm `service_stopped` appears within one cycle.

## Scheduling

**macOS (your analyst box)** — `~/Library/LaunchAgents/com.pvj.ailoop.fast.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.pvj.ailoop.fast</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>/Users/YOU/pvj/ai_triage/pvj_ai_loop.py</string>
    <string>--fast</string><string>--once</string>
    <string>--config</string><string>/Users/YOU/pvj/ai_triage/pvj_ai_config.json</string>
  </array>
  <key>StartInterval</key><integer>90</integer>
  <key>StandardErrorPath</key><string>/tmp/pvj-ailoop.err</string>
</dict></plist>
```
`launchctl load ~/Library/LaunchAgents/com.pvj.ailoop.fast.plist`

**Linux** — a systemd timer (`OnUnitActiveSec=90`) beats cron: real logs, honest
intervals, and `systemctl --user` runs it unprivileged.

Or just background the `--interval` form under tmux — fine for a 6-hour game.

## Tuning

- **Model too slow?** The loop warns when a cycle exceeds its interval ("you have
  built a queue, not a monitor"). Fix in this order: cut model size → cut scan scope →
  lengthen interval.
- **Noise?** Add entries to `benign_noise` and `known_investigations` in the config.
  The 4000/tcp SSH finding on `.71/.91/.104` is already listed as under investigation
  so it won't re-alert every cycle — but the diff will still flag it if it appears on a
  **new** host.
- **Rising rejection rate** in the JSONL is your only warning of silent context
  truncation. If it climbs, shrink the snapshot or lower `max_events_per_call`.

## Rules compliance

- Scans are confined to `segment_cidr`; the collector **refuses to run** without one.
  `-T3` and `--max-rate` are enforced, `nmap_exclude` is honored — no aggressive
  scanning that could knock over a fragile scored service.
- The loop **takes no defensive action**: no firewall changes, no process kills, no
  IP blocking. It cannot break a Scorebot check or trip the no-IP-blacklisting rule.
- Everything stays local — no cloud endpoint, no telemetry, no game data leaving the
  segment (which also keeps you clear of the external-data rule).
- Tell your team lead when the scanner goes live. Your own scans are indistinguishable
  from an attack, and you don't want to spend 20 minutes investigating yourself.

**Do not run this on a scored asset.** Analyst box only — if Red owns the box holding
your findings log, they know exactly what you've caught.
