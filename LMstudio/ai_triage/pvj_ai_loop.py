#!/usr/bin/env python3
"""
pvj_ai_loop.py - PvJ / BSides LV 2026 Blue Team
LLM-assisted network awareness loop, implementing the Blue Team Field Primer S7-S12.

    COLLECTORS -> NORMALIZER -> DIFF ENGINE -> LLM TRIAGE -> FINDINGS
    (raw facts)  (compact json) (typed events)  (rank+explain)  (JSONL + alert sink)
    deterministic  deterministic  deterministic   probabilistic    human reads

DESIGN RULE (primer S9): the deterministic logic runs IN FRONT of the model.
The diff engine is the detector. The model only ranks and explains. If the model
is unreachable, slow, or returns garbage, this script STILL emits every
deterministic event to the alert sink -- you are never blinded by an LLM failure.

SAFETY (primer S12): the model has NO write access and NO tools. Text in, ranked
text out, a human decides. Nothing in this script blocks an IP, kills a process,
edits a firewall, or touches a scored service. Red controls the content of banners
and logs, therefore they control part of the model's input; an agent that could act
would be one prompt injection away from being operated against you.

RULES OF ENGAGEMENT (primer S1): scans are limited to segment_cidr from the config.
The script refuses to scan anything outside it. -T3 and --max-rate are enforced.

Usage:
    python3 pvj_ai_loop.py --self-test              # prove the diff engine works, no network
    python3 pvj_ai_loop.py --init                   # capture first baseline (no alerts)
    python3 pvj_ai_loop.py --fast --once            # one fast pass (local/ssh collectors)
    python3 pvj_ai_loop.py --slow --once            # one slow pass (adds nmap)
    python3 pvj_ai_loop.py --fast --interval 90     # continuous fast loop
    python3 pvj_ai_loop.py --slow --interval 1200   # continuous slow loop
    python3 pvj_ai_loop.py --fast --once --no-llm   # deterministic only, no model call

Requires: python3.10+, stdlib only (no pip install). nmap for the slow loop.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# ----------------------------------------------------------------------------
# severity model
# ----------------------------------------------------------------------------
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# how LLM/diff severities map onto the existing monitor-suite alert sink tags
def sev_to_tag(sev: str) -> str:
    if SEV_ORDER.get(sev, 0) >= SEV_ORDER["high"]:
        return "HIT"
    if sev == "medium":
        return "WARN"
    return "INFO"


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")


# ----------------------------------------------------------------------------
# config
# ----------------------------------------------------------------------------
def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    for key in ("hosts", "llm", "output", "collection"):
        if key not in cfg:
            raise SystemExit(f"config missing required section: {key}")
    out = cfg["output"]
    os.makedirs(out.get("state_dir", "./state"), exist_ok=True)
    for p in (out.get("alert_log"), out.get("findings_jsonl")):
        if p:
            d = os.path.dirname(os.path.abspath(p))
            os.makedirs(d, exist_ok=True)
    return cfg


# ----------------------------------------------------------------------------
# alerting / output
# ----------------------------------------------------------------------------
class Sink:
    """Writes to the same alert log the existing Linux/Windows monitors append to.

    Format matches those scripts exactly:
        YYYY-MM-DD HH:MM:SS  [HIT]  ai_triage  message
    so `tail -F` on one file still shows every monitor in one pane.
    """

    def __init__(self, cfg: dict, quiet: bool = False):
        o = cfg["output"]
        self.alert_log = o.get("alert_log")
        self.findings_jsonl = o.get("findings_jsonl")
        self.webhook = o.get("webhook_url") or ""
        self.webhook_min = o.get("webhook_min_severity", "high")
        self.quiet = quiet

    def alert(self, severity: str, message: str, tag: str = "ai_triage") -> None:
        sev_tag = sev_to_tag(severity)
        line = f"{now_iso()}  [{sev_tag}]  {tag}  {message}"
        if not self.quiet:
            color = {"HIT": "\033[31m", "WARN": "\033[33m", "INFO": "\033[36m"}.get(sev_tag, "")
            reset = "\033[0m" if color else ""
            print(f"  {color}[{sev_tag:4}]{reset} {message}")
        if self.alert_log and sev_tag in ("HIT", "WARN"):
            try:
                with open(self.alert_log, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError as exc:
                print(f"  [warn] cannot write alert log: {exc}", file=sys.stderr)

    def finding_record(self, record: dict) -> None:
        """Append one cycle's findings. Never overwrite (primer S12)."""
        if not self.findings_jsonl:
            return
        try:
            with open(self.findings_jsonl, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        except OSError as exc:
            print(f"  [warn] cannot write findings jsonl: {exc}", file=sys.stderr)

    def push_webhook(self, findings: list) -> None:
        if not self.webhook:
            return
        threshold = SEV_ORDER.get(self.webhook_min, 3)
        payload = [f for f in findings if SEV_ORDER.get(f.get("severity", "info"), 0) >= threshold]
        if not payload:
            return
        lines = [f"[{f['severity'].upper()}] {f.get('host','?')}: {f.get('hypothesis','')}" for f in payload]
        body = json.dumps({"text": "PvJ AI triage\n" + "\n".join(lines)}).encode()
        req = urllib.request.Request(self.webhook, data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10).read()
        except Exception as exc:  # webhook failure must never kill the loop
            print(f"  [warn] webhook post failed: {exc}", file=sys.stderr)


# ----------------------------------------------------------------------------
# COLLECTORS (primer S7)
# ----------------------------------------------------------------------------
def run_cmd(argv: list, timeout: int = 20) -> tuple:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except Exception as exc:
        return 1, "", str(exc)


# One shell payload per host. Deliberately read-only: no writes, no service control.
HOST_PROBE = r"""
echo '##LISTENERS'
(ss -tulnH 2>/dev/null || netstat -tuln 2>/dev/null) | awk '{print $1, $5}'
echo '##SERVICES'
systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}'
echo '##ACCOUNTS'
awk -F: '{print $1":"$3":"$7}' /etc/passwd 2>/dev/null
echo '##SUDOERS'
grep -rhE '^[^#].*(NOPASSWD|ALL)' /etc/sudoers /etc/sudoers.d 2>/dev/null | tr -s ' '
echo '##AUTHKEYS'
for h in /root /home/*; do f="$h/.ssh/authorized_keys"; [ -f "$f" ] && awk -v H="$h" '!/^\s*($|#)/{print H":"$3}' "$f" 2>/dev/null; done
echo '##ESTABLISHED'
ss -tnH state established 2>/dev/null | awk '{print $4, $5}'
echo '##CRON'
{ crontab -l 2>/dev/null; cat /etc/crontab /etc/cron.d/* 2>/dev/null; } | grep -vE '^\s*($|#)' | tr -s ' '
echo '##PROCS'
ps -eo comm= 2>/dev/null | sort -u
echo '##END'
"""


def collect_host(host: dict, cfg: dict) -> dict:
    """Collect from one host, locally or over SSH. Returns raw section->lines."""
    mode = cfg["collection"].get("mode", "ssh")
    ip = host["ip"]

    if mode == "local":
        rc, out, err = run_cmd(["bash", "-c", HOST_PROBE], timeout=25)
    else:
        user = cfg["collection"].get("ssh_user", "root")
        opts = cfg["collection"].get("ssh_opts", [])
        rc, out, err = run_cmd(["ssh", *opts, f"{user}@{ip}", HOST_PROBE], timeout=30)

    if rc != 0 and "##END" not in out:
        return {"_error": (err or f"rc={rc}").strip()[:200]}

    sections, current = {}, None
    for line in out.splitlines():
        line = line.rstrip()
        if line.startswith("##"):
            current = line[2:].lower()
            if current != "end":
                sections[current] = []
            continue
        if current and current != "end" and line.strip():
            sections[current].append(line.strip())
    return sections


def collect_nmap(cfg: dict) -> dict:
    """Segment scan, greppable output. ROE-constrained (primer S1)."""
    c = cfg["collection"]
    cidr = cfg.get("segment_cidr", "")
    if not cidr:
        return {"_error": "no segment_cidr configured - refusing to scan"}

    argv = ["nmap", "-Pn", "-n", c.get("nmap_timing", "-T3"),
            "--max-rate", str(c.get("nmap_max_rate", "300")),
            "-p", c.get("nmap_ports", "22,80,443"), "-oG", "-"]
    for ex in c.get("nmap_exclude", []) or []:
        argv += ["--exclude", ex]
    argv.append(cidr)

    rc, out, err = run_cmd(argv, timeout=900)
    if rc != 0 and not out.strip():
        return {"_error": (err or f"nmap rc={rc}").strip()[:200]}

    hosts = {}
    for line in out.splitlines():
        if not line.startswith("Host:"):
            continue
        m = re.match(r"Host:\s+(\S+)\s+\([^)]*\)\s+(.*)$", line)
        if not m:
            continue
        ip, rest = m.group(1), m.group(2)
        if "Ports:" in rest:
            ports = []
            for chunk in rest.split("Ports:", 1)[1].split(","):
                parts = chunk.strip().split("/")
                if len(parts) >= 3 and parts[1] == "open":
                    ports.append(f"{parts[0]}/{parts[2]}")
            hosts.setdefault(ip, {})["ports"] = sorted(set(ports))
        elif "Status: Up" in rest:
            hosts.setdefault(ip, {}).setdefault("ports", [])
    return hosts


# ----------------------------------------------------------------------------
# NORMALIZER (primer S8) - raw text -> compact, comparable snapshot
# ----------------------------------------------------------------------------
def normalize(cfg: dict, include_nmap: bool) -> dict:
    snap = {"ts": now_iso(), "hosts": {}, "nmap": {}, "errors": {}}

    for host in cfg["hosts"]:
        if not host.get("collect"):
            continue
        ip = host["ip"]
        raw = collect_host(host, cfg)
        if "_error" in raw:
            snap["errors"][ip] = raw["_error"]
            continue

        listeners = set()
        for entry in raw.get("listeners", []):
            parts = entry.split()
            if len(parts) < 2:
                continue
            proto, addr = parts[0], parts[1]
            m = re.search(r":(\d+)$", addr)
            if m:
                listeners.add(f"{m.group(1)}/{'udp' if 'udp' in proto else 'tcp'}")

        accounts, uid0 = set(), set()
        for entry in raw.get("accounts", []):
            bits = entry.split(":")
            if len(bits) >= 3:
                accounts.add(bits[0])
                if bits[1] == "0":
                    uid0.add(bits[0])

        external = set()
        for entry in raw.get("established", []):
            parts = entry.split()
            if len(parts) < 2:
                continue
            peer = re.sub(r":\d+$", "", parts[1]).strip("[]")
            if not re.match(r"^(10\.|127\.|192\.168\.|169\.254\.|::1|fe80|172\.(1[6-9]|2\d|3[01])\.)", peer):
                external.add(peer)

        snap["hosts"][ip] = {
            "listeners": sorted(listeners),
            "services": sorted(set(raw.get("services", []))),
            "accounts": sorted(accounts),
            "uid0": sorted(uid0),
            "sudoers": sorted(set(raw.get("sudoers", []))),
            "authkeys": sorted(set(raw.get("authkeys", []))),
            "external_peers": sorted(external),
            "cron": sorted(set(raw.get("cron", []))),
            "procs": sorted(set(raw.get("procs", []))),
        }

    if include_nmap and cfg["collection"].get("nmap_enabled", True):
        res = collect_nmap(cfg)
        if "_error" in res:
            snap["errors"]["nmap"] = res["_error"]
        else:
            snap["nmap"] = {ip: v.get("ports", []) for ip, v in res.items()}
    return snap


# ----------------------------------------------------------------------------
# DIFF ENGINE (primer S9) - THIS is the detector
# ----------------------------------------------------------------------------
def _host_cfg(cfg: dict, ip: str) -> dict:
    for h in cfg["hosts"]:
        if h["ip"] == ip:
            return h
    return {}


def diff_snapshots(cfg: dict, prev: dict, cur: dict) -> list:
    """Produce typed change events with a deterministic base severity."""
    events, n = [], 0

    def add(host, etype, sev, detail):
        nonlocal n
        n += 1
        events.append({"id": f"E{n:03d}", "host": host, "type": etype,
                       "severity": sev, "detail": detail})

    set_checks = [
        ("listeners", "listener_added", "listener_removed", "high", "medium"),
        ("accounts", "account_created", "account_removed", "high", "medium"),
        ("uid0", "uid0_account_added", "uid0_account_removed", "critical", "medium"),
        ("sudoers", "sudo_rule_added", "sudo_rule_removed", "high", "medium"),
        ("authkeys", "ssh_key_added", "ssh_key_removed", "high", "medium"),
        ("cron", "cron_entry_added", "cron_entry_removed", "high", "low"),
        ("external_peers", "external_peer_new", "external_peer_gone", "medium", "info"),
        ("services", "service_started", "service_stopped", "medium", "high"),
        ("procs", "process_new", "process_gone", "info", "info"),
    ]

    for ip, cur_h in cur.get("hosts", {}).items():
        prev_h = prev.get("hosts", {}).get(ip)
        hc = _host_cfg(cfg, ip)
        scored_ports = {p.split("/")[0] for p in hc.get("scored", [])}
        if prev_h is None:
            add(ip, "host_first_seen", "info", "no prior snapshot for this host")
            continue

        for field, add_type, del_type, add_sev, del_sev in set_checks:
            before, after = set(prev_h.get(field, [])), set(cur_h.get(field, []))
            for item in sorted(after - before):
                sev = add_sev
                if field == "procs":
                    continue  # too noisy as an alert; kept in snapshot for model context
                add(ip, add_type, sev, item)
            for item in sorted(before - after):
                sev = del_sev
                # a scored listener disappearing is a scoring emergency
                if field == "listeners" and item.split("/")[0] in scored_ports:
                    sev = "critical"
                    add(ip, "scored_listener_down", sev, f"{item} (SCORED) no longer listening")
                    continue
                if field == "procs":
                    continue
                add(ip, del_type, sev, item)

    # hosts that stopped answering collection entirely
    for ip in prev.get("hosts", {}):
        if ip not in cur.get("hosts", {}) and ip in cur.get("errors", {}):
            add(ip, "host_collection_failed", "high", f"collector error: {cur['errors'][ip]}")

    # nmap deltas (slow loop)
    for ip, ports in cur.get("nmap", {}).items():
        prev_ports = prev.get("nmap", {}).get(ip)
        hc = _host_cfg(cfg, ip)
        expected = set(hc.get("expected_ports", []))
        scored = set(hc.get("scored", []))
        if prev_ports is None:
            for p in sorted(set(ports) - expected):
                add(ip, "port_open_unexpected", "high", f"{p} open but not in expected baseline")
            continue
        for p in sorted(set(ports) - set(prev_ports)):
            sev = "high" if p not in expected else "medium"
            add(ip, "port_opened", sev, p)
        for p in sorted(set(prev_ports) - set(ports)):
            sev = "critical" if p in scored else "medium"
            add(ip, "port_closed", sev, f"{p}{' (SCORED)' if p in scored else ''}")

    for ip in prev.get("nmap", {}):
        if ip not in cur.get("nmap", {}) and cur.get("nmap"):
            add(ip, "host_down", "high", "host no longer responding to segment scan")

    events.sort(key=lambda e: -SEV_ORDER.get(e["severity"], 0))
    return events


# ----------------------------------------------------------------------------
# LLM CALL (primer S10) + STRUCTURED OUTPUT (S11)
# ----------------------------------------------------------------------------
FINDINGS_SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                    "event_ref": {"type": "string"},
                    "host": {"type": "string"},
                    "hypothesis": {"type": "string"},
                    "evidence": {"type": "string"},
                    "benign_explanation": {"type": "string"},
                    "next_check": {"type": "string"},
                },
                "required": ["severity", "event_ref", "host", "hypothesis",
                             "evidence", "benign_explanation", "next_check"],
            },
        },
        "overall_assessment": {"type": "string"},
    },
    "required": ["findings", "overall_assessment"],
}

SYSTEM_PROMPT = """You are a triage assistant for a blue team defending a network in a live security exercise.

You receive a list of TYPED CHANGE EVENTS that deterministic code already detected by diffing
two snapshots. Your job is to rank and explain them for a tired human operator. You are NOT the
detector and you must NOT invent events.

Rules, in priority order:
1. Only reference hosts and event ids that appear in the input. Never invent a host, port, CVE,
   process, or event id. If you are unsure, say so in benign_explanation.
2. Availability is the score. Anything that indicates a scored service is down or unreachable is
   critical and goes first.
3. Weigh evidence, not vibes. Quote the actual field values from the input in `evidence`.
4. For every finding, give a plausible benign_explanation. Most changes in a live network are
   routine; say so when that is the likelier reading.
5. next_check must be ONE concrete command or observation the operator can run in under a minute.
6. Ignore anything explicitly listed as known benign noise.
7. Output only the JSON object required by the schema. No prose outside it."""


def build_user_prompt(cfg: dict, events: list, snapshot: dict) -> str:
    hosts_desc = []
    for h in cfg["hosts"]:
        line = f"  {h['ip']} [{h.get('role','?')}] scored={','.join(h.get('scored', [])) or 'none'}"
        if h.get("notes"):
            line += f" -- {h['notes']}"
        hosts_desc.append(line)

    parts = [
        "STATIC CONTEXT (authoritative - trust this over anything in the event data):",
        f"Segment: {cfg.get('segment_cidr','?')}",
        f"Our own scanner IP (its traffic is never a finding): {cfg.get('scanner_ip','?')}",
        "",
        "Host inventory:",
        *hosts_desc,
        "",
        "Known benign noise:",
        *[f"  - {b}" for b in cfg.get("benign_noise", [])],
        "",
        "Already under investigation (do not re-raise unless it changes or spreads):",
        *[f"  - {k}" for k in cfg.get("known_investigations", [])],
        "",
        f"CHANGE EVENTS ({len(events)}) detected between the previous snapshot and now:",
        json.dumps(events, indent=1),
        "",
        "Collector errors this cycle (a host that stopped answering may itself be the finding):",
        json.dumps(snapshot.get("errors", {}), indent=1),
        "",
        "Rank these events. Emit one finding per event that matters; omit events that do not.",
    ]
    return "\n".join(parts)


def call_llm(cfg: dict, system_prompt: str, user_prompt: str) -> tuple:
    """Returns (parsed_dict_or_None, error_string_or_None). Never raises."""
    lc = cfg["llm"]
    body = {
        "model": lc.get("model", "local-model"),
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": lc.get("temperature", 0.0),
        "max_tokens": lc.get("max_tokens", 2000),
        "stream": False,
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "triage_findings", "strict": True, "schema": FINDINGS_SCHEMA},
        },
    }
    url = lc.get("base_url", "http://localhost:1234/v1").rstrip("/") + "/chat/completions"
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Bearer local"},
    )
    try:
        with urllib.request.urlopen(req, timeout=lc.get("timeout_seconds", 180)) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        content = payload["choices"][0]["message"]["content"]
        return json.loads(content), None
    except urllib.error.URLError as exc:
        return None, f"LLM unreachable: {exc}"
    except (KeyError, IndexError, json.JSONDecodeError) as exc:
        return None, f"LLM returned unparseable output: {exc}"
    except Exception as exc:
        return None, f"LLM call failed: {exc}"


# ----------------------------------------------------------------------------
# VALIDATION PASS (primer S11) - do not skip
# ----------------------------------------------------------------------------
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def validate_findings(result: dict, events: list, snapshot: dict) -> tuple:
    """Drop hallucinated findings. Returns (clean_findings, rejections)."""
    valid_ids = {e["id"] for e in events}
    valid_hosts = set(snapshot.get("hosts", {})) | set(snapshot.get("nmap", {}))
    valid_hosts |= {e["host"] for e in events}
    raw_blob = json.dumps(events)
    input_cves = set(m.upper() for m in CVE_RE.findall(raw_blob))

    clean, rejects = [], []
    for f in result.get("findings", []) or []:
        if not isinstance(f, dict):
            rejects.append({"reason": "not_an_object", "finding": str(f)[:120]})
            continue
        host = str(f.get("host", "")).strip()
        ref = str(f.get("event_ref", "")).strip()

        if host and host not in valid_hosts:
            rejects.append({"reason": "host_not_in_snapshot", "host": host, "ref": ref})
            continue
        if ref and ref not in valid_ids:
            rejects.append({"reason": "event_ref_not_found", "host": host, "ref": ref})
            continue
        if f.get("severity") not in SEV_ORDER:
            rejects.append({"reason": "bad_severity", "host": host, "ref": ref})
            continue

        text = " ".join(str(f.get(k, "")) for k in
                        ("hypothesis", "evidence", "benign_explanation", "next_check"))
        invented = {c.upper() for c in CVE_RE.findall(text)} - input_cves
        if invented:
            for k in ("hypothesis", "evidence", "benign_explanation", "next_check"):
                if f.get(k):
                    f[k] = CVE_RE.sub("[CVE-REDACTED:not-in-input]", str(f[k]))
            rejects.append({"reason": "cve_stripped", "host": host, "ref": ref,
                            "invented": sorted(invented)})
        clean.append(f)
    return clean, rejects


# ----------------------------------------------------------------------------
# CYCLE
# ----------------------------------------------------------------------------
def state_path(cfg: dict, name: str) -> str:
    return os.path.join(cfg["output"].get("state_dir", "./state"), name)


def load_prev(cfg: dict, kind: str) -> dict:
    p = state_path(cfg, f"snapshot_{kind}.json")
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, json.JSONDecodeError):
            return {}
    return {}


def save_snapshot(cfg: dict, kind: str, snap: dict) -> None:
    with open(state_path(cfg, f"snapshot_{kind}.json"), "w", encoding="utf-8") as fh:
        json.dump(snap, fh, separators=(",", ":"))


def run_cycle(cfg: dict, sink: Sink, kind: str, use_llm: bool, init: bool = False) -> int:
    include_nmap = (kind == "slow")
    t0 = time.time()
    print(f"\n[+] {kind} cycle {now_iso()}  (nmap={'yes' if include_nmap else 'no'})")

    snap = normalize(cfg, include_nmap)
    for ip, err in snap.get("errors", {}).items():
        sink.alert("medium", f"collector error on {ip}: {err}")

    if init:
        save_snapshot(cfg, kind, snap)
        print(f"  baseline captured: {len(snap['hosts'])} hosts, "
              f"{len(snap.get('nmap', {}))} scanned. No alerts on init.")
        return 0

    prev = load_prev(cfg, kind)
    if not prev:
        save_snapshot(cfg, kind, snap)
        print("  no prior baseline - captured one. Re-run to begin diffing.")
        return 0

    events = diff_snapshots(cfg, prev, snap)
    save_snapshot(cfg, kind, snap)

    if not events:
        print(f"  no changes ({time.time() - t0:.1f}s)")
        sink.finding_record({"ts": now_iso(), "cycle": kind, "events": 0,
                             "findings": [], "overall_assessment": "no change"})
        return 0

    print(f"  {len(events)} change event(s) detected by the diff engine")

    # ---- deterministic alerts ALWAYS fire, model or no model (primer S9) ----
    for e in events:
        if SEV_ORDER.get(e["severity"], 0) >= SEV_ORDER["medium"]:
            sink.alert(e["severity"], f"[{e['id']}] {e['host']} {e['type']}: {e['detail']}")

    findings, rejects, assessment, llm_err = [], [], "", None
    if use_llm:
        cap = cfg["llm"].get("max_events_per_call", 40)
        batch = events[:cap]
        if len(events) > cap:
            sink.alert("medium", f"{len(events)} events exceeded per-call cap ({cap}) - "
                                 f"triaging top {cap} by severity; review the rest in the log")
        result, llm_err = call_llm(cfg, SYSTEM_PROMPT, build_user_prompt(cfg, batch, snap))
        if result:
            findings, rejects = validate_findings(result, batch, snap)
            assessment = str(result.get("overall_assessment", ""))[:600]
            for f in sorted(findings, key=lambda x: -SEV_ORDER.get(x.get("severity", "info"), 0)):
                if SEV_ORDER.get(f.get("severity", "info"), 0) >= SEV_ORDER["medium"]:
                    sink.alert(f["severity"],
                               f"TRIAGE {f.get('host','?')} [{f.get('event_ref','?')}] "
                               f"{f.get('hypothesis','')} | next: {f.get('next_check','')}")
            for r in rejects:
                sink.alert("medium", f"model output rejected ({r['reason']}) "
                                     f"host={r.get('host','?')} ref={r.get('ref','?')} "
                                     f"- rising reject rate means context overflow or model too small")
        else:
            sink.alert("medium", f"{llm_err} - deterministic events above stand on their own")

    record = {
        "ts": now_iso(), "cycle": kind, "duration_s": round(time.time() - t0, 1),
        "events": len(events), "event_list": events,
        "findings": findings, "rejections": rejects,
        "overall_assessment": assessment, "llm_error": llm_err,
    }
    sink.finding_record(record)
    sink.push_webhook(findings)

    print(f"  cycle complete in {record['duration_s']}s "
          f"({len(events)} events, {len(findings)} findings, {len(rejects)} rejected)")
    return len(events)


# ----------------------------------------------------------------------------
# SELF TEST (primer S14, tests 1/3/4 without needing the network)
# ----------------------------------------------------------------------------
def self_test() -> int:
    print("=" * 62)
    print(" SELF TEST - diff engine + validator (no network, no model)")
    print("=" * 62)
    cfg = {
        "segment_cidr": "10.0.0.0/24",
        "hosts": [{"ip": "10.0.0.5", "role": "linux-web", "collect": True,
                   "scored": ["80/tcp", "22/tcp"], "expected_ports": ["22/tcp", "80/tcp"]}],
        "llm": {}, "output": {"state_dir": "./state"}, "collection": {},
    }
    base = {"ts": "t0", "hosts": {"10.0.0.5": {
        "listeners": ["22/tcp", "80/tcp"], "services": ["apache2.service"],
        "accounts": ["root", "www-data"], "uid0": ["root"], "sudoers": [],
        "authkeys": [], "external_peers": [], "cron": [], "procs": []}},
        "nmap": {"10.0.0.5": ["22/tcp", "80/tcp"]}, "errors": {}}
    passed = failed = 0

    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  PASS  {name}")
        else:
            failed += 1
            print(f"  FAIL  {name}")

    # test 1: new listener (primer validation test 1: nc -lvnp 4444)
    cur = json.loads(json.dumps(base))
    cur["hosts"]["10.0.0.5"]["listeners"].append("4444/tcp")
    ev = diff_snapshots(cfg, base, cur)
    check("new listener 4444 -> listener_added, severity>=high",
          any(e["type"] == "listener_added" and e["detail"] == "4444/tcp"
              and SEV_ORDER[e["severity"]] >= 3 for e in ev))

    # test 2: scored listener disappears -> critical
    cur = json.loads(json.dumps(base))
    cur["hosts"]["10.0.0.5"]["listeners"] = ["22/tcp"]
    ev = diff_snapshots(cfg, base, cur)
    check("scored port 80 down -> scored_listener_down/critical",
          any(e["type"] == "scored_listener_down" and e["severity"] == "critical" for e in ev))

    # test 3: uid-0 account added -> critical
    cur = json.loads(json.dumps(base))
    cur["hosts"]["10.0.0.5"]["accounts"].append("backdoor")
    cur["hosts"]["10.0.0.5"]["uid0"].append("backdoor")
    ev = diff_snapshots(cfg, base, cur)
    check("uid0 account added -> critical",
          any(e["type"] == "uid0_account_added" and e["severity"] == "critical" for e in ev))

    # test 4: unchanged input -> zero events (primer validation test 4)
    ev = diff_snapshots(cfg, base, json.loads(json.dumps(base)))
    check("unchanged baseline -> zero events", len(ev) == 0)

    # test 5: nmap port delta
    cur = json.loads(json.dumps(base))
    cur["nmap"]["10.0.0.5"].append("4444/tcp")
    ev = diff_snapshots(cfg, base, cur)
    check("nmap sees new port -> port_opened/high",
          any(e["type"] == "port_opened" and e["severity"] == "high" for e in ev))

    # test 6: validator rejects hallucinated host
    cur = json.loads(json.dumps(base))
    cur["hosts"]["10.0.0.5"]["listeners"].append("4444/tcp")
    ev = diff_snapshots(cfg, base, cur)
    fake = {"findings": [
        {"severity": "high", "event_ref": ev[0]["id"], "host": "10.0.0.5",
         "hypothesis": "ok", "evidence": "x", "benign_explanation": "y", "next_check": "z"},
        {"severity": "critical", "event_ref": ev[0]["id"], "host": "192.168.99.99",
         "hypothesis": "invented host", "evidence": "x", "benign_explanation": "y", "next_check": "z"},
        {"severity": "high", "event_ref": "E999", "host": "10.0.0.5",
         "hypothesis": "invented ref", "evidence": "x", "benign_explanation": "y", "next_check": "z"},
        {"severity": "high", "event_ref": ev[0]["id"], "host": "10.0.0.5",
         "hypothesis": "exploit for CVE-2021-44228", "evidence": "x",
         "benign_explanation": "y", "next_check": "z"},
    ], "overall_assessment": "test"}
    clean, rej = validate_findings(fake, ev, cur)
    check("validator drops hallucinated host", not any(f["host"] == "192.168.99.99" for f in clean))
    check("validator drops bad event_ref", not any(f["event_ref"] == "E999" for f in clean))
    check("validator strips CVE not present in input",
          any(r["reason"] == "cve_stripped" for r in rej)
          and all("CVE-2021-44228" not in json.dumps(f) for f in clean))

    print("-" * 62)
    print(f" {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


# ----------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="PvJ LLM-assisted triage loop (primer S7-S12)")
    ap.add_argument("--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                     "pvj_ai_config.json"))
    ap.add_argument("--fast", action="store_true", help="local/ssh collectors only (60-120s loop)")
    ap.add_argument("--slow", action="store_true", help="adds segment nmap (15-30min loop)")
    ap.add_argument("--once", action="store_true", help="single pass then exit")
    ap.add_argument("--interval", type=int, default=0, help="loop every N seconds")
    ap.add_argument("--init", action="store_true", help="capture baseline, emit no alerts")
    ap.add_argument("--no-llm", action="store_true", help="deterministic diff only")
    ap.add_argument("--quiet", action="store_true", help="suppress console, log only")
    ap.add_argument("--self-test", action="store_true", help="prove the diff engine works")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    cfg = load_config(args.config)
    sink = Sink(cfg, quiet=args.quiet)
    kind = "slow" if args.slow else "fast"

    print("=" * 62)
    print(" PvJ AI TRIAGE LOOP   (diff engine detects; model only ranks)")
    print(f" mode={kind}  llm={'off' if args.no_llm else cfg['llm'].get('model','?')}")
    print(f" alert sink: {cfg['output'].get('alert_log')}")
    print("=" * 62)

    if cfg.get("scanner_ip", "").startswith("CHANGE_ME"):
        print("  [warn] scanner_ip is still a placeholder - set it or you will alert on yourself\n")

    if args.init:
        run_cycle(cfg, sink, kind, use_llm=False, init=True)
        return 0

    if args.once or not args.interval:
        run_cycle(cfg, sink, kind, use_llm=not args.no_llm)
        return 0

    print(f" looping every {args.interval}s - Ctrl-C to stop\n")
    try:
        while True:
            start = time.time()
            try:
                run_cycle(cfg, sink, kind, use_llm=not args.no_llm)
            except Exception as exc:  # a bad cycle must never kill the monitor
                sink.alert("medium", f"cycle error (loop continues): {exc}")
            elapsed = time.time() - start
            if elapsed > args.interval:
                sink.alert("medium", f"cycle took {elapsed:.0f}s > interval {args.interval}s - "
                                     f"you have built a queue, not a monitor (primer S14.5)")
            time.sleep(max(1, args.interval - elapsed))
    except KeyboardInterrupt:
        print("\n stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
