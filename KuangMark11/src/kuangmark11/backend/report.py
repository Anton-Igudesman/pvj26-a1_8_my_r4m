"""
kuangmark11.backend.report - render the current Operation to Markdown / HTML.

Pure stdlib. Reads the entity graph and produces a status snapshot: devices,
their state, services (scored flagged), open vulns, and hardening coverage.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

SEVERITY_MAP = {
    "preload": "critical", "authkeys": "high", "cron": "high",
    "listeners": "medium", "modules": "medium", "established": "low",
}


class Reporter:
    def __init__(self, operation):
        self.op = operation

    # ---- data rollup -------------------------------------------------------
    def summary(self) -> dict:
        devices = list(self.op.all_devices())
        online = [d for d in devices if d.state == "online"]
        hardened = [d for d in devices if getattr(d, "hardened", False)]
        triaged = [d for d in devices if "triage" in (d.notes or "")]
        scored = [s for d in devices for s in d.services if getattr(s, "scored", False)]
        vulns = [v for d in devices for s in d.services for v in s.vulns]
        open_vulns = [v for v in vulns if v.status == "open"]
        return {
            "devices": len(devices), "online": len(online),
            "hardened": len(hardened), "triaged": len(triaged),
            "scored_services": len(scored),
            "open_vulns": len(open_vulns), "total_vulns": len(vulns),
        }

    def _run_log_entries(self) -> list[dict]:
        """Extract run-log entries from the Operation."""
        return [
            {"cartridge": e.cartridge, "target": e.target,
             "started": e.started, "status": e.status}
            for e in getattr(self.op, "run_log", [])
        ]

    def _alert_lines(self) -> list[tuple[str, str]]:
        """Extract monitor alert tags from devices."""
        out = []
        for d in self.op.all_devices():
            for tag in getattr(d, "tags", []):
                if tag.startswith("alert:"):
                    out.append((d.ip, tag[6:]))
        return out

    def _evidence_lines(self) -> list[tuple[str, str]]:
        """Extract triage evidence entries from device notes."""
        out = []
        for d in self.op.all_devices():
            for line in (d.notes or "").splitlines():
                if "triage" in line:
                    out.append((d.ip, line.strip()))
        return out

    def _analyst_ownership(self) -> dict[str, list[str]]:
        """Map analyst handle -> list of device IPs they own."""
        analysts = {a.handle: a for a in getattr(self.op, "analysts", [])}
        ownership: dict[str, list[str]] = {h: [] for h in analysts}
        ownership["(unassigned)"] = []
        for d in self.op.all_devices():
            owner = getattr(d, "owner", "") or ""
            if owner and owner in analysts:
                ownership[owner].append(d.ip)
            else:
                ownership["(unassigned)"].append(d.ip)
        return {k: v for k, v in ownership.items() if v}

    # ---- markdown ----------------------------------------------------------
    def markdown(self) -> str:
        s = self.summary()
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        lines = [
            f"# {self.op.name} — status",
            f"_generated {ts} · event: {self.op.event}_", "",
            (f"**{s['online']}/{s['devices']} online** · "
             f"**{s['hardened']} hardened** · "
             f"**{s['scored_services']} scored services** · "
             f"**{s['open_vulns']} open vulns**"), "",
            "## Devices", "",
            "| IP | host | OS | state | hardened | owner | services (scored*) | open vulns |",
            "|----|------|----|-------|----------|-------|--------------------|-----------|",
        ]
        for d in self.op.all_devices():
            svc = ", ".join(f"{x.port}/{x.proto}{'*' if x.scored else ''}"
                            for x in d.services) or "—"
            nv = sum(1 for x in d.services for v in x.vulns if v.status == "open")
            lines.append(f"| {d.ip} | {d.hostname or '—'} | {d.os} | {d.state} | "
                         f"{'yes' if d.hardened else 'no'} | {d.owner or '—'} | {svc} | {nv} |")
        own = self._analyst_ownership()
        if own:
            lines.extend(["", "## Analyst ownership", ""])
            for handle, ips in own.items():
                lines.append(f"- **{handle}**: {', '.join(ips)}")
        al = self._alert_lines()
        if al:
            lines.extend(["", "## Alerts", ""])
            for ip, probe in al:
                sev = SEVERITY_MAP.get(probe, "info")
                lines.append(f"- **{ip}**: {probe} ({sev})")
        ev = self._evidence_lines()
        if ev:
            lines.extend(["", "## Evidence collected", ""])
            for ip, detail in ev:
                lines.append(f"- **{ip}**: {detail}")
        rl = self._run_log_entries()
        if rl:
            lines.extend(["", "## Run log", "",
                          "| cartridge | target | started | status |",
                          "|-----------|--------|---------|--------|"])
            for e in rl:
                lines.append(f"| {e['cartridge']} | {e['target'] or '—'} | "
                             f"{e['started']} | {e['status']} |")
        return "\n".join(lines) + "\n"

    def _alerts_html(self) -> str:
        al = self._alert_lines()
        if not al:
            return ""
        items = "".join(
            f"<li><b>{html.escape(ip)}</b>: {html.escape(probe)}"
            f" ({html.escape(SEVERITY_MAP.get(probe, 'info'))})</li>"
            for ip, probe in al
        )
        return f"<h2>Alerts</h2><ul>{items}</ul>"

    def _run_log_html(self) -> str:
        rl = self._run_log_entries()
        if not rl:
            return ""
        rows = "".join(
            f"<tr><td>{html.escape(e['cartridge'])}</td>"
            f"<td>{html.escape(e['target'] or '—')}</td>"
            f"<td>{html.escape(e['started'])}</td>"
            f"<td>{html.escape(e['status'])}</td></tr>"
            for e in rl
        )
        return (f"<h2>Run log</h2><table><thead><tr><th>cartridge<th>target"
                f"<th>started<th>status</tr></thead><tbody>{rows}</tbody></table>")

    def _evidence_html(self) -> str:
        ev = self._evidence_lines()
        if not ev:
            return ""
        items = "".join(
            f"<li><b>{html.escape(ip)}</b>: {html.escape(detail)}</li>" for ip, detail in ev
        )
        return f"<h2>Evidence collected</h2><ul>{items}</ul>"

    def _ownership_html(self) -> str:
        own = self._analyst_ownership()
        if not own:
            return ""
        items = "".join(
            f"<li><b>{html.escape(h)}</b>: {html.escape(', '.join(ips))}</li>"
            for h, ips in own.items()
        )
        return f"<h2>Analyst ownership</h2><ul>{items}</ul>"

    # ---- html --------------------------------------------------------------
    def html(self) -> str:
        s = self.summary()
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rows = []
        for d in self.op.all_devices():
            svc = ", ".join(f"{x.port}/{x.proto}{'*' if x.scored else ''}"
                            for x in d.services) or "—"
            nv = sum(1 for x in d.services for v in x.vulns if v.status == "open")
            cls = "ok" if d.state == "online" else "down"
            rows.append(
                f"<tr class='{cls}'><td>{html.escape(d.ip)}</td>"
                f"<td>{html.escape(d.hostname or '—')}</td><td>{html.escape(d.os)}</td>"
                f"<td>{html.escape(d.state)}</td><td>{'✔' if d.hardened else '—'}</td>"
                f"<td>{html.escape(d.owner or '—')}</td>"
                f"<td>{html.escape(svc)}</td><td>{nv}</td></tr>")
        return f"""<!doctype html><meta charset=utf-8>
<title>{html.escape(self.op.name)} status</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#e6e6e6;background:#12141a}}
 h1{{margin:0}} .meta{{color:#8a93a6}} table{{border-collapse:collapse;margin-top:1rem;width:100%}}
 th,td{{padding:.4rem .6rem;border-bottom:1px solid #2a2f3a;text-align:left}}
 tr.down{{color:#ff6b6b}} tr.ok td:first-child{{border-left:3px solid #37b24d}}
 .cards{{display:flex;gap:1rem;margin-top:1rem}} .card{{background:#1b1e27;padding:.8rem 1rem;border-radius:8px}}
 .card b{{font-size:1.4rem;display:block}}
</style>
<h1>{html.escape(self.op.name)} — status</h1>
<div class=meta>generated {ts} · {html.escape(self.op.event)}</div>
<div class=cards>
 <div class=card><b>{s['online']}/{s['devices']}</b>online</div>
 <div class=card><b>{s['hardened']}</b>hardened</div>
 <div class=card><b>{s['triaged']}</b>triaged</div>
 <div class=card><b>{s['scored_services']}</b>scored svcs</div>
 <div class=card><b>{s['open_vulns']}</b>open vulns</div>
</div>
<table><thead><tr><th>IP<th>host<th>OS<th>state<th>hardened<th>owner<th>services (*scored)<th>open vulns</tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{self._ownership_html()}
{self._alerts_html()}
{self._evidence_html()}
{self._run_log_html()}
"""

    def write(self, path: str, fmt: str = "md") -> str:
        text = self.html() if fmt == "html" else self.markdown()
        with open(path, "w") as f:
            f.write(text)
        return path
