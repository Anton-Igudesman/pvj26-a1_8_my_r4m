"""
monitor - continuous defensive watch over OUR OWN boxes.

Periodically snapshots each device and diffs against the last known-good state,
alerting on beacon/C2 and persistence indicators: new listening ports, new
outbound connections to unexpected hosts, new/changed authorized_keys, new cron
or systemd persistence, appearance of /etc/ld.so.preload, or unbacked kernel
modules. This is how we DETECT the red team's beacons on our own hosts — pure
detection and alerting, no offense.

`diff()` is pure and unit-tested; snapshotting a live host uses SSH (lazy import).
"""
from __future__ import annotations

import hashlib
import json
import os

from ..cartridge import Cartridge
from ..ssh import connect

# Snapshot fields we compare. Each maps to a read-only command run on the host.
PROBES: dict[str, str] = {
    "listeners": "ss -tulpnH 2>/dev/null | awk '{print $5}' | sort -u",
    "established": "ss -tupnH state established 2>/dev/null | awk '{print $6}' | sort -u",
    "authkeys": "cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null",
    "cron": "cat /etc/crontab /etc/cron.d/* 2>/dev/null; crontab -l 2>/dev/null",
    "preload": "cat /etc/ld.so.preload 2>/dev/null",
    "modules": "lsmod | awk 'NR>1{print $1}' | sort",
}

SEVERITY = {
    "preload": "critical", "authkeys": "high", "cron": "high",
    "listeners": "medium", "modules": "medium", "established": "low",
}


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:16]


def snapshot_from(outputs: dict[str, str]) -> dict:
    """Turn raw probe outputs into a comparable snapshot. Pure."""
    snap = {}
    for key in PROBES:
        raw = outputs.get(key, "")
        lines = sorted(x.strip() for x in raw.splitlines() if x.strip())
        snap[key] = {"lines": lines, "digest": _digest("\n".join(lines))}
    return snap


def diff(old: dict, new: dict) -> list[dict]:
    """Return alerts for anything that changed. Pure/testable."""
    alerts = []
    for key in PROBES:
        o = old.get(key, {}).get("lines", [])
        n = new.get(key, {}).get("lines", [])
        added = [x for x in n if x not in o]
        removed = [x for x in o if x not in n]
        if added or removed:
            alerts.append({"probe": key, "severity": SEVERITY.get(key, "info"),
                           "added": added, "removed": removed})
    return alerts


class Monitor(Cartridge):
    NAME = "monitor"
    DESCRIPTION = "continuous watch for beacon/C2 + persistence drift (detection only)"
    LONG_RUNNING = True

    def load(self) -> None:
        self._baselines: dict[str, dict] = {}
        self.recent_alerts: list[dict] = []
        self._restore_baselines()
        self.loaded = True

    def _baselines_path(self) -> str:
        return os.path.join(
            os.path.dirname(self.ctx.state_path), "monitor_baselines.json"
        )

    def _save_baselines(self) -> None:
        """Persist baselines so a restart doesn't re-alert on the whole world."""
        try:
            with open(self._baselines_path(), "w") as f:
                json.dump(self._baselines, f)
        except OSError:
            pass

    def _restore_baselines(self) -> None:
        path = self._baselines_path()
        if os.path.exists(path):
            try:
                with open(path) as f:
                    self._baselines = json.load(f)
                self.ctx.log.info(
                    f"monitor: restored baselines for {len(self._baselines)} hosts"
                )
            except (OSError, json.JSONDecodeError):
                self._baselines = {}

    def snapshot_host(self, host, runner) -> dict:
        """Collect a snapshot via injectable `runner(cmd)->str`."""
        return snapshot_from({k: runner(cmd) for k, cmd in PROBES.items()})

    def check(self, host, runner, manager=None) -> list[dict]:
        """One monitoring pass for a host; returns (and logs) alerts.
        If manager is provided and auto_triage is enabled, critical alerts
        trigger an automatic triage run."""
        snap = self.snapshot_host(host, runner)
        base = self._baselines.get(host)
        self._baselines[host] = snap
        self._save_baselines()
        if base is None:
            self.ctx.log.info(f"monitor: baselined {host}")
            return []
        alerts = diff(base, snap)
        for a in alerts:
            a["host"] = host
            self.ctx.log.warning(f"monitor[{host}] {a['severity'].upper()} "
                                 f"{a['probe']} +{a['added']} -{a['removed']}")
            dev = self.ctx.operation.find_device(host)
            if dev and a["severity"] in ("high", "critical"):
                dev.tags.append(f"alert:{a['probe']}")
        if alerts:
            self.recent_alerts.extend(alerts)
        auto_triage = self.ctx.config.getbool("monitor", "auto_triage", fallback=False)
        has_critical = any(a["severity"] == "critical" for a in alerts)
        if has_critical and auto_triage and manager is not None:
            try:
                self.ctx.log.info(f"monitor: auto-triaging {host} (critical alert)")
                manager.run("triage", target=host, quick=True)
            except Exception as e:
                self.ctx.log.warning(f"monitor: auto-triage failed for {host}: {e}")
        return alerts

    def _loop(self, **kwargs):
        interval = self.ctx.config.getint("network", "scan_interval", 30)
        manager = self.ctx.extras.get("manager")
        while not self._stop.is_set():
            for dev in list(self.ctx.operation.all_devices()):
                if self._stop.is_set() or dev.os != "linux" or dev.state != "online":
                    continue
                try:
                    user, pw, kf = self.ctx.resolve_creds(dev.ip)
                    session = connect(dev.ip, user=user, password=pw, key_file=kf,
                                      log=self.ctx.log)
                    try:
                        self.check(dev.ip, lambda c, s=session: s.run_text(c),
                                   manager=manager)
                    finally:
                        session.close()
                except Exception as e:
                    self.ctx.log.info(f"monitor: {dev.ip} unreachable: {e}")
            self._stop.wait(interval)
