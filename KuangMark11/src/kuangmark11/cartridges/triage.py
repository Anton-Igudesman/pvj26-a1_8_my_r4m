"""
triage - evidence-first incident response for OUR OWN boxes.

Mirrors the reference playbook's rule: *log and preserve evidence; triage before
remediation*. This cartridge only READS: it runs a fixed set of read-only
collection commands over SSH, pulls the output into a timestamped evidence
bundle on the analyst box, and records a manifest on the Device. It never
modifies the target — remediation is a separate, later step (linuxharden).

Nothing here attacks anything. Pure evidence collection + preservation.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from ..cartridge import Cartridge, CartridgeError
from ..ssh import connect

# Ordered, strictly read-only collection. Each entry: (label, command).
EVIDENCE_COMMANDS: list[tuple[str, str]] = [
    ("uname", "uname -a"),
    ("processes", "ps auxww"),
    ("listeners", "ss -tulpnH 2>/dev/null || netstat -tulpn"),
    ("connections", "ss -tupnH 2>/dev/null || netstat -tupn"),
    ("logins", "last -n 50; echo '---'; who"),
    ("authkeys", (
        "for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; "
        "do echo \"# $f\"; cat \"$f\" 2>/dev/null; done"
    )),
    ("cron", (
        "for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u \"$u\" 2>/dev/null "
        "| sed \"s/^/$u: /\"; done; echo '---'; cat /etc/crontab 2>/dev/null; "
        "ls -la /etc/cron.* 2>/dev/null"
    )),
    ("systemd_units", "systemctl list-units --type=service --all --no-pager 2>/dev/null | head -200"),
    ("suid", "find / -xdev -perm -4000 -type f 2>/dev/null"),
    ("preload", "cat /etc/ld.so.preload 2>/dev/null; echo '---'; env | grep -i ld_preload"),
    ("modules", "lsmod"),
    ("recent_bins", "find /usr/bin /usr/sbin /bin /sbin -mtime -3 -type f 2>/dev/null"),
]

# Key files to SFTP-get off the target so evidence survives a box reset.
EVIDENCE_FILES: list[tuple[str, str]] = [
    ("auth_log", "/var/log/auth.log"),
    ("secure_log", "/var/log/secure"),
    ("bash_history", "/root/.bash_history"),
    ("passwd", "/etc/passwd"),
]

QUICK_LABELS = {"uname", "processes", "listeners", "connections", "logins", "authkeys", "preload"}


def build_plan(quick: bool = False) -> list[tuple[str, str]]:
    """Return the ordered read-only collection plan. Pure; used by tests."""
    if quick:
        return [(l, c) for l, c in EVIDENCE_COMMANDS if l in QUICK_LABELS]
    return list(EVIDENCE_COMMANDS)


class Triage(Cartridge):
    NAME = "triage"
    DESCRIPTION = "evidence-first IR: read-only collection + preserve (no changes)"

    def collect(self, host, runner, evidence_dir, quick=False) -> dict:
        """Run the plan via `runner(cmd)->str` and write a bundle. `runner` is
        injectable so this is unit-testable without SSH."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bundle = os.path.join(evidence_dir, f"{host}_{ts}")
        os.makedirs(bundle, exist_ok=True)
        manifest = {"host": host, "collected": ts, "quick": quick, "artifacts": {}}
        for label, cmd in build_plan(quick=quick):
            try:
                output = runner(cmd)
            except Exception as e:
                output = f"(collection error: {e})"
            path = os.path.join(bundle, f"{label}.txt")
            with open(path, "w") as f:
                f.write(output)
            manifest["artifacts"][label] = path
        with open(os.path.join(bundle, "manifest.json"), "w") as f:
            json.dump(manifest, f, indent=2)
        return manifest

    def _pull_files(self, session, manifest) -> dict[str, str]:
        """SFTP-get evidence files off the target so they survive a box reset."""
        if not manifest["artifacts"]:
            return {}
        bundle_dir = os.path.dirname(next(iter(manifest["artifacts"].values())))
        pulled: dict[str, str] = {}
        sftp = session.open_sftp()
        try:
            for label, remote_path in EVIDENCE_FILES:
                local_path = os.path.join(bundle_dir, f"{label}.raw")
                try:
                    sftp.get(remote_path, local_path)
                    pulled[label] = local_path
                except Exception:
                    pass
        finally:
            sftp.close()
        return pulled

    def run(self, target=None, user="root", password=None, key_file=None,
            evidence_dir="./evidence", **kwargs) -> dict:
        host = target or kwargs.get("host")
        if not host:
            raise CartridgeError("triage needs target=<ip>")
        user, password, key_file = self.ctx.resolve_creds(host, user, password, key_file)
        quick = kwargs.get("quick", False)
        runner = kwargs.get("runner")
        if runner is None:
            session = connect(host, user, password, key_file, log=self.ctx.log)
            runner = lambda cmd: session.run_text(cmd)
            try:
                manifest = self.collect(host, runner, evidence_dir, quick=quick)
                pulled = self._pull_files(session, manifest)
                if pulled:
                    manifest["artifacts"].update(pulled)
                    bundle_dir = os.path.dirname(
                        next(iter(manifest["artifacts"].values())))
                    with open(os.path.join(bundle_dir, "manifest.json"), "w") as f:
                        json.dump(manifest, f, indent=2)
            finally:
                session.close()
        else:
            manifest = self.collect(host, runner, evidence_dir, quick=quick)
        dev = self.ctx.operation.find_device(host)
        if dev:
            dev.notes = (dev.notes + f"\ntriage {manifest['collected']} -> "
                         f"{len(manifest['artifacts'])} artifacts").strip()
            dev.touch()
        self.ctx.log.info(f"triage: {host} -> {len(manifest['artifacts'])} artifacts "
                          f"(evidence preserved; no changes made)")
        return manifest
