"""bluectl.notify - keep it simple: bell + stdout + log. Extend to notify-send /
Slack webhook if you want (a webhook needs network, so it may be unusable on-site)."""
from __future__ import annotations
import shutil, subprocess

def make_notifier(log):
    have_notify_send = shutil.which("notify-send") is not None
    def notify(msg: str):
        print("\a", end="")              # terminal bell
        log.info(f"NOTIFY: {msg}")
        if have_notify_send:
            try: subprocess.run(["notify-send", "bluectl", msg], timeout=5)
            except Exception: pass
    return notify
