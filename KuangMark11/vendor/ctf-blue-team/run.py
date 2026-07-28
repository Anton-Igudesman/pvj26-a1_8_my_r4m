#!/usr/bin/env python3
"""
run.py - the entry point. Loads config.py, wires sources to playbooks, schedules
the recurring tasks, and runs until Ctrl-C.

  cp bluectl/config.example.py bluectl/config.py   # then edit it
  python3 run.py

Start with AUTO_APPLY=False / AUTO_REBOOT=False (the defaults) and watch the log.
"""
import importlib, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bluectl
from bluectl import core, sources, playbooks
from bluectl.ssh import SSHTarget
from bluectl.notify import make_notifier

def load_config():
    try:
        return importlib.import_module("bluectl.config")
    except ModuleNotFoundError:
        sys.exit("No bluectl/config.py — copy bluectl/config.example.py to it and edit.")

def ticket_task(cfg):
    def task(ctx):
        for t in sources.fetch_json_or_file(cfg.TICKET_SOURCE):
            if not sources.is_new_box(t):
                continue
            box = sources.parse_new_box(t, llm=ctx.llm)
            if not box:
                ctx.log.info(f"[tickets] new-box ticket but no valid host; skipping"); continue
            if ctx.state.seen("box", box["id"]):
                continue
            ctx.state.mark("box", box["id"], meta=box["host"])
            playbooks.onboard_new_box(ctx, box)
    return task

def scanner_task(cfg):
    def task(ctx):
        items = sources.fetch_json_or_file(cfg.SCANNER_SOURCE)
        for f in sources.parse_findings(items):
            if ctx.state.seen("finding", f["id"]):
                continue
            ctx.state.mark("finding", f["id"], meta=f["title"])
            playbooks.handle_finding(ctx, f)
    return task

def main():
    cfg = load_config()
    log = core.make_logger()
    ctx = core.Context(
        config=cfg, log=log, state=core.StateStore(),
        notify=make_notifier(log),
        ssh_factory=lambda **kw: SSHTarget(**kw),
        llm=None,
    )
    if getattr(cfg, "USE_LLM", False):
        from bluectl.llm import LLM
        ctx.llm = LLM(url=cfg.OLLAMA_URL, model=cfg.GEN_MODEL)

    log.info(f"bluectl starting | AUTO_APPLY={cfg.AUTO_APPLY} AUTO_REBOOT={cfg.AUTO_REBOOT}")
    if not cfg.AUTO_APPLY:
        log.info("DRY-RUN: scripts run with dry-run; no changes. Flip AUTO_APPLY when ready.")

    sched = core.Scheduler(ctx)
    sched.add(core.Task("watch-tickets", cfg.TICKET_INTERVAL, ticket_task(cfg)))
    sched.add(core.Task("watch-scanner", cfg.SCANNER_INTERVAL, scanner_task(cfg)))
    sched.run()

if __name__ == "__main__":
    main()
