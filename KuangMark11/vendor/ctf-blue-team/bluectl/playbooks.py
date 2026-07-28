"""
bluectl.playbooks - the actual workflows. Deterministic. Destructive steps
(reboot) are gated behind config flags. Everything is logged.
"""
from __future__ import annotations
from . import ssh as sshmod

# ============================================================================
# Workflow 1: "new machine appears -> SSH in, apply scripts, verify, reboot"
# ============================================================================
def onboard_new_box(ctx, box: dict):
    cfg, log = ctx.config, ctx.log
    host = box["host"]
    log.info(f"[onboard] {host} (user={box['user']}) — {box.get('title','')}")
    ctx.notify(f"Onboarding new box {host}")

    tgt = ctx.ssh_factory(host=host, user=box["user"], password=box.get("password"),
                          key_file=cfg.INITIAL_KEY_FILE, log=log)
    try:
        tgt.connect()
    except Exception as e:
        log.error(f"[onboard] {host}: cannot connect ({e})"); ctx.notify(f"{host}: SSH FAILED")
        return False

    try:
        # 1) our access first: drop our team pubkey so we can never be locked out
        tgt.run("mkdir -p /root/.ssh && chmod 700 /root/.ssh", sudo=True)
        tgt.put_text(cfg.TEAM_PUBKEY + "\n", "/tmp/team.pub")
        tgt.run("cat /tmp/team.pub >> /root/.ssh/authorized_keys && "
                "sort -u /root/.ssh/authorized_keys -o /root/.ssh/authorized_keys && "
                "chmod 600 /root/.ssh/authorized_keys", sudo=True)

        # 2) ship the toolkit
        log.info(f"[onboard] {host}: uploading toolkit")
        r = tgt.upload_toolkit(cfg.TOOLKIT_TARBALL, cfg.REMOTE_DIR)
        if not r.ok():
            log.error(f"[onboard] {host}: toolkit upload failed: {r.err}"); return False

        # 3) run first-contact (scored-port-aware). Params come from OUR config.
        svc = ",".join(cfg.SERVICE_PORTS)
        fc = (f"{cfg.REMOTE_DIR}/respond/first-contact.sh "
              f"--key-file /tmp/team.pub --team-subnet {cfg.TEAM_SUBNET} "
              f"--service-ports {svc} --alt-port {cfg.ALT_PORT}"
              + (f" --scorebot-subnet {cfg.SCOREBOT_SUBNET}" if cfg.SCOREBOT_SUBNET else "")
              + (" --apply" if cfg.AUTO_APPLY else ""))
        log.info(f"[onboard] {host}: first-contact ({'APPLY' if cfg.AUTO_APPLY else 'dry-run'})")
        r = tgt.run(fc, sudo=True, timeout=300)
        log.info(f"[onboard] {host}: first-contact rc={r.rc}")
        for line in r.out.splitlines()[-12:]:
            log.info(f"    {line}")

        # 4) verify
        ok = _verify(ctx, tgt, cfg)
        ctx.notify(f"{host}: onboarding {'OK' if ok else 'NEEDS ATTENTION'} "
                   f"(apply={cfg.AUTO_APPLY})")

        # 5) reboot — ONLY if verified AND explicitly allowed
        if ok and cfg.AUTO_REBOOT:
            log.info(f"[onboard] {host}: rebooting (gated on)")
            tgt.reboot()
            if not sshmod.wait_for_port(host, 22, timeout=cfg.REBOOT_WAIT):
                ctx.notify(f"{host}: DID NOT COME BACK after reboot!"); return False
            tgt.connect(retries=cfg.REBOOT_WAIT // 5, delay=5)
            ok = _verify(ctx, tgt, cfg)
            ctx.notify(f"{host}: post-reboot {'OK' if ok else 'FAILED'}")
        elif ok and not cfg.AUTO_REBOOT:
            log.info(f"[onboard] {host}: verified — reboot left to you (AUTO_REBOOT off)")
        return ok
    finally:
        tgt.close()

def _verify(ctx, tgt, cfg) -> bool:
    """Confirm we still have access, sshd is up, and scored service answers."""
    checks = []
    r = tgt.run("grep -qF \"$(cat /tmp/team.pub)\" /root/.ssh/authorized_keys && echo OK", sudo=True)
    checks.append(("our key present", "OK" in r.out))
    r = tgt.run("pgrep -x sshd >/dev/null && echo OK")
    checks.append(("sshd running", "OK" in r.out))
    if cfg.VERIFY_CMD:
        r = tgt.run(cfg.VERIFY_CMD, timeout=30)
        checks.append((f"service check", r.ok()))
    for name, good in checks:
        ctx.log.info(f"    verify: {name}: {'PASS' if good else 'FAIL'}")
    return all(good for _, good in checks)

# ============================================================================
# Workflow 2: "check web scanner results and patch"
# Default = NOTIFY + SUGGEST (human approves). Curated auto-fixes are opt-in.
# ============================================================================
def handle_finding(ctx, finding: dict):
    cfg, log = ctx.config, ctx.log
    sev = finding.get("severity", "info")
    log.info(f"[scan] {sev} {finding['title']} {finding.get('url','')}")

    # (a) curated auto-fix: only for signatures YOU have vetted and mapped.
    fixer = cfg.AUTO_FIXES.get(finding["title"]) if getattr(cfg, "AUTO_FIXES", None) else None
    if fixer and cfg.AUTO_APPLY:
        log.info(f"[scan] applying curated fix for '{finding['title']}'")
        try:
            fixer(ctx, finding)          # your function; you own the risk here
            ctx.notify(f"Applied curated fix: {finding['title']}")
            return
        except Exception as e:
            log.error(f"[scan] curated fix failed: {e}")

    # (b) default: suggest a patch with the local model, notify a human.
    suggestion = ctx.llm.suggest_patch(finding) if ctx.llm else "(enable local LLM for suggestions)"
    ctx.notify(f"[{sev}] {finding['title']} — review suggested fix (see log)")
    log.info(f"[scan] SUGGESTED FIX for '{finding['title']}':\n{suggestion}")
