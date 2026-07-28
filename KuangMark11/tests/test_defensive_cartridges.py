import os
import sys
import types

from kuangmark11 import playbook as pbmod
from kuangmark11.cartridge import CartridgeManager
from kuangmark11.cartridges import deception as decmod
from kuangmark11.cartridges import monitor as monmod
from kuangmark11.cartridges import triage as triagemod
from kuangmark11.entities import Device


# ---- discovery: new cartridges register ------------------------------------
def test_new_cartridges_discovered(ctx):
    mgr = CartridgeManager(ctx)
    found = mgr.discover()
    for name in ("triage", "deception", "monitor"):
        assert name in found


# ---- triage: evidence-first, read-only, injectable runner ------------------
def test_triage_plan_is_readonly():
    import re
    plan = triagemod.build_plan()
    joined = " ".join(cmd for _, cmd in plan).lower()
    # sanity: collection only, no destructive verbs (word-boundary match so that
    # e.g. "-perm" doesn't trip the "rm" check)
    for bad in ("rm", "kill", "killall", "shutdown", "reboot", "mkfs", "dd",
                "chattr", "iptables", "nft", "ufw"):
        assert not re.search(rf"\b{bad}\b", joined), f"unexpected destructive token: {bad}"


def test_triage_collect_writes_bundle(ctx, tmp_path):
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.8", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    fake_runner = lambda cmd: f"out-for::{cmd[:12]}"
    manifest = mgr.run("triage", target="10.0.0.8",
                       evidence_dir=str(tmp_path / "ev"), runner=fake_runner)
    assert manifest["host"] == "10.0.0.8"
    assert len(manifest["artifacts"]) == len(triagemod.EVIDENCE_COMMANDS)
    # bundle + manifest exist on disk
    for path in manifest["artifacts"].values():
        assert (tmp_path / "ev").exists() and path.endswith(".txt")
    dev = ctx.operation.find_device("10.0.0.8")
    assert "triage" in dev.notes


def test_triage_requires_target(ctx):
    mgr = CartridgeManager(ctx); mgr.discover()
    try:
        mgr.run("triage", runner=lambda c: "")
    except Exception as e:
        assert "target" in str(e); return
    raise AssertionError("triage should require target")


# ---- triage: live SSH path with fake paramiko ------------------------------
class _FakeStdout:
    def __init__(self, text=""):
        self._t = text.encode()
        self.channel = types.SimpleNamespace(recv_exit_status=lambda: 0)
    def read(self): return self._t


class _TriageSFTP:
    def __init__(self, rec):
        self.rec = rec
    def get(self, remote, local):
        self.rec.append(("sftp_get", remote))
        with open(local, "w") as f:
            f.write(f"evidence:{remote}\n")
    def close(self): pass


class _TriageClient:
    def __init__(self, rec):
        self.rec = rec
    def set_missing_host_key_policy(self, p): pass
    def connect(self, *a, **k): pass
    def open_sftp(self): return _TriageSFTP(self.rec)
    def exec_command(self, cmd, timeout=120):
        self.rec.append(("exec", cmd))
        if "id -u" in cmd:
            return None, _FakeStdout("0\n"), _FakeStdout("")
        return None, _FakeStdout(f"output:{cmd[:20]}"), _FakeStdout("")
    def close(self): pass


def _install_triage_paramiko(rec, monkeypatch):
    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _TriageClient(rec)
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)


def test_triage_live_ssh_produces_bundle(ctx, tmp_path, monkeypatch):
    """Live SSH path (no injected runner) produces a bundle + pulls files off target."""
    rec = []
    _install_triage_paramiko(rec, monkeypatch)
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.8", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    ev_dir = str(tmp_path / "evidence")
    manifest = mgr.run("triage", target="10.0.0.8", evidence_dir=ev_dir)
    assert manifest["host"] == "10.0.0.8"
    assert len(manifest["artifacts"]) >= len(triagemod.EVIDENCE_COMMANDS)
    for path in manifest["artifacts"].values():
        assert os.path.exists(path)
    sftp_gets = [r for r in rec if r[0] == "sftp_get"]
    assert len(sftp_gets) == len(triagemod.EVIDENCE_FILES)
    dev = ctx.operation.find_device("10.0.0.8")
    assert "triage" in dev.notes


def test_triage_quick_subset(ctx, tmp_path):
    """--quick collects only the first-15-min essentials."""
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.8", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    fake_runner = lambda cmd: f"out::{cmd[:12]}"
    manifest = mgr.run("triage", target="10.0.0.8",
                       evidence_dir=str(tmp_path / "ev"), runner=fake_runner, quick=True)
    assert manifest["quick"] is True
    quick_plan = triagemod.build_plan(quick=True)
    assert len(manifest["artifacts"]) == len(quick_plan)
    assert len(quick_plan) < len(triagemod.EVIDENCE_COMMANDS)
    assert all(label in triagemod.QUICK_LABELS for label in manifest["artifacts"])


def test_triage_quick_plan_is_readonly():
    """Quick plan is also read-only (no destructive tokens)."""
    import re
    plan = triagemod.build_plan(quick=True)
    joined = " ".join(cmd for _, cmd in plan).lower()
    for bad in ("rm", "kill", "killall", "shutdown", "reboot", "mkfs", "dd",
                "chattr", "iptables", "nft", "ufw"):
        assert not re.search(rf"\b{bad}\b", joined), f"unexpected destructive token: {bad}"


# ---- deception: inert canaries, receiver matching --------------------------
def test_generate_token_and_honeyfile():
    t = decmod.generate_token("creds", "db")
    assert t["marker"].startswith("km11-canary-") and t["kind"] == "creds"
    content = decmod.honeyfile(t)
    assert t["marker"] in content


def test_parse_hit_matches_only_known():
    toks = [decmod.generate_token("file", "a")]
    hit = decmod.parse_hit(f"GET /{toks[0]['marker']} 200", toks)
    assert hit and hit["token_id"] == toks[0]["id"]
    assert decmod.parse_hit("nothing here", toks) is None


def test_deception_deploys_inert_tokens(ctx):
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.9", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    placed = {}
    res = mgr.run("deception", target="10.0.0.9", count=3,
                  placer=lambda path, content: placed.__setitem__(path, content))
    assert len(res["tokens"]) == 3 and len(placed) == 3
    # tokens are inert markers, not executable payloads
    for content in placed.values():
        assert "km11-canary-" in content
    dev = ctx.operation.find_device("10.0.0.9")
    assert "canaries-deployed" in dev.tags


def test_deception_list_tokens(ctx):
    """--list returns deployed tokens per host from ctx.extras."""
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.9", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    placed = {}
    mgr.run("deception", target="10.0.0.9", count=2,
            placer=lambda path, content: placed.__setitem__(path, content))
    result = mgr.run("deception", list=True)
    assert "tokens_by_host" in result
    assert "10.0.0.9" in result["tokens_by_host"]
    assert len(result["tokens_by_host"]["10.0.0.9"]) == 2


def test_deception_list_empty(ctx):
    mgr = CartridgeManager(ctx); mgr.discover()
    result = mgr.run("deception", list=True)
    assert result["tokens_by_host"] == {}


# ---- canary receiver: alert on marker match ---------------------------------
def test_canary_receiver_alerts_on_hit(tmp_path):
    """Feeding a log line with a deployed marker produces exactly one alert."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "infra", "canary-receiver"))
    import receiver as rcv
    tokens = [decmod.generate_token("file", "trap1"), decmod.generate_token("creds", "trap2")]
    log_file = str(tmp_path / "alerts.jsonl")
    alerts = rcv._Alerts(tokens, log_file)
    result = alerts.check(f"GET /{tokens[0]['marker']} HTTP/1.1", "192.168.1.99")
    assert result is not None
    assert result["token_id"] == tokens[0]["id"]
    assert result["source_ip"] == "192.168.1.99"
    assert len(alerts.hits) == 1
    miss = alerts.check("GET /favicon.ico HTTP/1.1", "192.168.1.99")
    assert miss is None
    assert len(alerts.hits) == 1
    alerts.close()
    import json
    with open(log_file) as f:
        lines = f.readlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["token_id"] == tokens[0]["id"]


def test_canary_receiver_load_tokens(tmp_path):
    """load_tokens handles both list and dict (per-host) formats."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "infra", "canary-receiver"))
    import json

    import receiver as rcv
    t1 = decmod.generate_token("file", "a")
    t2 = decmod.generate_token("creds", "b")
    list_file = tmp_path / "list.json"
    list_file.write_text(json.dumps([t1, t2]))
    assert len(rcv.load_tokens(str(list_file))) == 2
    dict_file = tmp_path / "dict.json"
    dict_file.write_text(json.dumps({"10.0.0.5": [t1], "10.0.0.6": [t2]}))
    assert len(rcv.load_tokens(str(dict_file))) == 2


# ---- monitor: pure diff detects beacon/persistence drift -------------------
def test_monitor_snapshot_and_diff_detects_new_listener():
    base = monmod.snapshot_from({"listeners": "0.0.0.0:22", "preload": ""})
    new = monmod.snapshot_from({"listeners": "0.0.0.0:22\n0.0.0.0:4444", "preload": ""})
    alerts = monmod.diff(base, new)
    lp = next(a for a in alerts if a["probe"] == "listeners")
    assert "0.0.0.0:4444" in lp["added"]


def test_monitor_check_baselines_then_alerts(ctx):
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.10", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mon = mgr.load("monitor")
    outs = {"listeners": "0.0.0.0:22", "established": "", "authkeys": "keyA",
            "cron": "", "preload": "", "modules": "e1000"}
    assert mon.check("10.0.0.10", lambda c: outs[_probe_key(c)]) == []   # first = baseline
    outs["preload"] = "/tmp/evil.so"                                      # attacker persists
    alerts = mon.check("10.0.0.10", lambda c: outs[_probe_key(c)])
    assert any(a["probe"] == "preload" and a["severity"] == "critical" for a in alerts)


def test_monitor_persists_baselines(ctx):
    """Baselines saved to disk survive a reload."""
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.10", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mon = mgr.load("monitor")
    outs = {"listeners": "0.0.0.0:22", "established": "", "authkeys": "keyA",
            "cron": "", "preload": "", "modules": "e1000"}
    mon.check("10.0.0.10", lambda c: outs[_probe_key(c)])
    import json
    path = mon._baselines_path()
    assert os.path.exists(path)
    with open(path) as f:
        saved = json.load(f)
    assert "10.0.0.10" in saved
    mgr.unload("monitor")
    mon2 = mgr.load("monitor")
    assert "10.0.0.10" in mon2._baselines
    outs["preload"] = "/tmp/evil.so"
    alerts = mon2.check("10.0.0.10", lambda c: outs[_probe_key(c)])
    assert any(a["probe"] == "preload" for a in alerts)


def test_monitor_critical_auto_triage(ctx):
    """A critical alert triggers auto-triage when config-gated on."""
    ctx.config._cp.read_dict({"monitor": {"auto_triage": "true"}})
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.10", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mon = mgr.load("monitor")
    outs = {"listeners": "0.0.0.0:22", "established": "", "authkeys": "keyA",
            "cron": "", "preload": "", "modules": "e1000"}
    mon.check("10.0.0.10", lambda c: outs[_probe_key(c)])
    triage_calls = []

    class _FakeMgr:
        def run(self, name, **kw):
            triage_calls.append((name, kw))
            return {"ok": True}

    outs["preload"] = "/tmp/evil.so"
    alerts = mon.check("10.0.0.10", lambda c: outs[_probe_key(c)], manager=_FakeMgr())
    assert any(a["severity"] == "critical" for a in alerts)
    assert len(triage_calls) == 1
    assert triage_calls[0][0] == "triage"
    assert triage_calls[0][1]["target"] == "10.0.0.10"
    assert triage_calls[0][1]["quick"] is True


def test_monitor_no_auto_triage_when_disabled(ctx):
    """Auto-triage does NOT fire when config says false (default)."""
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.10", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mon = mgr.load("monitor")
    outs = {"listeners": "0.0.0.0:22", "established": "", "authkeys": "keyA",
            "cron": "", "preload": "", "modules": "e1000"}
    mon.check("10.0.0.10", lambda c: outs[_probe_key(c)])
    triage_calls = []

    class _FakeMgr:
        def run(self, name, **kw):
            triage_calls.append((name, kw))

    outs["preload"] = "/tmp/evil.so"
    mon.check("10.0.0.10", lambda c: outs[_probe_key(c)], manager=_FakeMgr())
    assert len(triage_calls) == 0


def test_monitor_alerts_in_recent(ctx):
    """recent_alerts accumulates across checks."""
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.10", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mon = mgr.load("monitor")
    outs = {"listeners": "0.0.0.0:22", "established": "", "authkeys": "keyA",
            "cron": "", "preload": "", "modules": "e1000"}
    mon.check("10.0.0.10", lambda c: outs[_probe_key(c)])
    outs["preload"] = "/tmp/evil.so"
    mon.check("10.0.0.10", lambda c: outs[_probe_key(c)])
    assert len(mon.recent_alerts) >= 1
    assert any(a["host"] == "10.0.0.10" for a in mon.recent_alerts)


def _probe_key(cmd):
    for k, c in monmod.PROBES.items():
        if c == cmd:
            return k
    raise KeyError(cmd)


# ---- playbook runner -------------------------------------------------------
def test_playbook_list_and_run(ctx, monkeypatch):
    mgr = CartridgeManager(ctx); mgr.discover()
    names = [n for n, _ in pbmod.list_playbooks()]
    assert "first_contact" in names and "pregame" in names
    calls = []
    monkeypatch.setattr(mgr, "run", lambda name, **kw: calls.append((name, kw)) or {"ok": True})
    # first_contact runs triage+linuxharden+deception per target
    pbmod.run_playbook(mgr, "first_contact", targets=["10.0.0.5"], log=ctx.log)
    ran = [c[0] for c in calls]
    assert ran == ["triage", "linuxharden", "deception"]
    assert all(c[1]["target"] == "10.0.0.5" for c in calls)


def test_playbook_unknown_raises(ctx):
    mgr = CartridgeManager(ctx); mgr.discover()
    try:
        pbmod.run_playbook(mgr, "nope")
    except KeyError:
        return
    raise AssertionError("unknown playbook should raise")
