from kuangmark11.backend.report import Reporter
from kuangmark11.cartridge import CartridgeManager
from kuangmark11.cartridges import scan as scanmod
from kuangmark11.entities import Device, Service


# ---- scan ------------------------------------------------------------------
def test_guess_os():
    assert scanmod.guess_os({3389}) == "windows"
    assert scanmod.guess_os({22}) == "linux"
    assert scanmod.guess_os({12345}) == "unknown"


def test_scan_sweep_adds_device(ctx, monkeypatch):
    # tiny range for speed
    ctx.config._cp.set("network", "ranges", "10.0.0.0/30")
    # 10.0.0.1 is "up" with ssh; others down
    monkeypatch.setattr(scanmod, "ping", lambda ip, timeout=1.0: ip == "10.0.0.1")
    monkeypatch.setattr(scanmod, "tcp_open",
                        lambda ip, port, timeout=0.7: ip == "10.0.0.1" and port == 22)
    mgr = CartridgeManager(ctx); mgr.discover()
    c = mgr.load("scan")
    c._sweep_once()
    dev = ctx.operation.find_device("10.0.0.1")
    assert dev is not None and dev.os == "linux"
    assert dev.service(22) is not None


def test_scan_fires_hook_on_new_host(ctx, monkeypatch):
    ctx.config._cp.set("network", "ranges", "10.0.0.0/31")
    ctx.config._cp.set("hooks", "linux", "linuxharden")
    monkeypatch.setattr(scanmod, "ping", lambda ip, timeout=1.0: ip == "10.0.0.1")
    monkeypatch.setattr(scanmod, "tcp_open",
                        lambda ip, port, timeout=0.7: ip == "10.0.0.1" and port == 22)
    fired = {}
    mgr = CartridgeManager(ctx); mgr.discover()
    ctx.extras["manager"] = mgr
    monkeypatch.setattr(mgr, "run", lambda name, **kw: fired.update({"name": name, **kw}))
    mgr.load("scan")._sweep_once()
    assert fired.get("name") == "linuxharden"
    assert fired.get("target") == "10.0.0.1"


def test_scan_skips_hook_for_hardened(ctx, monkeypatch):
    """Restored hardened devices don't re-trigger the hook."""
    ctx.config._cp.set("network", "ranges", "10.0.0.0/31")
    ctx.config._cp.set("hooks", "linux", "linuxharden")
    net = ctx.operation.ensure_network("10.0.0.0/31")
    dev = Device(ip="10.0.0.1", os="linux", hardened=True)
    net.add(dev)
    monkeypatch.setattr(scanmod, "ping", lambda ip, timeout=1.0: ip == "10.0.0.1")
    monkeypatch.setattr(scanmod, "tcp_open",
                        lambda ip, port, timeout=0.7: ip == "10.0.0.1" and port == 22)
    fired = {}
    mgr = CartridgeManager(ctx); mgr.discover()
    ctx.extras["manager"] = mgr
    monkeypatch.setattr(mgr, "run", lambda name, **kw: fired.update({"name": name, **kw}))
    mgr.load("scan")._sweep_once()
    assert fired == {}


def test_scan_skips_ping_dead_hosts(ctx, monkeypatch):
    """Hosts that don't respond to ping are skipped entirely."""
    ctx.config._cp.set("network", "ranges", "10.0.0.0/30")
    monkeypatch.setattr(scanmod, "ping", lambda ip, timeout=1.0: False)
    tcp_calls = []
    monkeypatch.setattr(scanmod, "tcp_open",
                        lambda ip, port, timeout=0.7: tcp_calls.append(1) or False)
    mgr = CartridgeManager(ctx); mgr.discover()
    mgr.load("scan")._sweep_once()
    assert tcp_calls == [], "should not TCP probe hosts that fail ping"
    assert len(list(ctx.operation.all_devices())) == 0


def test_tcp_open_nc_fallback_on_errno65(monkeypatch):
    """tcp_open calls _nc_probe on errno 65 (macOS EHOSTUNREACH)."""
    monkeypatch.setattr(scanmod, "_nc_probe", lambda ip, port, t: True)

    def raise65(*a, **k):
        err = OSError("No route to host")
        err.errno = 65
        raise err
    monkeypatch.setattr(scanmod.socket, "create_connection", raise65)
    assert scanmod.tcp_open("10.0.0.1", 22) is True


def test_scan_age_out(ctx):
    net = ctx.operation.ensure_network("10.0.0.0/24")
    d = Device(ip="10.0.0.50", state="online", last_seen="1970-01-01T00:00:00+00:00")
    net.add(d)
    mgr = CartridgeManager(ctx); mgr.discover()
    mgr.load("scan")._age_out(ctx.operation, seen_now=set(), offline_after=60)
    assert d.state == "offline"


# ---- report ----------------------------------------------------------------
def test_report_markdown_and_html(operation):
    net = operation.ensure_network("10.0.0.0/24")
    d = Device(ip="10.0.0.5", os="linux", hardened=True)
    net.add(d)
    d.add(Service(port=53, proto="udp", scored=True))
    r = Reporter(operation)
    md = r.markdown()
    assert "10.0.0.5" in md and "scored" in md.lower()
    html = r.html()
    assert "<table" in html and "10.0.0.5" in html
    assert r.summary()["hardened"] == 1


def test_report_run_log_section(operation):
    from kuangmark11.entities import RunLog
    operation.add(RunLog(cartridge="linuxharden", target="10.0.0.5",
                         started="2026-07-24T12:00:00", status="ok"))
    operation.add(RunLog(cartridge="triage", target="10.0.0.5",
                         started="2026-07-24T12:01:00", status="ok"))
    r = Reporter(operation)
    md = r.markdown()
    assert "## Run log" in md
    assert "linuxharden" in md and "triage" in md
    ht = r.html()
    assert "Run log" in ht
    assert "linuxharden" in ht


def test_report_alerts_section(operation):
    net = operation.ensure_network("10.0.0.0/24")
    d = Device(ip="10.0.0.5", os="linux")
    d.tags.append("alert:preload")
    d.tags.append("alert:authkeys")
    net.add(d)
    r = Reporter(operation)
    md = r.markdown()
    assert "## Alerts" in md
    assert "preload" in md and "critical" in md
    assert "authkeys" in md and "high" in md
    ht = r.html()
    assert "Alerts" in ht
    assert "preload" in ht and "critical" in ht


def test_report_evidence_section(operation):
    net = operation.ensure_network("10.0.0.0/24")
    d = Device(ip="10.0.0.5", os="linux")
    d.notes = "triage 20260724T120000Z -> 16 artifacts"
    net.add(d)
    d2 = Device(ip="10.0.0.6", os="linux")
    net.add(d2)
    r = Reporter(operation)
    s = r.summary()
    assert s["triaged"] == 1
    md = r.markdown()
    assert "## Evidence collected" in md
    assert "10.0.0.5" in md and "16 artifacts" in md
    assert "10.0.0.6" not in md.split("Evidence collected")[1]
    ht = r.html()
    assert "Evidence collected" in ht
    assert "10.0.0.5" in ht and "16 artifacts" in ht


def test_report_analyst_ownership_md(operation):
    from kuangmark11.entities import Analyst
    operation.add(Analyst(handle="alice", role="analyst"))
    operation.add(Analyst(handle="bob", role="captain"))
    net = operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux", owner="alice"))
    net.add(Device(ip="10.0.0.6", os="windows", owner="bob"))
    net.add(Device(ip="10.0.0.7", os="linux"))
    r = Reporter(operation)
    md = r.markdown()
    assert "## Analyst ownership" in md
    assert "alice" in md and "10.0.0.5" in md
    assert "bob" in md and "10.0.0.6" in md
    assert "(unassigned)" in md and "10.0.0.7" in md


def test_report_analyst_ownership_html(operation):
    from kuangmark11.entities import Analyst
    operation.add(Analyst(handle="alice", role="analyst"))
    net = operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux", owner="alice"))
    r = Reporter(operation)
    ht = r.html()
    assert "Analyst ownership" in ht
    assert "alice" in ht


def test_report_owner_column_in_device_table(operation):
    net = operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux", owner="alice"))
    r = Reporter(operation)
    md = r.markdown()
    assert "| owner |" in md or "owner" in md.split("## Devices")[1].split("\n")[2]
    ht = r.html()
    assert "<th>owner" in ht


# ---- config ----------------------------------------------------------------
def test_config_defaults_and_write(tmp_path):
    from kuangmark11.config import Config
    p = tmp_path / "k.conf"
    c = Config.load(str(p))
    assert c.get("operation", "event") == "Pros vs Joes"
    assert "6.6.30" in c.list("kernel", "versions")
    assert c.getint("network", "offline_after") == 120
    written = c.write_default(str(p))
    assert (tmp_path / "k.conf").exists()
    c2 = Config.load(written)
    assert c2.exists()
