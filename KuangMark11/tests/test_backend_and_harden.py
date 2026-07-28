import json
import sys
import time
import types

import numpy as np

from kuangmark11.cartridge import CartridgeManager
from kuangmark11.entities import Device, Service


# ---- fake paramiko for linuxharden ----------------------------------------
class _FakeSFTP:
    def __init__(self, rec): self.rec = rec
    def file(self, path, mode):
        self.rec.append(("sftp_write", path))
        class _F:
            def __enter__(s): return s
            def __exit__(s, *a): return False
            def write(s, data): pass
        return _F()
    def put(self, local, remote): self.rec.append(("put", remote))
    def close(self): pass


class _FakeStdout:
    def __init__(self, text=""):
        self._t = text.encode()
        self.channel = types.SimpleNamespace(recv_exit_status=lambda: 0)
    def read(self): return self._t


class _FakeClient:
    def __init__(self, rec): self.rec = rec
    def set_missing_host_key_policy(self, p): pass
    def connect(self, *a, **k): self.rec.append(("connect", k.get("hostname") or a))
    def open_sftp(self): return _FakeSFTP(self.rec)
    def exec_command(self, cmd, timeout=300):
        self.rec.append(("exec", cmd))
        if "id -u" in cmd:
            return None, _FakeStdout("0\n"), _FakeStdout("")
        text = "/opt/ctf/kernel/portable/out/ctf-kernel-6.6.30-ctfhardened.tar.zst\n" \
            if "ctf-kernel-" in cmd else ""
        return None, _FakeStdout(text), _FakeStdout("")
    def close(self): pass


def _install_fake_paramiko(rec, monkeypatch):
    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _FakeClient(rec)
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)


def test_linuxharden_pushes_and_reboots(ctx, tmp_path, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch)
    tb = tmp_path / "ctf-blue-team.tar.gz"; tb.write_bytes(b"x")
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    ctx.config._cp.set("access", "team_pubkey", "ssh-ed25519 AAAA test")
    # a device to mark hardened
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    out = mgr.run("linuxharden", target="10.0.0.7")
    assert out["host"] == "10.0.0.7" and out["kernel_pushed"] is True
    execs = " ".join(c[1] for c in rec if c[0] == "exec")
    # ordering / correctness checks
    assert "authorized_keys" in execs                 # our key installed
    assert "make-baseline.sh save" in execs            # baseline before hardening
    assert "--no-firewall" in execs                    # PvJ: no firewall
    assert "install-kernel.sh" in execs                # kernel pushed
    assert "reboot" in execs                            # rebooted
    assert ctx.operation.find_device("10.0.0.7").hardened is True


def test_linuxharden_requires_target(ctx, tmp_path, monkeypatch):
    _install_fake_paramiko([], monkeypatch)
    tb = tmp_path / "t.tgz"; tb.write_bytes(b"x")
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    mgr = CartridgeManager(ctx); mgr.discover()
    try:
        mgr.run("linuxharden")
    except Exception as e:
        assert "target" in str(e)
        return
    raise AssertionError("should require target")


# ---- flexible fake paramiko for verify/retry tests -------------------------
class _FlexClient:
    """Fake SSH client with per-command response mapping."""
    def __init__(self, rec, responses=None):
        self.rec = rec
        self.responses = responses or {}
    def set_missing_host_key_policy(self, p): pass
    def connect(self, *a, **k): self.rec.append(("connect", k.get("hostname") or a))
    def open_sftp(self): return _FakeSFTP(self.rec)
    def exec_command(self, cmd, timeout=300):
        self.rec.append(("exec", cmd))
        if "id -u" in cmd:
            return None, _FakeStdout("0\n"), _FakeStdout("")
        text = ""
        for pattern, response in self.responses.items():
            if pattern in cmd:
                text = response
                break
        return None, _FakeStdout(text), _FakeStdout("")
    def close(self): pass


def _install_flex_paramiko(rec, monkeypatch, responses=None):
    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _FlexClient(rec, responses)
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)


def test_linuxharden_verify_pass(ctx, monkeypatch):
    rec = []
    _install_flex_paramiko(rec, monkeypatch, {
        "uname -r": "6.6.30-ctfhardened\n",
        "ss -tlnH sport = :53": "LISTEN 0 128 0.0.0.0:53 0.0.0.0:*\n",
    })
    dev = Device(ip="10.0.0.7", os="linux")
    dev.add(Service(port=53, proto="tcp", name="53/tcp", scored=True))
    ctx.operation.ensure_network("10.0.0.0/24").add(dev)
    mgr = CartridgeManager(ctx); mgr.discover()
    cart = mgr.load("linuxharden")
    result = cart.verify(target="10.0.0.7")
    assert result["ssh"] is True
    assert result["kernel"] is True
    assert result["services"]["53/tcp"] is True
    assert result["success"] is True


def test_linuxharden_verify_scored_port_down(ctx, monkeypatch):
    """verify() refuses to report success when a scored service is down."""
    rec = []
    _install_flex_paramiko(rec, monkeypatch, {
        "uname -r": "6.6.30-ctfhardened\n",
        "ss -tlnH sport = :53": "",  # scored port DOWN
    })
    dev = Device(ip="10.0.0.7", os="linux")
    dev.add(Service(port=53, proto="tcp", name="53/tcp", scored=True))
    ctx.operation.ensure_network("10.0.0.0/24").add(dev)
    mgr = CartridgeManager(ctx); mgr.discover()
    cart = mgr.load("linuxharden")
    result = cart.verify(target="10.0.0.7")
    assert result["ssh"] is True
    assert result["kernel"] is True
    assert result["services"]["53/tcp"] is False
    assert result["success"] is False


def test_linuxharden_verify_wrong_kernel(ctx, monkeypatch):
    rec = []
    _install_flex_paramiko(rec, monkeypatch, {
        "uname -r": "5.15.0-generic\n",
    })
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    cart = mgr.load("linuxharden")
    result = cart.verify(target="10.0.0.7")
    assert result["kernel"] is False
    assert result["success"] is False


def test_linuxharden_connect_retry(ctx, monkeypatch):
    rec = []
    attempts = [0]

    class _RetryClient(_FlexClient):
        def connect(self, *a, **k):
            attempts[0] += 1
            if attempts[0] <= 1:
                raise Exception("connection refused")
            super().connect(*a, **k)

    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _RetryClient(rec, {"uname -r": "6.6.30-ctfhardened\n"})
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)
    monkeypatch.setattr(time, "sleep", lambda s: None)

    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    cart = mgr.load("linuxharden")
    result = cart.verify(target="10.0.0.7")
    assert attempts[0] == 2
    assert result["ssh"] is True


def test_linuxharden_records_notes(ctx, tmp_path, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch)
    tb = tmp_path / "ctf-blue-team.tar.gz"; tb.write_bytes(b"x")
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    ctx.config._cp.set("access", "team_pubkey", "ssh-ed25519 AAAA test")
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mgr.run("linuxharden", target="10.0.0.7")
    dev = ctx.operation.find_device("10.0.0.7")
    assert "[harden]" in dev.notes
    assert "key:" in dev.notes
    assert "toolkit:" in dev.notes
    assert "baseline: saved" in dev.notes
    assert "reboot:" in dev.notes


# ---- baseline + scored ports (Phase 10) --------------------------------------

def test_linuxharden_baseline_save_after_hardening(ctx, tmp_path, monkeypatch):
    """make-baseline.sh save runs after hardening in background."""
    rec = []
    _install_fake_paramiko(rec, monkeypatch)
    tb = tmp_path / "ctf-blue-team.tar.gz"; tb.write_bytes(b"x")
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mgr.run("linuxharden", target="10.0.0.7")
    execs = [c[1] for c in rec if c[0] == "exec"]
    baseline_idx = next(i for i, e in enumerate(execs) if "make-baseline.sh save" in e)
    harden_idx = next(i for i, e in enumerate(execs) if "harden.sh" in e)
    assert baseline_idx > harden_idx
    baseline_cmd = execs[baseline_idx]
    assert "nohup" in baseline_cmd


def test_linuxharden_baseline_diff_on_rerun(ctx, tmp_path, monkeypatch):
    """On re-run (baseline already saved), make-baseline.sh diff runs in background."""
    rec = []
    _install_fake_paramiko(rec, monkeypatch)
    tb = tmp_path / "ctf-blue-team.tar.gz"; tb.write_bytes(b"x")
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    dev = Device(ip="10.0.0.7", os="linux",
                 notes="[harden] baseline: saved")
    ctx.operation.ensure_network("10.0.0.0/24").add(dev)
    mgr = CartridgeManager(ctx); mgr.discover()
    mgr.run("linuxharden", target="10.0.0.7")
    execs = [c[1] for c in rec if c[0] == "exec"]
    diff_cmds = [e for e in execs if "make-baseline.sh diff" in e]
    assert len(diff_cmds) == 1
    assert "nohup" in diff_cmds[0]
    assert not any("make-baseline.sh save" in e for e in execs)


def test_linuxharden_scan_output_in_notes(ctx, tmp_path, monkeypatch):
    """backdoor-scan.sh output is preserved in device notes."""
    rec = []

    class _ScanClient(_FakeClient):
        def exec_command(self, cmd, timeout=300):
            self.rec.append(("exec", cmd))
            if "id -u" in cmd:
                return None, _FakeStdout("0\n"), _FakeStdout("")
            if "backdoor-scan.sh" in cmd:
                return None, _FakeStdout("[!] suspicious LD_PRELOAD found"), _FakeStdout("")
            if "ctf-kernel-" in cmd:
                return None, _FakeStdout(
                    "/opt/ctf/kernel/portable/out/ctf-kernel-6.6.30.tar.zst\n"), _FakeStdout("")
            return None, _FakeStdout(""), _FakeStdout("")

    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _ScanClient(rec)
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)

    tb = tmp_path / "ctf-blue-team.tar.gz"; tb.write_bytes(b"x")
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    mgr.run("linuxharden", target="10.0.0.7")
    dev = ctx.operation.find_device("10.0.0.7")
    assert "suspicious LD_PRELOAD" in dev.notes


def test_linuxharden_verify_global_scored_ports(ctx, monkeypatch):
    """verify() checks global scored_ports for devices with no discovered services."""
    rec = []
    _install_flex_paramiko(rec, monkeypatch, {
        "uname -r": "6.6.30-ctfhardened\n",
        "ss -tlnH sport = :53": "LISTEN 0 128 0.0.0.0:53 0.0.0.0:*\n",
        "ss -tlnH sport = :80": "LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\n",
    })
    ctx.config._cp.set("network", "scored_ports", "53,80")
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))
    mgr = CartridgeManager(ctx); mgr.discover()
    cart = mgr.load("linuxharden")
    result = cart.verify(target="10.0.0.7")
    assert result["services"]["53/tcp"] is True
    assert result["services"]["80/tcp"] is True
    assert result["success"] is True


def test_linuxharden_verify_global_ports_skip_already_checked(ctx, monkeypatch):
    """Global scored ports are not re-checked if already covered by device services."""
    rec = []
    _install_flex_paramiko(rec, monkeypatch, {
        "uname -r": "6.6.30-ctfhardened\n",
        "ss -tlnH sport = :53": "LISTEN 0 128 0.0.0.0:53 0.0.0.0:*\n",
    })
    ctx.config._cp.set("network", "scored_ports", "53")
    dev = Device(ip="10.0.0.7", os="linux")
    dev.add(Service(port=53, proto="tcp", name="53/tcp", scored=True))
    ctx.operation.ensure_network("10.0.0.0/24").add(dev)
    mgr = CartridgeManager(ctx); mgr.discover()
    cart = mgr.load("linuxharden")
    cart.verify(target="10.0.0.7")
    ss_execs = [c[1] for c in rec if c[0] == "exec" and "sport = :53" in c[1]]
    assert len(ss_execs) == 1


def test_config_has_scored_ports():
    from kuangmark11.config import Config
    c = Config.load("/nonexistent/path.conf")
    assert c.get("network", "scored_ports") == "53,80,443,25"
    assert c.list("network", "scored_ports") == ["53", "80", "443", "25"]


# ---- RAG -------------------------------------------------------------------
def _make_index(dirpath, kb, texts):
    base = dirpath / "index" / kb
    base.mkdir(parents=True)
    vecs = np.eye(4, dtype="float32")[: len(texts)]
    np.savez_compressed(base / "index.npz", vectors=vecs)
    json.dump([{"source": f"{kb}.txt", "chunk": i, "text": t} for i, t in enumerate(texts)],
              open(base / "chunks.json", "w"))
    json.dump({"embed_model": "x", "dim": 4, "count": len(texts)},
              open(base / "meta.json", "w"))


def test_rag_soft_disabled(tmp_path):
    from kuangmark11.backend.rag import RAG
    r = RAG(index_dir=str(tmp_path / "nope"))
    assert r.enabled() is False
    assert r.retrieve("q") == ""            # soft: empty, never raises


def test_rag_retrieve(tmp_path, monkeypatch):
    from kuangmark11.backend.rag import RAG
    _make_index(tmp_path, "dns", ["bind allow-transfer none", "unbound hide-version"])
    r = RAG(index_dir=str(tmp_path / "index"))
    assert r.enabled() is True
    monkeypatch.setattr(r, "_embed", lambda t: np.array([1, 0, 0, 0], dtype="float32"))
    ctx = r.retrieve("axfr", kb="dns", k=1)
    assert "allow-transfer" in ctx


# ---- LLM -------------------------------------------------------------------
def test_llm_available_and_chat(monkeypatch):
    from kuangmark11.backend import llm as llmmod

    class _Resp:
        status = 200
        def __init__(self, payload=b""): self._p = payload
        def read(self): return self._p
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout=0):
        url = req.full_url if hasattr(req, "full_url") else req
        if url.endswith("/api/tags"):
            return _Resp()
        return _Resp(json.dumps({"message": {"content": "hi"}}).encode())

    monkeypatch.setattr(llmmod.urllib.request, "urlopen", fake_urlopen)
    L = llmmod.LLM()
    assert L.available() is True
    assert L.chat("hello", context="ctx") == "hi"


def test_llm_unavailable(monkeypatch):
    from kuangmark11.backend import llm as llmmod

    def boom(*a, **k):
        raise llmmod.urllib.error.URLError("down")

    monkeypatch.setattr(llmmod.urllib.request, "urlopen", boom)
    L = llmmod.LLM()
    assert L.available() is False
    assert "unavailable" in L.chat("x")


# ---- modsign cartridge -------------------------------------------------------

def _setup_modsign_toolkit(tmp_path):
    """Create the directory structure modsign expects."""
    ms_dir = tmp_path / "vendor" / "ctf-blue-team" / "kernel" / "module-signing"
    ms_dir.mkdir(parents=True)
    (ms_dir / "enforce-signing.sh").write_text("#!/bin/sh\necho ok")
    (ms_dir / "ctf_signing_key.pem").write_text("fake-key-data")
    return str(tmp_path / "vendor" / "ctf-blue-team")


def test_modsign_sign_all(ctx, tmp_path, monkeypatch):
    """modsign.sign_all uploads assets and runs enforce-signing.sh sign-all."""
    rec = []
    _install_flex_paramiko(rec, monkeypatch)
    toolkit_dir = _setup_modsign_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "toolkit_dir", toolkit_dir)
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))

    from kuangmark11.cartridges.modsign import ModSign
    from kuangmark11.ssh import connect
    ms = ModSign(ctx)
    ms.load()
    session = connect("10.0.0.7", "root")
    rc, _out, _err = ms.sign_all(session, "10.0.0.7")
    session.close()

    assert rc == 0
    execs = [c[1] for c in rec if c[0] == "exec"]
    assert any("enforce-signing.sh sign-all" in e for e in execs)
    uploads = [c[1] for c in rec if c[0] == "put"]
    assert any("enforce-signing.sh" in u for u in uploads)
    assert any("ctf_signing_key.pem" in u for u in uploads)
    dev = ctx.operation.find_device("10.0.0.7")
    assert "[modsign] sign-all:" in dev.notes


def test_modsign_enforce(ctx, tmp_path, monkeypatch):
    rec = []
    _install_flex_paramiko(rec, monkeypatch)
    toolkit_dir = _setup_modsign_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "toolkit_dir", toolkit_dir)
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))

    from kuangmark11.cartridges.modsign import ModSign
    from kuangmark11.ssh import connect
    ms = ModSign(ctx)
    ms.load()
    session = connect("10.0.0.7", "root")
    ms._upload_assets(session, "10.0.0.7")
    rc, _out, _err = ms.enforce(session, "10.0.0.7")
    session.close()

    assert rc == 0
    execs = [c[1] for c in rec if c[0] == "exec"]
    assert any("enforce-signing.sh enforce" in e for e in execs)


def test_modsign_mok(ctx, tmp_path, monkeypatch):
    rec = []
    _install_flex_paramiko(rec, monkeypatch)
    toolkit_dir = _setup_modsign_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "toolkit_dir", toolkit_dir)
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))

    from kuangmark11.cartridges.modsign import ModSign
    from kuangmark11.ssh import connect
    ms = ModSign(ctx)
    ms.load()
    session = connect("10.0.0.7", "root")
    ms._upload_assets(session, "10.0.0.7")
    rc, _out, _err = ms.mok(session, "10.0.0.7")
    session.close()

    assert rc == 0
    execs = [c[1] for c in rec if c[0] == "exec"]
    assert any("enforce-signing.sh mok" in e for e in execs)


def test_modsign_run_full_mode(ctx, tmp_path, monkeypatch):
    """run(mode='full') calls both sign_all and enforce."""
    rec = []
    _install_flex_paramiko(rec, monkeypatch)
    toolkit_dir = _setup_modsign_toolkit(tmp_path)
    ctx.config._cp.set("kernel", "toolkit_dir", toolkit_dir)
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))

    from kuangmark11.cartridges.modsign import ModSign
    ms = ModSign(ctx)
    ms.load()
    result = ms.run(target="10.0.0.7", mode="full")

    assert result["sign_all"] is True
    assert result["enforce"] is True
    execs = [c[1] for c in rec if c[0] == "exec"]
    assert any("sign-all" in e for e in execs)
    assert any("enforce" in e for e in execs)


def test_modsign_requires_target(ctx, tmp_path, monkeypatch):
    _install_flex_paramiko([], monkeypatch)
    from kuangmark11.cartridges.modsign import ModSign
    ms = ModSign(ctx)
    ms.load()
    try:
        ms.run()
    except Exception as e:
        assert "target" in str(e)
        return
    raise AssertionError("should require target")


def test_modsign_missing_script(ctx, tmp_path, monkeypatch):
    _install_flex_paramiko([], monkeypatch)
    ctx.config._cp.set("kernel", "toolkit_dir", str(tmp_path / "empty"))
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))

    from kuangmark11.cartridges.modsign import ModSign
    from kuangmark11.ssh import connect
    ms = ModSign(ctx)
    ms.load()
    session = connect("10.0.0.7", "root")
    try:
        ms._upload_assets(session, "10.0.0.7")
    except Exception as e:
        assert "not found" in str(e)
        return
    finally:
        session.close()
    raise AssertionError("should raise for missing script")


def test_modsign_discovered(ctx):
    """modsign is auto-discovered by CartridgeManager."""
    mgr = CartridgeManager(ctx)
    mgr.discover()
    assert "modsign" in mgr.available()


# ---- ssh nc proxy fallback --------------------------------------------------

def test_ssh_nc_proxy_on_errno65(monkeypatch):
    """When paramiko.connect raises errno 65, falls back to nc ProxyCommand."""
    rec = []
    proxy_calls = []

    class _Errno65Client(_FakeClient):
        def connect(self, *a, **k):
            if "sock" not in k:
                err = OSError("No route to host")
                err.errno = 65
                raise err
            rec.append(("connect-proxy", k.get("hostname")))

    class _FakeProxy:
        def __init__(self, cmd):
            proxy_calls.append(cmd)

    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _Errno65Client(rec)
    fake.AutoAddPolicy = lambda: object()
    fake.ProxyCommand = _FakeProxy
    monkeypatch.setitem(sys.modules, "paramiko", fake)

    from kuangmark11.ssh import connect
    session = connect("10.0.0.7", "root")
    session.close()

    assert len(proxy_calls) == 1
    assert "nc" in proxy_calls[0]
    assert "10.0.0.7" in proxy_calls[0]
    assert any(c[0] == "connect-proxy" for c in rec)


def test_ssh_nc_proxy_NoValidConnectionsError(monkeypatch):
    """Handles paramiko NoValidConnectionsError wrapping errno 65."""
    rec = []
    proxy_calls = []

    inner = OSError("No route to host")
    inner.errno = 65

    class _NVCError(Exception):
        def __init__(self):
            self.errors = {("10.0.0.7", 22): inner}

    class _NVCClient(_FakeClient):
        def connect(self, *a, **k):
            if "sock" not in k:
                raise _NVCError()
            rec.append(("connect-proxy", k.get("hostname")))

    class _FakeProxy:
        def __init__(self, cmd):
            proxy_calls.append(cmd)

    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _NVCClient(rec)
    fake.AutoAddPolicy = lambda: object()
    fake.ProxyCommand = _FakeProxy
    monkeypatch.setitem(sys.modules, "paramiko", fake)

    from kuangmark11.ssh import connect
    session = connect("10.0.0.7", "root")
    session.close()

    assert len(proxy_calls) == 1


def test_ssh_no_proxy_on_other_errors(monkeypatch):
    """Non-EHOSTUNREACH errors propagate without nc fallback."""
    class _RefuseClient(_FakeClient):
        def connect(self, *a, **k):
            err = OSError("Connection refused")
            err.errno = 111
            raise err

    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _RefuseClient([])
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)

    from kuangmark11.ssh import connect
    try:
        connect("10.0.0.7", "root")
    except OSError as e:
        assert e.errno == 111
        return
    raise AssertionError("should raise OSError")


# ---- linuxharden modsign fallback -------------------------------------------

class _NoKernelClient(_FlexClient):
    """Fake SSH that returns empty for kernel tarball listing."""
    def exec_command(self, cmd, timeout=300):
        self.rec.append(("exec", cmd))
        if "id -u" in cmd:
            return None, _FakeStdout("0\n"), _FakeStdout("")
        if "ctf-kernel-" in cmd:
            return None, _FakeStdout(""), _FakeStdout("")
        return None, _FakeStdout(""), _FakeStdout("")


def test_linuxharden_modsign_fallback(ctx, tmp_path, monkeypatch):
    """When no kernel tarball exists, linuxharden falls back to modsign."""
    rec = []
    toolkit_dir = _setup_modsign_toolkit(tmp_path)

    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _NoKernelClient(rec)
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)

    tb = tmp_path / "ctf-blue-team.tar.gz"
    tb.write_bytes(b"x")
    ctx.config._cp.set("kernel", "toolkit_tarball", str(tb))
    ctx.config._cp.set("kernel", "toolkit_dir", toolkit_dir)
    ctx.config._cp.set("access", "team_pubkey", "ssh-ed25519 AAAA test")
    ctx.operation.ensure_network("10.0.0.0/24").add(Device(ip="10.0.0.7", os="linux"))

    mgr = CartridgeManager(ctx)
    mgr.discover()
    result = mgr.run("linuxharden", target="10.0.0.7")

    assert result["kernel_pushed"] is False
    execs = [c[1] for c in rec if c[0] == "exec"]
    assert any("enforce-signing.sh sign-all" in e for e in execs)
    assert any("enforce-signing.sh enforce" in e for e in execs)
    dev = ctx.operation.find_device("10.0.0.7")
    assert "modsign-fallback" in dev.notes
