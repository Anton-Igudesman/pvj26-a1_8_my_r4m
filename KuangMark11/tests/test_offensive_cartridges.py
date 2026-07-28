"""Tests for offensive cartridges: exploit, beacon, flagharvest, credattack."""
import json
import shutil
import subprocess
import sys
import types
import urllib.error
import urllib.request

from kuangmark11.cartridge import CartridgeManager
from kuangmark11.cartridges.beacon import Beacon
from kuangmark11.cartridges.credattack import CredAttack, parse_hydra
from kuangmark11.cartridges.exploit import Exploit
from kuangmark11.cartridges.flagharvest import FlagHarvest
from kuangmark11.entities import Device

# ---- fake SSH (reused from test_backend_and_harden) --------------------------

class _FakeSFTP:
    def __init__(self, rec):
        self.rec = rec

    def file(self, path, mode):
        self.rec.append(("sftp_write", path))
        class _F:
            def __enter__(s): return s
            def __exit__(s, *a): return False
            def write(s, data): pass
        return _F()

    def put(self, local, remote):
        self.rec.append(("put", remote))

    def close(self):
        pass


class _FakeStdout:
    def __init__(self, text=""):
        self._t = text.encode()
        self.channel = types.SimpleNamespace(recv_exit_status=lambda: 0)

    def read(self):
        return self._t


class _FakeClient:
    def __init__(self, rec, responses=None):
        self.rec = rec
        self.responses = responses or {}

    def set_missing_host_key_policy(self, p):
        pass

    def connect(self, *a, **k):
        self.rec.append(("connect", k.get("hostname") or a))

    def open_sftp(self):
        return _FakeSFTP(self.rec)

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

    def close(self):
        pass


def _install_fake_paramiko(rec, monkeypatch, responses=None):
    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: _FakeClient(rec, responses)
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)


# ---- discovery test ----------------------------------------------------------

def test_offensive_cartridges_discovered(ctx):
    mgr = CartridgeManager(ctx)
    mgr.discover()
    available = mgr.available()
    assert "exploit" in available
    assert "beacon" in available
    assert "flagharvest" in available
    assert "credattack" in available


# ---- exploit tests -----------------------------------------------------------

def test_exploit_requires_target(ctx):
    cart = Exploit(ctx)
    cart.load()
    try:
        cart.run()
    except Exception as e:
        assert "target" in str(e)
        return
    raise AssertionError("should require target")


def test_exploit_requires_module(ctx):
    cart = Exploit(ctx)
    cart.load()
    try:
        cart.run(target="10.0.0.1")
    except Exception as e:
        assert "module" in str(e)
        return
    raise AssertionError("should require module")


def test_exploit_rpc_call(ctx, monkeypatch):
    """Exploit makes proper RPC calls to msfrpcd."""
    import msgpack

    calls = []

    def fake_urlopen(req, timeout=0):
        data = msgpack.unpackb(req.data, raw=False)
        calls.append(data)
        if data[0] == "auth.login":
            body = msgpack.packb({"token": "test-token"})
        else:
            body = msgpack.packb({"job_id": 1, "uuid": "abc123"})

        class Resp:
            def read(self):
                return body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        return Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    cart = Exploit(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1", module="exploit/unix/ftp/vsftpd_234_backdoor",
                      payload="cmd/unix/interact")
    assert result["host"] == "10.0.0.1"
    assert result["module"] == "exploit/unix/ftp/vsftpd_234_backdoor"
    assert len(calls) == 2  # auth.login + module.execute


def test_exploit_sessions(ctx, monkeypatch):
    import msgpack

    def fake_urlopen(req, timeout=0):
        data = msgpack.unpackb(req.data, raw=False)
        if data[0] == "auth.login":
            body = msgpack.packb({"token": "t"})
        else:
            body = msgpack.packb({"1": {"type": "meterpreter", "info": "root@10.0.0.1"}})

        class Resp:
            def read(self):
                return body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        return Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    cart = Exploit(ctx)
    cart.load()
    sessions = cart.sessions()
    assert "1" in sessions


def test_exploit_unreachable(ctx, monkeypatch):
    def boom(*a, **k):
        raise urllib.error.URLError("refused")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    cart = Exploit(ctx)
    cart.load()
    assert cart.available() is False


# ---- beacon tests ------------------------------------------------------------

def test_beacon_requires_target(ctx, monkeypatch):
    _install_fake_paramiko([], monkeypatch)
    cart = Beacon(ctx)
    cart.load()
    try:
        cart.run()
    except Exception as e:
        assert "target" in str(e)
        return
    raise AssertionError("should require target")


def test_beacon_requires_callback_host(ctx, monkeypatch):
    _install_fake_paramiko([], monkeypatch)
    cart = Beacon(ctx)
    cart.load()
    try:
        cart.run(target="10.0.0.1", type="reverse_shell")
    except Exception as e:
        assert "callback_host" in str(e)
        return
    raise AssertionError("should require callback_host")


def test_beacon_reverse_shell(ctx, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch)
    ctx.config._cp.set("beacon", "callback_host", "10.0.0.100")
    ctx.config._cp.set("beacon", "callback_port", "4444")
    cart = Beacon(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1", type="reverse_shell")
    assert result["deployed"] is True
    assert result["type"] == "reverse_shell"
    execs = [c[1] for c in rec if c[0] == "exec"]
    assert any("beacon.sh" in e for e in execs)
    assert any("crontab" in e for e in execs)
    writes = [c[1] for c in rec if c[0] == "sftp_write"]
    assert any("beacon.sh" in w for w in writes)


def test_beacon_bind_shell(ctx, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch)
    cart = Beacon(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1", type="bind_shell", callback_port="5555")
    assert result["deployed"] is True
    assert result["type"] == "bind_shell"


def test_beacon_unknown_type(ctx, monkeypatch):
    _install_fake_paramiko([], monkeypatch)
    cart = Beacon(ctx)
    cart.load()
    try:
        cart.run(target="10.0.0.1", type="unknown")
    except Exception as e:
        assert "unknown" in str(e)
        return
    raise AssertionError("should reject unknown type")


# ---- flagharvest tests ------------------------------------------------------

def test_flagharvest_requires_target(ctx, monkeypatch):
    _install_fake_paramiko([], monkeypatch)
    cart = FlagHarvest(ctx)
    cart.load()
    try:
        cart.run()
    except Exception as e:
        assert "target" in str(e)
        return
    raise AssertionError("should require target")


def test_flagharvest_finds_flags(ctx, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch, responses={
        "/root/flag.txt": "FLAG{test123}\n",
        "/home/*/flag.txt": "",
        "/opt/flag.txt": "",
        "/var/flag.txt": "FLAG{another}\n",
    })
    cart = FlagHarvest(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1")
    assert result["count"] == 2
    flag_values = [f["flag"] for f in result["flags"]]
    assert "FLAG{test123}" in flag_values
    assert "FLAG{another}" in flag_values
    assert result["submitted"] is False


def test_flagharvest_submits_flags(ctx, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch, responses={
        "/root/flag.txt": "FLAG{submit_me}\n",
    })

    submit_calls = []

    def fake_urlopen(req, timeout=0):
        body = json.loads(req.data.decode())
        submit_calls.append(body)

        class Resp:
            def read(self):
                return b"accepted"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        return Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    ctx.config._cp.set("flags", "submit_url", "http://scorebot:8080/submit")
    cart = FlagHarvest(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1")
    assert result["submitted"] is True
    assert len(submit_calls) == 1
    assert submit_calls[0]["flag"] == "FLAG{submit_me}"


def test_flagharvest_no_flags(ctx, monkeypatch):
    _install_fake_paramiko([], monkeypatch)
    cart = FlagHarvest(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1")
    assert result["count"] == 0
    assert result["submitted"] is False


# ---- credattack tests --------------------------------------------------------

def test_credattack_requires_target_for_hydra(ctx):
    cart = CredAttack(ctx)
    cart.load()
    try:
        cart.run(mode="hydra")
    except Exception as e:
        assert "target" in str(e)
        return
    raise AssertionError("should require target")


def test_credattack_hydra_not_installed(ctx, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: None)
    cart = CredAttack(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1", mode="hydra")
    assert result["available"] is False
    assert "not installed" in result["error"]


def test_credattack_hydra_needs_passlist(ctx, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/hydra" if cmd == "hydra" else None)
    cart = CredAttack(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1", mode="hydra")
    assert "pass_list required" in result["error"]


def test_credattack_hydra_runs(ctx, monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/hydra" if cmd == "hydra" else None)
    passfile = tmp_path / "passwords.txt"
    passfile.write_text("password\n123456\n")

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, "[22][ssh] host: 10.0.0.1 login: root", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    cart = CredAttack(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1", mode="hydra", pass_list=str(passfile))
    assert result["available"] is True
    assert result["returncode"] == 0
    assert "root" in result["output"]


def test_credattack_responder_not_installed(ctx, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: None)
    cart = CredAttack(ctx)
    cart.load()
    result = cart.run(mode="responder")
    assert result["available"] is False


def test_credattack_responder_runs(ctx, monkeypatch):
    monkeypatch.setattr(shutil, "which",
                        lambda cmd: "/usr/bin/responder" if cmd == "responder" else None)

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 120)

    monkeypatch.setattr(subprocess, "run", fake_run)
    cart = CredAttack(ctx)
    cart.load()
    result = cart.run(mode="responder", timeout=1)
    assert result["available"] is True
    assert "completed" in result["output"]


def test_credattack_check_tools(ctx, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda cmd: None)
    cart = CredAttack(ctx)
    cart.load()
    tools = cart.check_tools()
    assert tools["hydra"] is False
    assert tools["responder"] is False


def test_credattack_unknown_mode(ctx):
    cart = CredAttack(ctx)
    cart.load()
    try:
        cart.run(target="10.0.0.1", mode="unknown")
    except Exception as e:
        assert "unknown" in str(e)
        return
    raise AssertionError("should reject unknown mode")


# ---- config defaults ---------------------------------------------------------

def test_config_has_offensive_sections():
    from kuangmark11.config import Config
    c = Config.load("/nonexistent/path.conf")
    assert c.get("exploit", "msf_rpc_host") == "127.0.0.1"
    assert c.get("exploit", "msf_rpc_port") == "55553"
    assert c.get("beacon", "callback_port") == "4444"
    assert c.get("flags", "submit_url") == ""
    assert "/root/flag.txt" in c.get("flags", "search_paths")


# ---- hydra parsing --------------------------------------------------------

def test_parse_hydra_single_cred():
    output = "[22][ssh] host: 10.0.0.5 login: root password: toor"
    parsed = parse_hydra(output)
    assert len(parsed) == 1
    assert parsed[0] == {"port": 22, "service": "ssh", "host": "10.0.0.5",
                         "login": "root", "password": "toor"}


def test_parse_hydra_multiple_creds():
    output = (
        "[22][ssh] host: 10.0.0.5 login: root password: toor\n"
        "[21][ftp] host: 10.0.0.5 login: admin password: admin123\n"
        "some other line\n"
        "[3306][mysql] host: 10.0.0.5 login: root password: \n"
    )
    parsed = parse_hydra(output)
    assert len(parsed) == 3
    assert parsed[1]["service"] == "ftp"
    assert parsed[1]["login"] == "admin"
    assert parsed[2]["password"] == ""


def test_parse_hydra_no_matches():
    output = "Hydra starting... no results found.\n"
    assert parse_hydra(output) == []


# ---- credential storage by credattack -------------------------------------

def test_hydra_stores_creds_on_device(ctx, monkeypatch, tmp_path):
    net = ctx.operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux"))

    monkeypatch.setattr(shutil, "which",
                        lambda cmd: "/usr/bin/hydra" if cmd == "hydra" else None)
    passfile = tmp_path / "passwords.txt"
    passfile.write_text("toor\n")

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(
            cmd, 0, "[22][ssh] host: 10.0.0.5 login: root password: toor", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    cart = CredAttack(ctx)
    cart.load()
    result = cart.run(target="10.0.0.5", mode="hydra", pass_list=str(passfile))
    assert result["cracked"][0]["login"] == "root"
    assert result["stored"] == 1

    dev = ctx.operation.find_device("10.0.0.5")
    assert len(dev.credentials) == 1
    assert dev.credentials[0].username == "root"
    assert dev.credentials[0].password == "toor"
    assert dev.credentials[0].source == "hydra"


# ---- resolve_creds -------------------------------------------------------

def test_resolve_creds_explicit_wins(ctx):
    user, pw, kf = ctx.resolve_creds("10.0.0.5", "admin", "secret", "/my/key")
    assert user == "admin"
    assert pw == "secret"
    assert kf == "/my/key"


def test_resolve_creds_from_device(ctx):
    net = ctx.operation.ensure_network("10.0.0.0/24")
    dev = Device(ip="10.0.0.5", os="linux")
    net.add(dev)
    dev.add_credential("root", password="stored_pw", source="hydra")

    user, pw, kf = ctx.resolve_creds("10.0.0.5")
    assert user == "root"
    assert pw == "stored_pw"
    assert kf is None


def test_resolve_creds_falls_back_to_config_key(ctx):
    ctx.config._cp.set("access", "initial_key_file", "/team/key.pem")
    user, pw, kf = ctx.resolve_creds("10.0.0.99")
    assert user == "root"
    assert pw is None
    assert kf == "/team/key.pem"


def test_resolve_creds_falls_back_to_config_password(ctx):
    ctx.config._cp.set("access", "initial_user", "admin")
    ctx.config._cp.set("access", "initial_password", "ctfpass")
    user, pw, kf = ctx.resolve_creds("10.0.0.99")
    assert user == "admin"
    assert pw == "ctfpass"
    assert kf is None


def test_resolve_creds_device_overrides_config_default(ctx):
    ctx.config._cp.set("access", "initial_user", "admin")
    ctx.config._cp.set("access", "initial_password", "default_pw")
    net = ctx.operation.ensure_network("10.0.0.0/24")
    dev = Device(ip="10.0.0.5", os="linux")
    net.add(dev)
    dev.add_credential("root", password="changed_pw", source="manual")

    user, pw, _kf = ctx.resolve_creds("10.0.0.5")
    assert user == "root"
    assert pw == "changed_pw"


def test_resolve_creds_no_config_no_device(ctx):
    user, pw, kf = ctx.resolve_creds("10.0.0.99")
    assert user == "root"
    assert pw is None
    assert kf is None


def test_resolve_creds_prefers_key_over_password(ctx):
    net = ctx.operation.ensure_network("10.0.0.0/24")
    dev = Device(ip="10.0.0.5", os="linux")
    net.add(dev)
    dev.add_credential("root", password="pw", source="hydra")
    dev.add_credential("root", key_file="/key.pem", source="config")

    _user, _pw, kf = ctx.resolve_creds("10.0.0.5")
    assert kf == "/key.pem"


# ---- offensive cartridges use resolve_creds --------------------------------

def test_beacon_uses_stored_creds(ctx, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch)
    net = ctx.operation.ensure_network("10.0.0.0/24")
    dev = Device(ip="10.0.0.1", os="linux")
    net.add(dev)
    dev.add_credential("root", password="cracked", source="hydra")
    ctx.config._cp.set("beacon", "callback_host", "10.0.0.100")

    cart = Beacon(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1", type="reverse_shell")
    assert result["deployed"] is True
    connect_call = [c for c in rec if c[0] == "connect"]
    assert len(connect_call) >= 1


def test_flagharvest_uses_stored_creds(ctx, monkeypatch):
    rec = []
    _install_fake_paramiko(rec, monkeypatch, responses={
        "/root/flag.txt": "FLAG{gotit}\n",
    })
    net = ctx.operation.ensure_network("10.0.0.0/24")
    dev = Device(ip="10.0.0.1", os="linux")
    net.add(dev)
    dev.add_credential("root", password="cracked", source="hydra")

    cart = FlagHarvest(ctx)
    cart.load()
    result = cart.run(target="10.0.0.1")
    assert result["count"] == 1
