"""Tests for the shared SSH helper with privilege escalation."""
import sys
import time
import types

from kuangmark11.ssh import RemoteSession, _shell_quote, connect, connect_with_retry

# ---- fake paramiko plumbing --------------------------------------------------

class _FakeStdout:
    def __init__(self, text="", rc=0):
        self._t = text.encode()
        self.channel = types.SimpleNamespace(recv_exit_status=lambda: rc)
    def read(self): return self._t


class _FakeStdin:
    def __init__(self):
        self.written = []
        self.channel = types.SimpleNamespace(shutdown_write=lambda: None)
    def write(self, data): self.written.append(data)
    def flush(self): pass


class _BaseFakeClient:
    """Configurable fake SSH client for privilege detection tests."""
    def __init__(self, uid="0", sudo_n_rc=0, sudo_s_rc=0):
        self.uid = uid
        self.sudo_n_rc = sudo_n_rc
        self.sudo_s_rc = sudo_s_rc
        self.commands = []
    def set_missing_host_key_policy(self, p): pass
    def connect(self, *a, **k): pass
    def open_sftp(self): return types.SimpleNamespace(close=lambda: None)
    def exec_command(self, cmd, timeout=300):
        self.commands.append(cmd)
        if "id -u" in cmd:
            return _FakeStdin(), _FakeStdout(f"{self.uid}\n"), _FakeStdout("")
        if "sudo -n true" in cmd:
            return _FakeStdin(), _FakeStdout("", rc=self.sudo_n_rc), _FakeStdout("")
        if "sudo -S" in cmd:
            return _FakeStdin(), _FakeStdout("", rc=self.sudo_s_rc), _FakeStdout("")
        if "sudo sh -c" in cmd:
            return _FakeStdin(), _FakeStdout("sudo-out\n"), _FakeStdout("")
        return _FakeStdin(), _FakeStdout("raw-out\n"), _FakeStdout("")
    def close(self): pass


def _fake_paramiko(monkeypatch, client):
    fake = types.ModuleType("paramiko")
    fake.SSHClient = lambda: client
    fake.AutoAddPolicy = lambda: object()
    monkeypatch.setitem(sys.modules, "paramiko", fake)


# ---- privilege detection tests -----------------------------------------------

def test_detect_root(monkeypatch):
    cli = _BaseFakeClient(uid="0")
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli)
    assert session._is_root is True
    assert session._sudo_ok is False
    assert session.is_elevated is True


def test_detect_passwordless_sudo(monkeypatch):
    cli = _BaseFakeClient(uid="1000", sudo_n_rc=0)
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli)
    assert session._is_root is False
    assert session._sudo_ok is True
    assert session._sudo_needs_pw is False
    assert session.is_elevated is True


def test_detect_sudo_with_password(monkeypatch):
    cli = _BaseFakeClient(uid="1000", sudo_n_rc=1, sudo_s_rc=0)
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli, password="secret")
    assert session._is_root is False
    assert session._sudo_ok is True
    assert session._sudo_needs_pw is True
    assert session.is_elevated is True


def test_detect_no_escalation(monkeypatch):
    cli = _BaseFakeClient(uid="1000", sudo_n_rc=1, sudo_s_rc=1)
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli, password="wrong")
    assert session._is_root is False
    assert session._sudo_ok is False
    assert session.is_elevated is False


def test_no_sudo_check_without_password(monkeypatch):
    """Without a password, sudo -S is never attempted."""
    cli = _BaseFakeClient(uid="1000", sudo_n_rc=1, sudo_s_rc=0)
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli)
    assert session._sudo_ok is False
    assert not any("sudo -S" in c for c in cli.commands)


# ---- command routing tests ---------------------------------------------------

def test_root_runs_raw(monkeypatch):
    cli = _BaseFakeClient(uid="0")
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli)
    rc, out, _err = session.run("whoami")
    assert rc == 0
    assert "raw-out" in out
    assert "whoami" in cli.commands[-1]
    assert "sudo" not in cli.commands[-1]


def test_passwordless_sudo_wraps(monkeypatch):
    cli = _BaseFakeClient(uid="1000", sudo_n_rc=0)
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli)
    _rc, _out, _err = session.run("whoami")
    assert "sudo sh -c" in cli.commands[-1]


def test_password_sudo_wraps(monkeypatch):
    cli = _BaseFakeClient(uid="1000", sudo_n_rc=1, sudo_s_rc=0)
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli, password="secret")
    _rc, _out, _err = session.run("ls /root")
    assert "sudo -S" in cli.commands[-1]


def test_run_text_returns_stdout(monkeypatch):
    cli = _BaseFakeClient(uid="0")
    _fake_paramiko(monkeypatch, cli)
    session = RemoteSession(cli)
    text = session.run_text("uname -r")
    assert "raw-out" in text


# ---- connect + retry tests --------------------------------------------------

def test_connect_returns_session(monkeypatch):
    cli = _BaseFakeClient(uid="0")
    _fake_paramiko(monkeypatch, cli)
    session = connect("10.0.0.1", "root")
    assert session.is_elevated is True
    session.close()


def test_connect_with_retry_retries(monkeypatch):
    attempts = [0]

    class _FailOnceClient(_BaseFakeClient):
        def connect(self, *a, **k):
            attempts[0] += 1
            if attempts[0] <= 1:
                raise Exception("refused")

    _fake_paramiko(monkeypatch, _FailOnceClient(uid="0"))
    monkeypatch.setattr(time, "sleep", lambda s: None)
    session = connect_with_retry("10.0.0.1", "root", retries=3, backoff=1)
    assert attempts[0] == 2
    session.close()


def test_connect_with_retry_exhausted(monkeypatch):
    class _AlwaysFail(_BaseFakeClient):
        def connect(self, *a, **k):
            raise Exception("always fails")

    _fake_paramiko(monkeypatch, _AlwaysFail(uid="0"))
    monkeypatch.setattr(time, "sleep", lambda s: None)
    try:
        connect_with_retry("10.0.0.1", "root", retries=2, backoff=1)
    except Exception as e:
        assert "always fails" in str(e)
        return
    raise AssertionError("should have raised after exhausting retries")


# ---- shell quoting -----------------------------------------------------------

def test_shell_quote_simple():
    assert _shell_quote("hello") == "'hello'"


def test_shell_quote_with_single_quotes():
    assert _shell_quote("it's") == "'it'\"'\"'s'"


def test_shell_quote_empty():
    assert _shell_quote("") == "''"


# ---- context manager ---------------------------------------------------------

def test_session_context_manager(monkeypatch):
    cli = _BaseFakeClient(uid="0")
    _fake_paramiko(monkeypatch, cli)
    with RemoteSession(cli) as session:
        assert session.is_elevated is True
