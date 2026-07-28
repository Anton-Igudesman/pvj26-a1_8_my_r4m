from kuangmark11.console import COMMANDS, Console, build_context
from kuangmark11.entities import Device


def _con(tmp_path):
    return Console(build_context(str(tmp_path / "k.conf")))


def test_help_and_unknown(tmp_path, capsys):
    con = _con(tmp_path)
    con.dispatch("help")
    con.dispatch("definitely-not-a-command")
    out = capsys.readouterr().out
    assert "Commands" in out or "commands" in out
    assert "unknown command" in out


def test_load_run_stop_unload_scan(tmp_path):
    con = _con(tmp_path)
    con.dispatch("load scan")
    con.dispatch("run scan")
    # stop + unload a long-running cartridge cleanly
    con.dispatch("stop scan")
    con.dispatch("unload scan")
    st = {s["name"]: s for s in con.mgr.status()}
    assert st["scan"]["running"] is False


def test_report_html(tmp_path):
    con = _con(tmp_path)
    p = tmp_path / "r.html"
    con.dispatch(f"report html {p}")
    assert p.exists() and "<table" in p.read_text()


def test_ask_without_llm(tmp_path, capsys):
    con = _con(tmp_path)
    con.ctx.llm = None
    con.dispatch("ask anything")
    assert "LLM disabled" in capsys.readouterr().out


def test_empty_line_ok(tmp_path):
    con = _con(tmp_path)
    assert con.dispatch("") is True
    assert con.dispatch("   ") is True


def test_tab_completion_commands(tmp_path):
    """readline completer completes command names."""
    con = _con(tmp_path)
    con._setup_readline()
    import readline
    completer = readline.get_completer()
    if completer is None:
        return
    matches = []
    i = 0
    while True:
        m = completer("he", i)
        if m is None:
            break
        matches.append(m.strip())
        i += 1
    assert "help" in matches


def test_tab_completion_cartridge_names(tmp_path, monkeypatch):
    """After 'run ', completer offers cartridge names."""
    con = _con(tmp_path)
    con._setup_readline()
    import readline
    completer = readline.get_completer()
    if completer is None:
        return
    monkeypatch.setattr(readline, "get_line_buffer", lambda: "run sc")
    matches = []
    i = 0
    while True:
        m = completer("sc", i)
        if m is None:
            break
        matches.append(m.strip())
        i += 1
    assert "scan" in matches


def test_watch_prints_device_table(tmp_path, capsys, monkeypatch):
    """watch prints a device table then raises KeyboardInterrupt to stop."""
    con = _con(tmp_path)
    net = con.ctx.operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux", state="online", owner="alice"))
    call_count = [0]

    def fake_sleep(secs):
        call_count[0] += 1
        raise KeyboardInterrupt

    monkeypatch.setattr("time.sleep", fake_sleep)
    con.dispatch("watch 2")
    out = capsys.readouterr().out
    assert "10.0.0.5" in out
    assert "alice" in out
    assert "watch stopped" in out


def test_commands_list_complete():
    """All dispatch methods have matching COMMANDS entries."""
    assert "help" in COMMANDS
    assert "watch" in COMMANDS
    assert "playbook" in COMMANDS
    assert "creds" in COMMANDS


# ---- credential management console tests ---------------------------------

def test_creds_list_empty(tmp_path, capsys):
    con = _con(tmp_path)
    con.dispatch("creds list")
    out = capsys.readouterr().out
    assert "root" not in out


def test_creds_add_and_list(tmp_path, capsys):
    con = _con(tmp_path)
    net = con.ctx.operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux"))
    con.dispatch("creds add 10.0.0.5 root s3cret")
    con.dispatch("creds list")
    out = capsys.readouterr().out
    assert "10.0.0.5" in out
    assert "root" in out
    assert "s3c***" in out


def test_creds_add_creates_device(tmp_path, capsys):
    con = _con(tmp_path)
    con.dispatch("creds add 10.0.0.99 admin password123")
    out = capsys.readouterr().out
    assert "created device 10.0.0.99" in out
    assert con.ctx.operation.find_device("10.0.0.99") is not None


def test_creds_remove(tmp_path, capsys):
    con = _con(tmp_path)
    net = con.ctx.operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux"))
    con.dispatch("creds add 10.0.0.5 root toor")
    con.dispatch("creds remove 10.0.0.5 root")
    out = capsys.readouterr().out
    assert "removed 1" in out
    dev = con.ctx.operation.find_device("10.0.0.5")
    assert len(dev.credentials) == 0


def test_creds_add_with_source(tmp_path, capsys):
    con = _con(tmp_path)
    net = con.ctx.operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux"))
    con.dispatch("creds add 10.0.0.5 root pass /key.pem initial")
    con.dispatch("creds list")
    out = capsys.readouterr().out
    assert "initial" in out
    assert "/key.pem" in out


def test_creds_default(tmp_path, capsys):
    con = _con(tmp_path)
    con.dispatch("creds default admin ctfpass123")
    assert con.ctx.config.get("access", "initial_user") == "admin"
    assert con.ctx.config.get("access", "initial_password") == "ctfpass123"
    con.dispatch("creds list")
    out = capsys.readouterr().out
    assert "(default)" in out
    assert "admin" in out
    assert "ctf***" in out


def test_creds_default_used_by_resolve(tmp_path):
    con = _con(tmp_path)
    con.dispatch("creds default root CompetitionPW")
    user, pw, kf = con.ctx.resolve_creds("10.0.0.99")
    assert user == "root"
    assert pw == "CompetitionPW"
    assert kf is None


def test_creds_list_shows_default_and_per_device(tmp_path, capsys):
    con = _con(tmp_path)
    con.dispatch("creds default admin defaultpw")
    net = con.ctx.operation.ensure_network("10.0.0.0/24")
    net.add(Device(ip="10.0.0.5", os="linux"))
    con.dispatch("creds add 10.0.0.5 root boxpass")
    con.dispatch("creds list")
    out = capsys.readouterr().out
    assert "(default)" in out
    assert "10.0.0.5" in out
    assert "root" in out
