import time

from kuangmark11.cartridge import Cartridge, CartridgeError, CartridgeManager


class DummyOneShot(Cartridge):
    NAME = "dummy"
    DESCRIPTION = "test one-shot"

    def run(self, **kw):
        self.ctx.extras.setdefault("ran", []).append(kw)
        return {"ok": True, **kw}


class DummyLong(Cartridge):
    NAME = "dummylong"
    LONG_RUNNING = True

    def _loop(self, **kw):
        while not self._stop.is_set():
            self.ctx.extras["ticks"] = self.ctx.extras.get("ticks", 0) + 1
            self._stop.wait(0.01)


def test_manager_register_and_run(ctx):
    mgr = CartridgeManager(ctx)
    mgr._classes["dummy"] = DummyOneShot
    assert "dummy" in mgr.available()
    out = mgr.run("dummy", target="10.0.0.9")
    assert out == {"ok": True, "target": "10.0.0.9"}
    assert ctx.extras["ran"][0]["target"] == "10.0.0.9"


def test_load_unknown_raises(ctx):
    mgr = CartridgeManager(ctx)
    try:
        mgr.load("nope")
    except CartridgeError:
        return
    raise AssertionError("should raise for unknown cartridge")


def test_long_running_start_stop(ctx):
    mgr = CartridgeManager(ctx)
    mgr._classes["dummylong"] = DummyLong
    c = mgr.load("dummylong")
    c.start()
    assert c.running is True
    time.sleep(0.05)
    mgr.stop("dummylong")
    assert c.running is False
    assert ctx.extras.get("ticks", 0) >= 1


def test_unload_stops_and_removes(ctx):
    mgr = CartridgeManager(ctx)
    mgr._classes["dummylong"] = DummyLong
    mgr.run("dummylong")
    mgr.unload("dummylong")
    assert "dummylong" not in mgr._instances


def test_discover_finds_real_cartridges(ctx):
    mgr = CartridgeManager(ctx)
    found = mgr.discover()
    for expected in ("stagectf", "scan", "linuxharden"):
        assert expected in found


def test_status_shape(ctx):
    mgr = CartridgeManager(ctx)
    mgr.discover()
    st = mgr.status()
    assert all("name" in s and "loaded" in s for s in st)


def test_run_records_run_log(ctx):
    mgr = CartridgeManager(ctx)
    mgr._classes["dummy"] = DummyOneShot
    mgr.run("dummy", target="10.0.0.9")
    assert len(ctx.operation.run_log) == 1
    entry = ctx.operation.run_log[0]
    assert entry.cartridge == "dummy"
    assert entry.target == "10.0.0.9"
    assert entry.status == "ok"
