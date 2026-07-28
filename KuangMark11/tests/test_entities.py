import json
import os

from kuangmark11.entities import (
    Analyst,
    Credential,
    Device,
    Operation,
    RunLog,
    Service,
    Vulnerability,
)
from kuangmark11.entity import Entity, registry
from kuangmark11.state import StateManager


def _sample_op():
    op = Operation(name="PvJ", team="blue")
    op.add(Analyst(handle="joe", domain="linux", role="analyst"))
    net = op.ensure_network("10.0.0.0/24")
    dev = Device(ip="10.0.0.5", os="linux")
    net.add(dev)
    svc = Service(port=53, proto="udp", scored=True, name="dns")
    dev.add(svc)
    svc.add(Vulnerability(name="AXFR open", severity="high", cve="", status="open"))
    return op


def test_registry_has_all_types():
    for name in ("Operation", "Analyst", "Network", "Device", "Service", "Vulnerability"):
        assert name in registry()


def test_dehydrate_hydrate_roundtrip():
    op = _sample_op()
    blob = op.dehydrate()
    # JSON-serializable
    text = json.dumps(blob)
    op2 = Entity.hydrate(json.loads(text))
    assert isinstance(op2, Operation)
    assert op2.to_json() == op.to_json()          # lossless round trip
    # structure preserved
    dev = op2.find_device("10.0.0.5")
    assert dev is not None and dev.os == "linux"
    assert dev.service(53, "udp").scored is True
    assert dev.services[0].vulns[0].severity == "high"


def test_walk_visits_everything():
    op = _sample_op()
    names = [type(e).__name__ for e in op.walk()]
    assert names.count("Device") == 1
    assert "Vulnerability" in names and "Service" in names and "Analyst" in names


def test_add_rejects_wrong_child():
    dev = Device(ip="1.2.3.4")
    try:
        dev.add(Analyst(handle="x"))
    except TypeError:
        return
    raise AssertionError("Device should not accept an Analyst")


def test_ensure_network_idempotent():
    op = Operation()
    a = op.ensure_network("10.0.0.0/24")
    b = op.ensure_network("10.0.0.0/24")
    assert a is b and len(op.networks) == 1


def test_run_log_entity():
    op = _sample_op()
    entry = RunLog(cartridge="linuxharden", target="10.0.0.5",
                   started="2026-07-24T12:00:00", finished="2026-07-24T12:01:00",
                   status="ok")
    op.add(entry)
    assert len(op.run_log) == 1
    blob = op.dehydrate()
    op2 = Entity.hydrate(blob)
    assert len(op2.run_log) == 1
    assert op2.run_log[0].cartridge == "linuxharden"
    assert op2.run_log[0].target == "10.0.0.5"


def test_from_json_classmethod():
    op = _sample_op()
    op2 = Operation.from_json(op.to_json())
    assert op2.find_device("10.0.0.5").ip == "10.0.0.5"


# ---- state manager ---------------------------------------------------------
def test_state_save_and_load(tmp_path):
    op = _sample_op()
    path = str(tmp_path / "state.json")
    sm = StateManager(path, op)
    sm.save()
    assert os.path.exists(path)
    loaded = sm.load()
    assert loaded is not None
    assert loaded.find_device("10.0.0.5").ip == "10.0.0.5"
    assert loaded.find_device("10.0.0.5").service(53, "udp").scored is True


def test_state_load_missing(tmp_path):
    op = Operation(name="empty")
    sm = StateManager(str(tmp_path / "nope.json"), op)
    assert sm.load() is None


def test_state_mark_dirty_and_flush(tmp_path):
    op = _sample_op()
    path = str(tmp_path / "state.json")
    sm = StateManager(path, op)
    sm.mark_dirty()
    sm.flush()
    assert os.path.exists(path)
    loaded = sm.load()
    assert loaded.team == "blue"


# ---- credential entity + device helpers -----------------------------------

def test_credential_entity_fields():
    c = Credential(username="admin", password="secret", source="hydra")
    assert c.username == "admin"
    assert c.password == "secret"
    assert c.source == "hydra"
    assert c.valid is True


def test_credential_registry():
    assert "Credential" in registry()


def test_device_add_credential():
    dev = Device(ip="10.0.0.5", os="linux")
    c = dev.add_credential("root", password="toor", source="hydra")
    assert c.username == "root"
    assert c.password == "toor"
    assert len(dev.credentials) == 1


def test_device_add_credential_deduplicates():
    dev = Device(ip="10.0.0.5", os="linux")
    dev.add_credential("root", password="oldpass", source="hydra")
    dev.add_credential("root", password="newpass", source="hydra")
    assert len(dev.credentials) == 1
    assert dev.credentials[0].password == "newpass"


def test_device_add_credential_different_sources():
    dev = Device(ip="10.0.0.5", os="linux")
    dev.add_credential("root", password="p1", source="hydra")
    dev.add_credential("root", password="p2", source="manual")
    assert len(dev.credentials) == 2


def test_best_credential_prefers_key():
    dev = Device(ip="10.0.0.5", os="linux")
    dev.add_credential("root", password="toor", source="hydra")
    dev.add_credential("root", key_file="/key", source="config")
    best = dev.best_credential("root")
    assert best.key_file == "/key"


def test_best_credential_falls_back_to_password():
    dev = Device(ip="10.0.0.5", os="linux")
    dev.add_credential("root", password="toor", source="hydra")
    best = dev.best_credential("root")
    assert best.password == "toor"


def test_best_credential_none_when_empty():
    dev = Device(ip="10.0.0.5", os="linux")
    assert dev.best_credential("root") is None


def test_best_credential_skips_invalid():
    dev = Device(ip="10.0.0.5", os="linux")
    c = dev.add_credential("root", password="old", source="hydra")
    c.valid = False
    assert dev.best_credential("root") is None


def test_credential_roundtrip():
    op = _sample_op()
    dev = op.find_device("10.0.0.5")
    dev.add_credential("root", password="toor", source="hydra")
    dev.add_credential("admin", key_file="/key.pem", source="manual")
    blob = op.dehydrate()
    op2 = Entity.hydrate(blob)
    dev2 = op2.find_device("10.0.0.5")
    assert len(dev2.credentials) == 2
    names = {c.username for c in dev2.credentials}
    assert names == {"root", "admin"}
    assert dev2.best_credential("root").password == "toor"
    assert dev2.best_credential("admin").key_file == "/key.pem"
