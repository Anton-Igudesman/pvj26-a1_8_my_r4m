import logging

import pytest

from kuangmark11.cartridge import Context
from kuangmark11.config import Config
from kuangmark11.entities import Operation


@pytest.fixture
def log():
    lg = logging.getLogger("km11-test")
    lg.addHandler(logging.NullHandler())
    return lg


@pytest.fixture
def cfg(tmp_path):
    p = tmp_path / "kuangmark11.conf"
    c = Config.load(str(p))
    return c


@pytest.fixture
def operation():
    op = Operation(name="PvJ-test", team="blue")
    op.ensure_network("10.0.0.0/24")
    return op


@pytest.fixture
def ctx(cfg, operation, log, tmp_path):
    return Context(config=cfg, operation=operation, log=log,
                   state_path=str(tmp_path / "state.json"))
