"""
kuangmark11.cartridge - the module system.

A "cartridge" is a loadable unit of capability (stagectf, scan, linuxharden...).
Lifecycle, mirroring the Wintermute load/unload backend:

    discover -> load -> run/start -> stop -> unload

Long-running cartridges (like scan) run on a background thread and expose
start()/stop(); one-shot cartridges (like linuxharden) implement run() and return.
The CartridgeManager owns the registry and the shared Context.
"""
from __future__ import annotations

import abc
import importlib
import pkgutil
import threading
from dataclasses import dataclass, field
from typing import Any


class CartridgeError(RuntimeError):
    pass


@dataclass
class Context:
    """Shared state handed to every cartridge."""
    config: Any
    operation: Any            # entities.Operation
    log: Any
    report: Any = None        # backend.report.Reporter
    llm: Any = None           # backend.llm.LLM (optional)
    rag: Any = None           # backend.rag.RAG (optional)
    state_path: str = "kuangmark11.state.json"
    extras: dict = field(default_factory=dict)

    def resolve_creds(self, host: str, user: str = "root",
                      password: str | None = None,
                      key_file: str | None = None) -> tuple[str, str | None, str | None]:
        """Resolve credentials for a host.

        Priority: explicit → per-device stored → config initial defaults.
        Returns (user, password_or_None, key_file_or_None).
        """
        if password or key_file:
            return user, password, key_file
        dev = self.operation.find_device(host) if self.operation else None
        if dev:
            cred = dev.best_credential(user)
            if cred:
                return cred.username, cred.password or None, cred.key_file or None
        if self.config:
            cfg_user = self.config.get("access", "initial_user") or user
            cfg_pw = self.config.get("access", "initial_password") or None
            cfg_key = self.config.get("access", "initial_key_file") or None
            if cfg_pw or cfg_key:
                return cfg_user, cfg_pw, cfg_key
        return user, None, None


class Cartridge(abc.ABC):
    """Base class. Subclasses set NAME/DESCRIPTION and implement run() and/or
    start()/stop() for long-running behavior."""

    NAME: str = "cartridge"
    DESCRIPTION: str = ""
    LONG_RUNNING: bool = False

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.loaded = False
        self.running = False
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # ---- lifecycle ---------------------------------------------------------
    def load(self) -> None:
        """Cheap setup + readiness checks. Raise CartridgeError if not ready."""
        self.loaded = True

    def unload(self) -> None:
        if self.running:
            self.stop()
        self.loaded = False

    def run(self, **kwargs) -> Any:
        """One-shot cartridges override this."""
        raise CartridgeError(f"{self.NAME} has no one-shot run()")

    # ---- long-running support ---------------------------------------------
    def _loop(self, **kwargs):
        raise CartridgeError(f"{self.NAME} is not long-running")

    def start(self, **kwargs) -> Any:
        if not self.LONG_RUNNING:
            # for one-shot cartridges, start == run and returns its result
            return self.run(**kwargs)
        if self.running:
            raise CartridgeError(f"{self.NAME} already running")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop, kwargs=kwargs, name=f"km11-{self.NAME}", daemon=True)
        self.running = True
        self._thread.start()
        return None

    def stop(self, timeout: float = 10.0) -> None:
        if not self.running:
            return
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)
        self.running = False

    def status(self) -> dict:
        return {"name": self.NAME, "loaded": self.loaded, "running": self.running,
                "long_running": self.LONG_RUNNING}


class CartridgeManager:
    """Discovers, loads, runs, stops and unloads cartridges."""

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self._classes: dict[str, type[Cartridge]] = {}
        self._instances: dict[str, Cartridge] = {}

    def discover(self, package: str = "kuangmark11.cartridges") -> list[str]:
        """Import every module in the cartridges package and register Cartridge
        subclasses by their NAME."""
        pkg = importlib.import_module(package)
        for mod in pkgutil.iter_modules(pkg.__path__):
            m = importlib.import_module(f"{package}.{mod.name}")
            for obj in vars(m).values():
                if (isinstance(obj, type) and issubclass(obj, Cartridge)
                        and obj is not Cartridge):
                    self._classes[obj.NAME] = obj
        return sorted(self._classes)

    def available(self) -> list[str]:
        return sorted(self._classes)

    def load(self, name: str) -> Cartridge:
        if name not in self._classes:
            raise CartridgeError(f"no such cartridge: {name}")
        if name not in self._instances:
            inst = self._classes[name](self.ctx)
            inst.load()
            self._instances[name] = inst
            self.ctx.log.info(f"loaded cartridge '{name}'")
        return self._instances[name]

    def run(self, name: str, **kwargs) -> Any:
        from .entity import _now
        target = kwargs.get("target", "")
        started = _now()
        try:
            result = self.load(name).start(**kwargs)
            status = "ok"
        except Exception:
            status = "error"
            raise
        finally:
            finished = _now()
            from .entities import RunLog
            entry = RunLog(cartridge=name, target=target, started=started,
                           finished=finished, status=status)
            try:
                self.ctx.operation.add(entry)
            except TypeError:
                pass
        return result

    def stop(self, name: str) -> None:
        if name in self._instances:
            self._instances[name].stop()
            self.ctx.log.info(f"stopped cartridge '{name}'")

    def unload(self, name: str) -> None:
        if name in self._instances:
            self._instances[name].unload()
            del self._instances[name]
            self.ctx.log.info(f"unloaded cartridge '{name}'")

    def status(self) -> list[dict]:
        out = []
        for name in self.available():
            if name in self._instances:
                out.append(self._instances[name].status())
            else:
                out.append({"name": name, "loaded": False, "running": False})
        return out
