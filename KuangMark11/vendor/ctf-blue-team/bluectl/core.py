"""
bluectl.core - the deterministic heart of the orchestrator.

Scheduler runs each Task on its own interval in its own thread. A Task never
overlaps itself. All state (which tickets/findings we've already handled) is
persisted so a restart doesn't re-onboard the same box. LLM is NOT here — the
control flow is plain code.
"""
from __future__ import annotations
import json, os, re, sys, time, threading, logging, ipaddress
from dataclasses import dataclass, field
from typing import Callable

# ---- logging ---------------------------------------------------------------
def make_logger(logfile="bluectl.log"):
    lg = logging.getLogger("bluectl")
    lg.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(threadName)s %(message)s",
                            "%H:%M:%S")
    sh = logging.StreamHandler(sys.stdout); sh.setFormatter(fmt); lg.addHandler(sh)
    fh = logging.FileHandler(logfile); fh.setFormatter(fmt); lg.addHandler(fh)
    return lg

# ---- persistent "seen" state (dedup) ---------------------------------------
class StateStore:
    def __init__(self, path="bluectl-state.json"):
        self.path = path; self._lock = threading.Lock()
        self.data = {"seen": {}}
        if os.path.exists(path):
            try: self.data = json.load(open(path))
            except Exception: pass

    def seen(self, ns: str, key: str) -> bool:
        return key in self.data["seen"].get(ns, {})

    def mark(self, ns: str, key: str, meta=None):
        with self._lock:
            self.data["seen"].setdefault(ns, {})[key] = {"t": time.time(), "meta": meta}
            tmp = self.path + ".tmp"
            json.dump(self.data, open(tmp, "w")); os.replace(tmp, self.path)

# ---- input validation (ticket text is semi-untrusted) ----------------------
_IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
_USER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9._-]{0,31}")

def valid_host(h: str) -> bool:
    """Accept only a real IP or a strict hostname — never shell metacharacters."""
    if not h or any(c in h for c in " \t;|&$`<>()\\\"'"):
        return False
    try:
        ipaddress.ip_address(h); return True
    except ValueError:
        return bool(re.fullmatch(r"[A-Za-z0-9.-]{1,253}", h))

def find_ip(text: str) -> str | None:
    for m in _IP_RE.finditer(text or ""):
        ip = m.group(1)
        try:
            ipaddress.ip_address(ip); return ip
        except ValueError:
            continue
    return None

def sanitize_user(u: str | None) -> str | None:
    if not u: return None
    m = _USER_RE.match(u.strip())
    return m.group(0) if m else None

# ---- context passed to every task/playbook ---------------------------------
@dataclass
class Context:
    config: object
    log: logging.Logger
    state: StateStore
    notify: Callable[[str], None]
    ssh_factory: Callable = None      # set in run.py -> bluectl.ssh.SSHTarget
    llm: object = None                # optional bluectl.llm.LLM (advisory only)

# ---- scheduler -------------------------------------------------------------
@dataclass
class Task:
    name: str
    interval: float
    fn: Callable            # fn(ctx) -> None
    run_immediately: bool = True

class Scheduler:
    def __init__(self, ctx: Context):
        self.ctx = ctx; self.tasks: list[Task] = []; self._stop = threading.Event()

    def add(self, task: Task): self.tasks.append(task)

    def _loop(self, t: Task):
        if not t.run_immediately:
            self._stop.wait(t.interval)
        while not self._stop.is_set():
            start = time.time()
            try:
                t.fn(self.ctx)
            except Exception as e:
                self.ctx.log.exception(f"[{t.name}] task error: {e}")
            # sleep the remainder of the interval
            self._stop.wait(max(0.0, t.interval - (time.time() - start)))

    def run(self):
        threads = []
        for t in self.tasks:
            th = threading.Thread(target=self._loop, args=(t,), name=t.name, daemon=True)
            th.start(); threads.append(th)
            self.ctx.log.info(f"started task '{t.name}' every {t.interval}s")
        try:
            while any(th.is_alive() for th in threads):
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.ctx.log.info("stopping (Ctrl-C)…"); self._stop.set()
            for th in threads: th.join(timeout=5)
