"""
scan - long-running discovery. Sweeps configured CIDRs with ICMP + TCP connect,
adds newly-seen devices/services into the Operation, marks devices offline after
a grace period, and fires a per-OS hook cartridge on first discovery (e.g.
linuxharden for a Linux box).

Pure stdlib (socket + subprocess ping). If `nmap` is present it's used for a
faster/OS-guess sweep; otherwise the built-in sweep runs. Discovery of your own
defended assets — no exploitation.
"""
from __future__ import annotations

import ipaddress
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from ..cartridge import Cartridge
from ..entities import Device, Service

# Small, high-signal default port set (scored services + common mgmt).
DEFAULT_PORTS = [22, 53, 80, 443, 25, 110, 143, 3389, 445, 139, 3306, 5432, 8080]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ping(ip: str, timeout: float = 1.0) -> bool:
    """ICMP echo via the system ping (works unprivileged)."""
    secs = str(int(max(1, timeout)))
    if sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-t", secs, ip]
    else:
        cmd = ["ping", "-c", "1", "-W", secs, ip]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout + 2).returncode == 0
    except Exception:
        return False


def tcp_open(ip: str, port: int, timeout: float = 2.0) -> bool:
    """TCP connect probe. Falls back to nc -z on macOS EHOSTUNREACH (errno 65)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError as e:
        if e.errno in (65, 113):
            return _nc_probe(ip, port, timeout)
        return False


def _nc_probe(ip: str, port: int, timeout: float) -> bool:
    """Fallback via nc -z when Python sockets are blocked (macOS app firewall)."""
    try:
        return subprocess.run(
            ["nc", "-z", "-w", str(int(max(1, timeout))), ip, str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout + 2,
        ).returncode == 0
    except Exception:
        return False


def _tcp_diagnose(ip: str, ports: list[int]) -> dict[int, str]:
    """Return the actual socket error per port — for debugging alive-but-no-ports."""
    results: dict[int, str] = {}
    for p in ports:
        try:
            with socket.create_connection((ip, p), timeout=3.0):
                results[p] = "open"
        except OSError as e:
            results[p] = str(e)
    return results


def guess_os(open_ports: set[int]) -> str:
    if 3389 in open_ports or 445 in open_ports or 139 in open_ports:
        return "windows"
    if 22 in open_ports:
        return "linux"
    return "unknown"


class Scan(Cartridge):
    NAME = "scan"
    DESCRIPTION = "perpetual ICMP/TCP discovery -> Operation; hooks on new hosts"
    LONG_RUNNING = True

    def load(self) -> None:
        self.ports = list(DEFAULT_PORTS)
        alt = self.ctx.config.getint("access", "alt_port", 0)
        if alt and alt not in self.ports:
            self.ports.append(alt)
        self.have_nmap = shutil.which("nmap") is not None
        self.loaded = True

    def _hosts(self) -> list[str]:
        ranges = self.ctx.config.list("network", "ranges")
        hosts: list[str] = []
        for cidr in ranges:
            try:
                hosts += [str(h) for h in ipaddress.ip_network(cidr, strict=False).hosts()]
            except ValueError:
                self.ctx.log.info(f"scan: bad CIDR {cidr}")
        return hosts

    def _sweep_once(self):
        cfg, op = self.ctx.config, self.ctx.operation
        seen_now: set[str] = set()
        all_hosts = self._hosts()
        # parallel ping — turns a 4-min sequential sweep into ~2s
        alive: list[str] = []
        with ThreadPoolExecutor(max_workers=64) as pool:
            futures = {pool.submit(ping, ip): ip for ip in all_hosts}
            for fut in as_completed(futures):
                if self._stop.is_set():
                    return
                if fut.result():
                    alive.append(futures[fut])
        # port scan alive hosts (sequential per host, parallel across hosts)
        def _scan_host(ip):
            return ip, {p for p in self.ports if tcp_open(ip, p)}
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = {pool.submit(_scan_host, ip): ip for ip in alive}
            for fut in as_completed(futures):
                if self._stop.is_set():
                    return
                ip, open_ports = fut.result()
                if not open_ports:
                    errs = _tcp_diagnose(ip, [22, 53, 80])
                    self.ctx.log.info(f"scan: {ip} alive but 0 ports: {errs}")
                seen_now.add(ip)
                self._record(op, ip, open_ports)
        # offline detection
        self._age_out(op, seen_now, cfg.getint("network", "offline_after", 120))

    def _record(self, op, ip, open_ports):
        net = op.ensure_network(self._net_for(ip))
        dev = net.device_by_ip(ip)
        first_seen = dev is None
        if dev is None:
            dev = Device(ip=ip, os=guess_os(open_ports), state="online")
            net.add(dev)
            self.ctx.log.info(f"scan: NEW device {ip} os={dev.os} ports={sorted(open_ports)}")
        dev.state = "online"
        dev.last_seen = _now()
        if dev.os == "unknown":
            dev.os = guess_os(open_ports)
        for p in open_ports:
            if dev.service(p) is None:
                dev.add(Service(port=p, proto="tcp",
                                scored=p in (53, 80, 443, 25), name=f"{p}/tcp"))
        if first_seen:
            self._fire_hook(dev)

    def _age_out(self, op, seen_now, offline_after):
        now = time.time()
        for dev in list(op.all_devices()):
            if dev.ip in seen_now:
                continue
            try:
                last = datetime.fromisoformat(dev.last_seen).timestamp() if dev.last_seen else 0
            except ValueError:
                last = 0
            if dev.state != "offline" and (now - last) > offline_after:
                dev.state = "offline"
                self.ctx.log.info(f"scan: {dev.ip} -> OFFLINE")

    def _net_for(self, ip: str) -> str:
        ranges = self.ctx.config.list("network", "ranges")
        for cidr in ranges:
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False):
                    return cidr
            except ValueError:
                continue
        return ranges[0] if ranges else "0.0.0.0/0"

    def _fire_hook(self, dev):
        """Auto-run the configured cartridge for this OS on first discovery.
        Skips already-hardened devices so restored state doesn't re-trigger."""
        hook = self.ctx.config.get("hooks", dev.os, "")
        if not hook:
            return
        if dev.hardened:
            self.ctx.log.info(f"scan: {dev.ip} already hardened, skipping hook '{hook}'")
            return
        mgr = self.ctx.extras.get("manager")
        if mgr is None:
            self.ctx.log.info(f"scan: would fire hook '{hook}' for {dev.ip} (no manager)")
            return
        self.ctx.log.info(f"scan: firing hook '{hook}' for new {dev.os} box {dev.ip}")
        try:
            mgr.run(hook, target=dev.ip)
        except Exception as e:
            self.ctx.log.warning(f"scan: hook '{hook}' failed for {dev.ip}: {e}")

    def _loop(self, **kwargs):
        interval = self.ctx.config.getint("network", "scan_interval", 30)
        self.ctx.log.info(f"scan: starting sweeps every {interval}s over "
                          f"{self.ctx.config.list('network', 'ranges')}")
        while not self._stop.is_set():
            start = time.time()
            try:
                self._sweep_once()
            except Exception:
                self.ctx.log.exception("scan sweep error")
            self._stop.wait(max(0.0, interval - (time.time() - start)))
