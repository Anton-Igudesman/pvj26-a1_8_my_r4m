"""
kuangmark11.config - loads kuangmark11.conf (INI format, stdlib only).

A missing file is fine: defaults are used and stagectf can write a fresh one.
"""
from __future__ import annotations

import configparser
import os
from dataclasses import dataclass, field

DEFAULT_PATH = os.environ.get("KM11_CONF", "kuangmark11.conf")

DEFAULTS = {
    "operation": {
        "name": "PvJ",
        "event": "Pros vs Joes",
        "team": "",
    },
    "network": {
        "ranges": "10.0.0.0/24",       # comma-separated CIDRs to scan/defend
        "team_subnet": "10.0.0.0/24",
        "offline_after": "120",        # seconds without a reply -> mark offline
        "scan_interval": "30",
        "scored_ports": "53,80,443,25",
    },
    "access": {
        "team_pubkey": "",
        "initial_key_file": "",
        "initial_user": "root",
        "initial_password": "",
        "alt_port": "2222",
    },
    "kernel": {
        "versions": "6.6.30,6.1.90,5.15.160",
        "toolkit_tarball": "./ctf-blue-team.tar.gz",
        "toolkit_dir": "./vendor/ctf-blue-team",
        "prebuilt_dir": "./prebuilt-kernels",
    },
    "llm": {
        "enabled": "true",
        "ollama_url": "http://127.0.0.1:11434",
        "gen_model": "qwen2.5-coder:7b",
        "rag_index_dir": "./index",
        "docs_dir": "./docs",
        "auto_fetch_docs": "false",
    },
    "monitor": {
        "auto_triage": "false",
    },
    "exploit": {
        "msf_rpc_host": "127.0.0.1",
        "msf_rpc_port": "55553",
        "msf_rpc_user": "msf",
        "msf_rpc_pass": "msf",
    },
    "beacon": {
        "callback_host": "",
        "callback_port": "4444",
    },
    "flags": {
        "submit_url": "",
        "search_paths": "/root/flag.txt,/home/*/flag.txt,/opt/flag.txt,/var/flag.txt",
    },
    "hooks": {
        # os_label -> cartridge to auto-run on discovery. Firewall is against the
        # rules in PvJ, so linuxharden must NOT add firewall rules.
        "linux": "linuxharden",
        "windows": "",                 # owned by the Windows crew
    },
}


@dataclass
class Config:
    path: str = DEFAULT_PATH
    _cp: configparser.ConfigParser = field(default_factory=configparser.ConfigParser)

    @classmethod
    def load(cls, path: str = DEFAULT_PATH) -> Config:
        cp = configparser.ConfigParser()
        cp.read_dict(DEFAULTS)
        if os.path.exists(path):
            cp.read(path)
        return cls(path=path, _cp=cp)

    def get(self, section: str, key: str, fallback: str = "") -> str:
        return self._cp.get(section, key, fallback=fallback)

    def getint(self, section: str, key: str, fallback: int = 0) -> int:
        return self._cp.getint(section, key, fallback=fallback)

    def getbool(self, section: str, key: str, fallback: bool = False) -> bool:
        return self._cp.getboolean(section, key, fallback=fallback)

    def list(self, section: str, key: str) -> list[str]:
        raw = self.get(section, key)
        return [x.strip() for x in raw.split(",") if x.strip()]

    def exists(self) -> bool:
        return os.path.exists(self.path)

    def write_default(self, path: str | None = None) -> str:
        p = path or self.path
        cp = configparser.ConfigParser()
        cp.read_dict(DEFAULTS)
        with open(p, "w") as f:
            cp.write(f)
        return p
