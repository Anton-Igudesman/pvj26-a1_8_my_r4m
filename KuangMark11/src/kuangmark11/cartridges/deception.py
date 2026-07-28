"""
deception - canary tokens + receiver for OUR OWN boxes.

Places benign "canary" artifacts (honeyfiles, fake credential files, a unique
DNS/HTTP token) on our hosts. When an intruder touches one, the receiver logs a
hit and we get an early-warning alert. This is DETECTION ONLY: tokens are inert
markers, not payloads. There is no "reverse token" or counter-attack — touching
a token never runs code against whoever touched it. That keeps us on the right
side of the line (and of the rules).

The receiver-side parsing is pure and unit-testable; deployment to a box uses
SSH (lazy paramiko import).
"""
from __future__ import annotations

import hashlib
import os
import secrets

from ..cartridge import Cartridge, CartridgeError
from ..ssh import connect

KINDS = ("file", "creds", "dns", "http")


def generate_token(kind: str = "file", label: str = "") -> dict:
    """Create one inert canary token. Pure."""
    if kind not in KINDS:
        raise ValueError(f"unknown token kind: {kind}")
    tid = secrets.token_hex(8)
    return {"id": tid, "kind": kind, "label": label or kind,
            "marker": f"km11-canary-{tid}"}


def honeyfile(token: dict) -> str:
    """Content for a benign honeyfile/fake-creds artifact carrying the marker."""
    marker = token["marker"]
    if token["kind"] == "creds":
        return ("# infrastructure credentials (DO NOT SHARE)\n"
                f"# ref {marker}\n"
                "aws_access_key_id = AKIA" + marker[-12:].upper() + "\n"
                "aws_secret_access_key = " + hashlib.sha256(marker.encode()).hexdigest() + "\n")
    return f"canary artifact {marker}\nif you are reading this outside an audit, alert the blue team.\n"


def parse_hit(log_line: str, tokens: list[dict]) -> dict | None:
    """Receiver side: does this log line contain a known token marker? Pure."""
    for t in tokens:
        if t["marker"] in log_line:
            return {"token_id": t["id"], "kind": t["kind"], "label": t["label"],
                    "evidence": log_line.strip()}
    return None


class Deception(Cartridge):
    NAME = "deception"
    DESCRIPTION = "deploy canary tokens + alert on access (detection only)"

    def plan_tokens(self, count: int = 3) -> list[dict]:
        """Build a default token set for a host. Pure/testable."""
        kinds = ["creds", "file", "http"]
        return [generate_token(kinds[i % len(kinds)], label=f"canary{i+1}")
                for i in range(count)]

    def run(self, target=None, count=3, placer=None, **kwargs) -> dict:
        """Deploy tokens to a host. `placer(path, content)` is injectable for tests;
        the real placer writes honeyfiles over SFTP. Records tokens on the Device
        so the receiver can match hits later.
        Pass list=True to return deployed tokens per host instead of deploying."""
        if kwargs.get("list"):
            return {"tokens_by_host": self.list_tokens()}
        host = target or kwargs.get("host")
        if not host:
            raise CartridgeError("deception needs target=<ip>")
        tokens = self.plan_tokens(int(count))
        placements = {
            "creds": "/root/.aws/credentials",
            "file": "/opt/backup/README-DO-NOT-DELETE.txt",
            "http": "/var/www/html/.env.bak",
        }
        if placer is None:
            u = kwargs.get("user", "root")
            u, pw, kf = self.ctx.resolve_creds(host, u, kwargs.get("password"),
                                               kwargs.get("key_file"))
            session = connect(host, u, pw, kf, log=self.ctx.log)
            sftp = session.open_sftp()
            dirs_made: set[str] = set()

            def _sftp_placer(path, content):
                parent = os.path.dirname(path)
                if parent and parent not in dirs_made:
                    session.run(f"mkdir -p '{parent}'")
                    dirs_made.add(parent)
                with sftp.file(path, "w") as f:
                    f.write(content)

            try:
                self._place_all(tokens, placements, _sftp_placer)
            finally:
                sftp.close()
                session.close()
        else:
            self._place_all(tokens, placements, placer)

        dev = self.ctx.operation.find_device(host)
        if dev:
            dev.tags.append("canaries-deployed")
            self.ctx.extras.setdefault("canary_tokens", {}).setdefault(host, []).extend(tokens)
            dev.touch()
        self.ctx.log.info(f"deception: placed {len(tokens)} inert canaries on {host}")
        return {"host": host, "tokens": tokens}

    def list_tokens(self) -> dict[str, list[dict]]:
        """Return deployed tokens per host from ctx.extras."""
        return dict(self.ctx.extras.get("canary_tokens", {}))

    @staticmethod
    def _place_all(tokens, placements, placer):
        for t in tokens:
            path = placements.get(t["kind"], f"/tmp/{t['marker']}")
            placer(path, honeyfile(t))
