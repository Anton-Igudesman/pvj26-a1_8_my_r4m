#!/usr/bin/env python3
"""
Canary token receiver — stdlib HTTP server that watches for canary trips.

Listens on a configurable port (default 8443) and matches every incoming request
path/body against deployed canary markers via ``deception.parse_hit``. On a hit
it logs an alert to stdout and optionally tags the source Device in the
Operation graph.

**Detection only.** The response to any request is always a generic 404 — we
never send anything back that could tip off an attacker or act on them.

Usage:
    python receiver.py --tokens tokens.json [--port 8443] [--log alerts.jsonl]
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
from kuangmark11.cartridges.deception import parse_hit  # noqa: E402

log = logging.getLogger("canary-receiver")


class _Alerts:
    """Collects alerts so both the handler and main loop can inspect them."""
    def __init__(self, tokens: list[dict], alert_log: str | None = None):
        self.tokens = tokens
        self.hits: list[dict] = []
        self._log_path = alert_log
        self._log_fd = open(alert_log, "a") if alert_log else None

    def check(self, text: str, source_ip: str) -> dict | None:
        hit = parse_hit(text, self.tokens)
        if hit is None:
            return None
        hit["source_ip"] = source_ip
        hit["timestamp"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.hits.append(hit)
        log.warning("CANARY TRIP: %s", json.dumps(hit))
        if self._log_fd:
            self._log_fd.write(json.dumps(hit) + "\n")
            self._log_fd.flush()
        return hit

    def close(self):
        if self._log_fd:
            self._log_fd.close()


def _make_handler(alerts: _Alerts):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            alerts.check(self.path, self.client_address[0])
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
            alerts.check(f"{self.path} {body}", self.client_address[0])
            self.send_response(404)
            self.end_headers()

        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

    return Handler


def load_tokens(path: str) -> list[dict]:
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict):
        tokens = []
        for host_tokens in data.values():
            tokens.extend(host_tokens)
        return tokens
    return data


def serve(port: int, tokens: list[dict], alert_log: str | None = None) -> _Alerts:
    """Start the receiver; returns the _Alerts collector (useful for testing)."""
    alerts = _Alerts(tokens, alert_log)
    handler = _make_handler(alerts)
    server = HTTPServer(("0.0.0.0", port), handler)
    log.info("canary receiver listening on :%d (%d tokens loaded)", port, len(tokens))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        alerts.close()
    return alerts


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description="Canary token receiver (detection only)")
    ap.add_argument("--tokens", required=True, help="JSON file of deployed tokens")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--log", default=None, help="append alerts to this JSONL file")
    args = ap.parse_args()
    tokens = load_tokens(args.tokens)
    serve(args.port, tokens, args.log)


if __name__ == "__main__":
    main()
