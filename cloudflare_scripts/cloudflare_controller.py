#!/usr/bin/env python3
"""
Unified operator entry point for Cloudflare blue-team control.

Analytics commands are read-only and use Cloudflare GraphQL.
DNS commands use the Cloudflare REST API and remain dry-run unless --execute
is supplied to the underlying DNS command.

Recommended environment:
  CLOUDFLARE_ANALYTICS_TOKEN  read-only analytics token
  CLOUDFLARE_DNS_TOKEN        DNS-write token
  CLOUDFLARE_ZONE_ID          zone ID

The wrapper maps the appropriate token into CLOUDFLARE_API_TOKEN only for the
child process, so the scripts do not need to share token names.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ANALYTICS_SCRIPT = HERE / "cf_graphql_defense.py"
DNS_SCRIPT = HERE / "cf_dns_defense.py"


def run_child(script: Path, args: list[str], token_env: str) -> int:
    token = os.environ.get(token_env)
    if not token:
        print(f"ERROR: {token_env} is not set", file=sys.stderr)
        return 2

    env = os.environ.copy()
    env["CLOUDFLARE_API_TOKEN"] = token
    command = [sys.executable, str(script), *args]
    return subprocess.call(command, env=env)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified Cloudflare analytics and DNS defense control"
    )
    sub = parser.add_subparsers(dest="area", required=True)

    analytics = sub.add_parser(
        "analytics",
        help="Read-only GraphQL analytics: 5m, 10m, and 24h",
        add_help=False,
    )
    analytics.add_argument("args", nargs=argparse.REMAINDER)

    dns = sub.add_parser(
        "dns",
        help="Controlled REST DNS operations; dry-run unless --execute",
        add_help=False,
    )
    dns.add_argument("args", nargs=argparse.REMAINDER)

    args = parser.parse_args()

    if args.area == "analytics":
        return run_child(
            ANALYTICS_SCRIPT,
            args.args,
            "CLOUDFLARE_ANALYTICS_TOKEN",
        )

    if args.area == "dns":
        return run_child(
            DNS_SCRIPT,
            args.args,
            "CLOUDFLARE_DNS_TOKEN",
        )

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
