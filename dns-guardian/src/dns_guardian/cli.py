""" Command-line interface for DNS Guardian"""

from __future__ import annotations
import argparse
from collections.abc import Sequence

from .resolver import QTYPE

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_QUERY_FAILED = 3

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dns-guardian",
        description="Capture trusted DNS state and detect unexpected changes"
    )
    
    commands = parser.add_subparsers(
        dest="command",
        required=True
    )
    
    query_parser = commands.add_parser(
        "query",
        help="Query one DNS record using a specific resolver"
    )
    query_parser.add_argument(
        "name",
        help="DNS name to query, such as app.example.org"
    )
    query_parser.add_argument(
        "type",
        type=str.upper,
        choices=sorted(QTYPE),
        help="DNS record type"
    )
    query_parser.add_argument(
        "--resolver",
        "-r",
        required=True,
        help="Resolver IP address, optionally followed by :port"
    )
    query_parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Seconds to wait for a response (default: 2)"
    )
    query_parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON"
    )
    
    return parser

def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    
    return EXIT_OK