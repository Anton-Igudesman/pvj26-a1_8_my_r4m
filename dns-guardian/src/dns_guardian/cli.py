""" Command-line interface for DNS Guardian"""

from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from collections.abc import Sequence

from .resolver import DNSQueryError, QTYPE, query as dns_query

from .baseline import (
    build as build_baseline,
    load as load_baseline,
    save as save_baseline
)

from .models import DNSObject, DNSRecord

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_QUERY_FAILED = 3
EXIT_BASELINE_FAILED = 4

""" Add the resolver option used to identify a DNS view """
def add_resolver_argument(
    parser: argparse.ArgumentParser,
    help_text: str
) -> None:
    parser.add_argument(
        "--resolver",
        "-r",
        required=True,
        help=help_text
    )
    
def add_dns_object_arguments(parser: argparse.ArgumentParser) -> None:
    """ Add the fields used to describe approved record set """
    
    parser.add_argument(
        "name",
        help="DNS name this baseline will track"
    )
    parser.add_argument(
        "record_type",
        metavar="TYPE",
        type=str.upper,
        choices=sorted(QTYPE),
        help="DNS record type"
    )
    parser.add_argument(
        "--value",
        action="append",
        required=True,
        help="Approved DNS value; repeat for multiple approved answers"
    )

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
        "record_type",
        metavar="TYPE",
        type=str.upper,
        choices=sorted(QTYPE),
        help="DNS record type"
    )
    add_resolver_argument(
        query_parser,
        "Resolver that will receive the DNS query"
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
    
    # Attach behavior to each parser
    query_parser.set_defaults(handler=run_query)
    
    # Group baseline actions - "dns-guardian baseline create"
    baseline_parser = commands.add_parser(
        "baseline",
        help="Create and manage trusted DNS baselines"
    )
    baseline_commands = baseline_parser.add_subparsers(
        dest="baseline_command",
        required=True
    )
    create_parser = baseline_commands.add_parser(
        "create",
        help="Create a baseline from manually approved DNS values"
    )
    add_dns_object_arguments(create_parser)
    create_parser.add_argument(
        "--output",
        "-o",
        required=True,
        help="JSON file to create"
    )
    
    create_parser.set_defaults(handler=run_baseline_create)
    
    return parser

def run_query(args: argparse.Namespace) -> int:
    try:
        observation = dns_query(
            name=args.name,
            qtype=args.record_type,
            resolver=args.resolver,
            timeout=args.timeout
        )
    except DNSQueryError as exc:
        print(f"DNS query failed: {exc}", file=sys.stderr)
        return EXIT_QUERY_FAILED
    
    if args.json:
        print(json.dumps(observation, indent=2, sort_keys=True))
        return EXIT_OK
    
    print(
        f"{observation['name']} {observation['type']} "
        f"via {observation['resolver']}: {observation['rcode']}"
    )
    
    for answer in observation["answers"]:
        # Escape control chars so DNS content cannot create executable output lines
        safe_value = json.dumps(answer["value"])
        print(
            f"  {answer['name']} {answer['ttl']} "
            f"{answer['type']} {json.dumps(answer['value'])}"
        )
        
    if not observation["answers"]:
        print(" No answer records returned")
        
    return EXIT_OK

def run_baseline_create(args: argparse.Namespace) -> int:
    output_path = Path(args.output)

    # Never silently replace a baseline that has been approved
    if output_path.exists():
        print(f"Baseline already exists: {output_path}", file=sys.stderr)
        return EXIT_BASELINE_FAILED

    answers = tuple(
        DNSRecord(args.name, args.record_type, value)
        for value in args.value
    )
    dns_object = DNSObject(
        name=args.name,
        record_type=args.record_type,
        expected_answers=answers
    )
    document = build_baseline(
        [dns_object.to_observation()],
        []
    )

    try:
        save_baseline(document, output_path)
    except OSError as exc:
        print(f"Could not save baseline: {exc}", file=sys.stderr)
        
        return EXIT_BASELINE_FAILED

    print(f"Created baseline: {output_path}")
    
    return EXIT_OK

def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    
    try:
        return args.handler(args)
    except ValueError as exc:
        parser.error(str(exc))
        
    return EXIT_USAGE