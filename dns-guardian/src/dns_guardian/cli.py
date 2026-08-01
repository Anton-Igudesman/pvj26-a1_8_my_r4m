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
    compare as compare_dns,
    import_document as import_baseline,
    load as load_baseline,
    save as save_baseline,
)

from .models import DNSObject, DNSRecord

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_USAGE = 2
EXIT_QUERY_FAILED = 3
EXIT_BASELINE_FAILED = 4

""" Add the resolver option used to identify a DNS view """
def add_resolver_argument(
    parser: argparse.ArgumentParser,
    help_text: str,
    multiple: bool = False
) -> None:
    parser.add_argument(
        "--resolver",
        "-r",
        required=True,
        action="append" if multiple else "store",
        help=help_text
    )

def add_dns_query_arguments(
    parser: argparse.ArgumentParser,
    resolver_help: str
) -> None:
    """ Add inputs required to send one DNS question """

    parser.add_argument(
        "name",
        help="DNS name to query, such as app.example.org"
    )
    parser.add_argument(
        "record_type",
        metavar="TYPE",
        type=str.upper,
        choices=sorted(QTYPE),
        help="DNS record type"
    )
    add_resolver_argument(
        parser,
        resolver_help
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Seconds to wait for a response (default: 2)"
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
    
def dns_object_from_args(args: argparse.Namespace) -> DNSObject:
    """ Build one approved DNS object from share command-line argument"""
    
    answers = tuple(
        DNSRecord(args.name, args.record_type, value)
        for value in args.value
    )
    
    return DNSObject(
        name=args.name,
        record_type=args.record_type,
        expected_answers=answers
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
    add_dns_query_arguments(
        query_parser,
        "Resolver that will receive the DNS query"
    )
    query_parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON"
    )
    
    # Attach behavior to each parser
    query_parser.set_defaults(handler=run_query)
    
    # Group baseline actions - dns-guardian baseline create"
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
    
    capture_parser = baseline_commands.add_parser(
        "capture",
        help="Preview live DNS and optionally approve it as a baseline"
    )

    # Capture sends the same DNS question as the standalone query command
    add_dns_query_arguments(
        capture_parser,
        "Resolver used to collect the proposed baseline"
    )

    capture_parser.add_argument(
        "--output",
        "-o",
        help="Baseline JSON file to create after approval"
    )

    # Saving is separate from querying so current DNS is never trusted silently.
    capture_parser.add_argument(
        "--approve",
        action="store_true",
        help="Approve the displayed response and save it as trusted"
    )
    capture_parser.set_defaults(handler=run_baseline_capture)
    
    add_parser = baseline_commands.add_parser(
        "add",
        help="Add one approved DNS record to existing baseline"
    )
    add_parser.add_argument(
        "baseline_path",
        metavar="BASELINE",
        help="Existing baseline JSON File"
    )
    
    add_dns_object_arguments(add_parser)
    add_parser.set_defaults(handler=run_baseline_add)
    
    import_parser = baseline_commands.add_parser(
        "import",
        help="Import standing DNS data into a sealed baseline"
    )
    import_parser.add_argument(
        "source",
        metavar="SOURCE",
        help="Standing JSON or existing baseline to import"
    )
    import_parser.add_argument(
        "--output",
        "-o",
        required=True,
        help="New baseline JSON file to create"
    )
    import_parser.set_defaults(handler=run_baseline_import)
    
    validate_parser = baseline_commands.add_parser(
        "validate",
        help="Verify a baseline schema and integrity seal"
    )
    validate_parser.add_argument(
        "baseline_path",
        metavar="BASELINE",
        help="Baseline JSON file to validate"
    )
    validate_parser.set_defaults(handler=run_baseline_validate)
    
    check_parser = baseline_commands.add_parser(
        "check",
        help="Compare a baseline with live DNS responses"
    )
    check_parser.add_argument(
        "baseline_path",
        metavar="BASELINE",
        help="Baseline JSON file to check"
    )
    add_resolver_argument(
        check_parser,
        "Resolver to check; repeat this option for multiple viewpoints",
        multiple=True
    )
    check_parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Seconds to wait for each response (default: 2)"
    )
    check_parser.add_argument(
        "--json",
        action="store_true",
        help="Print the complete check report as JSON"
    )
    check_parser.set_defaults(handler=run_baseline_check)
    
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
            f"{answer['type']} {safe_value}"
        )
        
    if not observation["answers"]:
        print(" No answer records returned")
        
    return EXIT_OK

def run_baseline_capture(args: argparse.Namespace) -> int:
    try:
        observation = dns_query(
            name=args.name,
            qtype=args.record_type,
            resolver=args.resolver,
            timeout=args.timeout
        )
    except DNSQueryError as exc:
        print(f"DNS capture failed: {exc}", file=sys.stderr)
        return EXIT_QUERY_FAILED

    print(json.dumps(observation, indent=2, sort_keys=True))

    # Captured DNS may already be compromised, so preview it before trusting it.
    if not args.approve:
        print("Preview only; no baseline was written.")
        print("Review the answers and repeat with --approve to save them.")
        return EXIT_OK

    # Preview needs no file, but approved data needs an explicit destination
    if not args.output:
        raise ValueError("--output is required when using --approve")
    
    output_path = Path(args.output)
    if output_path.exists():
        print(f"Baseline already exists: {output_path}", file=sys.stderr)
        return EXIT_BASELINE_FAILED

    document = build_baseline(
        [observation],
        [args.resolver]
    )

    try:
        save_baseline(document, output_path)
    except OSError as exc:
        print(f"Could not save captured baseline: {exc}", file=sys.stderr)
        return EXIT_BASELINE_FAILED

    print(f"Created captured baseline: {output_path}")
    return EXIT_OK

def run_baseline_create(args: argparse.Namespace) -> int:
    output_path = Path(args.output)

    # Never silently replace a baseline that has been approved
    if output_path.exists():
        print(f"Baseline already exists: {output_path}", file=sys.stderr)
        return EXIT_BASELINE_FAILED

    # Use multiple "--value" inputs to generate DNS object
    dns_object = dns_object_from_args(args)
    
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

def run_baseline_add(args: argparse.Namespace) -> int:
    baseline_path = Path(args.baseline_path)
    
    # Verify data integrity before changes
    document = load_baseline(baseline_path)
    dns_object = dns_object_from_args(args)
    
    queries = [
        *document["queries"],
        dns_object.to_observation()
    ]
    updated_document = build_baseline(
        queries,
        document["resolvers"]
    )
    
    try:
        save_baseline(updated_document, baseline_path)
    except OSError as exc:
        print(f"Could not update baseline: {exc}", file=sys.stderr)
        
        return EXIT_BASELINE_FAILED

    print(f"Added {dns_object.name} {dns_object.record_type}")
    
    return EXIT_OK

def run_baseline_import(args: argparse.Namespace) -> int:
    source_path = Path(args.source)
    output_path = Path(args.output)

    # Writes a new baseline report
    if output_path.exists():
        print(f"Baseline already exists: {output_path}", file=sys.stderr)
        return EXIT_BASELINE_FAILED

    document = import_baseline(source_path)

    try:
        save_baseline(document, output_path)
    except OSError as exc:
        print(f"Could not save imported baseline: {exc}", file=sys.stderr)
        return EXIT_BASELINE_FAILED

    print(f"Imported baseline: {source_path} -> {output_path}")
    return EXIT_OK

def run_baseline_validate(args: argparse.Namespace) -> int:
    # Loading completes schema and integrity checks before success is reported.
    document = load_baseline(args.baseline_path)
    integrity = document["integrity"]

    print(f"Valid baseline: {args.baseline_path}")
    print(f"  Schema: {document['schema']}")
    print(f"  DNS objects: {len(document['queries'])}")
    print(f"  Integrity: {integrity['algorithm']} {integrity['digest']}")

    return EXIT_OK

def check_dns_object(
    expected: dict,
    resolver: str,
    timeout: float
) -> dict:
    try:
        observed = dns_query(
            name=expected["name"],
            qtype=expected["type"],
            resolver=resolver,
            timeout=timeout
        )
    except DNSQueryError as exc:
        # Error due to query
        return {
            "resolver": resolver,
            "name": expected["name"],
            "type": expected["type"],
            "status": "error",
            "observed": None,
            "changes": [
                {
                    "kind": "query_error",
                    "detail": str(exc)
                }
            ]
        }

    failure_rcodes = {
        "FORMERR",
        "SERVFAIL",
        "NOTIMP",
        "REFUSED"
    }
    if observed["rcode"] in failure_rcodes:
        return {
            "resolver": resolver,
            "name": expected["name"],
            "type": expected["type"],
            "status": "error",
            "observed": observed,
            "changes": [
                {
                    "kind": "resolver_failure",
                    "detail": observed["rcode"]
                }
            ]
        }

    changes = compare_dns(expected, observed)
    status = "drift" if changes else "clean"

    return {
        "resolver": resolver,
        "name": expected["name"],
        "type": expected["type"],
        "status": status,
        "observed": observed,
        "changes": changes
    }

def run_baseline_check(args: argparse.Namespace) -> int:
    document = load_baseline(args.baseline_path)
    results = []

    # Keep each resolver's result separate for visibility
    for resolver in args.resolver:
        for expected in document["queries"]:
            result = check_dns_object(
                expected,
                resolver,
                args.timeout
            )
            results.append(result)

    report = {
        "schema": "dns-guardian-report/v1",
        "baseline": str(args.baseline_path),
        "results": results
    }

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for result in results:
            status = result["status"].upper()
            print(
                f"[{status}] {result['resolver']} "
                f"{result['name']} {result['type']}"
            )

            for change in result["changes"]:
                print(f"  {json.dumps(change, sort_keys=True)}")

    has_drift = any(result["status"] == "drift" for result in results)
    has_error = any(result["status"] == "error" for result in results)

    # Confirmed drift takes priority when another resolver also failed.
    if has_drift:
        return EXIT_DRIFT
    if has_error:
        return EXIT_QUERY_FAILED

    return EXIT_OK

def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    
    try:
        return args.handler(args)
    except ValueError as exc:
        parser.error(str(exc))
        
    return EXIT_USAGE