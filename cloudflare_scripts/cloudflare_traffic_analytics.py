#!/usr/bin/env python3
"""
Cloudflare GraphQL Analytics defensive collector.

Pulls three windows on each run:
  - last 5 minutes
  - last 10 minutes
  - last 24 hours

Data:
  - firewallEventsAdaptive: individual security/firewall events
  - httpRequestsAdaptiveGroups: aggregated HTTP analytics

Outputs:
  output/<run timestamp>/
    settings.json
    manifest.json
    5m/firewall_events.json
    5m/http_analytics.json
    5m/summary.json
    5m/firewall_events.csv
    10m/...
    24h/...

Environment:
  CLOUDFLARE_API_TOKEN
  CLOUDFLARE_ZONE_ID

Dependency:
  requests
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Optional

import requests

API_URL = "https://api.cloudflare.com/client/v4/graphql"
UTC = dt.timezone.utc

SETTINGS_QUERY = r"""
query DatasetSettings($zoneTag: string!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      settings {
        firewallEventsAdaptive {
          enabled
          maxDuration
          maxPageSize
          notOlderThan
          availableFields
        }
        httpRequestsAdaptiveGroups {
          enabled
          maxDuration
          maxPageSize
          notOlderThan
          availableFields
        }
      }
    }
  }
}
"""

FIREWALL_QUERY = r"""
query FirewallEvents(
  $zoneTag: string!
  $filter: FirewallEventsAdaptiveFilter_InputObject!
  $limit: Int!
) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(
        filter: $filter
        limit: $limit
        orderBy: [datetime_DESC]
      ) {
        action
        clientAsn
        clientCountryName
        clientIP
        clientRequestHTTPHost
        clientRequestPath
        clientRequestQuery
        datetime
        rayName
        source
        userAgent
      }
    }
  }
}
"""

HTTP_QUERY = r"""
query HttpAnalytics(
  $zoneTag: string!
  $filter: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject!
  $limit: Int!
) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      httpRequestsAdaptiveGroups(
        filter: $filter
        limit: $limit
        orderBy: [count_DESC]
      ) {
        count
        sum {
          edgeResponseBytes
          visits
        }
        dimensions {
          clientCountryName
          clientRequestHTTPHost
          clientRequestPath
          clientRequestHTTPMethodName
          edgeResponseStatus
        }
      }
    }
  }
}
"""


class CollectorError(RuntimeError):
    pass


def utc_now() -> dt.datetime:
    return dt.datetime.now(UTC)


def iso(value: dt.datetime) -> str:
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def flatten(prefix: str, value: Any, output: dict[str, Any]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            flatten(f"{prefix}{key}.", child, output)
    else:
        output[prefix[:-1]] = value


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flattened: list[dict[str, Any]] = []
    fieldnames: set[str] = set()
    for row in rows:
        item: dict[str, Any] = {}
        flatten("", row, item)
        flattened.append(item)
        fieldnames.update(item)
    ordered = sorted(fieldnames)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=ordered)
        writer.writeheader()
        writer.writerows(flattened)


class GraphQLClient:
    def __init__(self, token: str, timeout: int = 30, retries: int = 3):
        self.timeout = timeout
        self.retries = retries
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "pros-vs-joes-cloudflare-graphql-collector/1.0",
        })

    def query(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        last_error: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            try:
                response = self.session.post(
                    API_URL,
                    json={"query": query, "variables": variables},
                    timeout=self.timeout,
                )
                if response.status_code == 429 or response.status_code >= 500:
                    if attempt < self.retries:
                        time.sleep(min(2 ** attempt, 8))
                        continue
                try:
                    payload = response.json()
                except ValueError as exc:
                    raise CollectorError(
                        f"Cloudflare returned non-JSON data (HTTP {response.status_code})"
                    ) from exc
                if not response.ok:
                    raise CollectorError(
                        f"Cloudflare HTTP {response.status_code}: {response.text[:500]}"
                    )
                if payload.get("errors"):
                    messages = "; ".join(
                        str(error.get("message", error)) for error in payload["errors"]
                    )
                    raise CollectorError(f"GraphQL error: {messages}")
                return payload
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_error = exc
                if attempt < self.retries:
                    time.sleep(min(2 ** attempt, 8))
                    continue
                break
        raise CollectorError(f"Cloudflare connection failed: {last_error}")


def get_zone_node(payload: dict[str, Any]) -> dict[str, Any]:
    zones = (
        payload.get("data", {})
        .get("viewer", {})
        .get("zones", [])
    )
    if len(zones) != 1:
        raise CollectorError(f"Expected one zone result, received {len(zones)}")
    return zones[0]


def dataset_settings(client: GraphQLClient, zone_id: str) -> dict[str, Any]:
    payload = client.query(SETTINGS_QUERY, {"zoneTag": zone_id})
    return get_zone_node(payload).get("settings", {})


def chunks(
    start: dt.datetime,
    end: dt.datetime,
    max_duration_seconds: Optional[int],
) -> Iterable[tuple[dt.datetime, dt.datetime]]:
    duration = max_duration_seconds or int((end - start).total_seconds())
    if duration <= 0:
        duration = int((end - start).total_seconds())
    cursor = start
    while cursor < end:
        chunk_end = min(cursor + dt.timedelta(seconds=duration), end)
        yield cursor, chunk_end
        cursor = chunk_end


def page_limit(settings: dict[str, Any], requested: int) -> int:
    maximum = settings.get("maxPageSize")
    return min(requested, int(maximum)) if maximum else requested


def verify_retention(
    dataset: str,
    start: dt.datetime,
    end: dt.datetime,
    settings: dict[str, Any],
) -> None:
    if not settings.get("enabled", True):
        raise CollectorError(f"{dataset} is not enabled for this zone/token")
    not_older_than = settings.get("notOlderThan")
    if not_older_than:
        earliest = end - dt.timedelta(seconds=int(not_older_than))
        if start < earliest:
            raise CollectorError(
                f"{dataset} cannot read as far back as {iso(start)}; "
                f"zone limit begins around {iso(earliest)}"
            )


def pull_firewall(
    client: GraphQLClient,
    zone_id: str,
    start: dt.datetime,
    end: dt.datetime,
    settings: dict[str, Any],
    requested_limit: int,
) -> list[dict[str, Any]]:
    verify_retention("firewallEventsAdaptive", start, end, settings)
    limit = page_limit(settings, requested_limit)
    results: list[dict[str, Any]] = []
    for chunk_start, chunk_end in chunks(start, end, settings.get("maxDuration")):
        payload = client.query(
            FIREWALL_QUERY,
            {
                "zoneTag": zone_id,
                "filter": {
                    "datetime_geq": iso(chunk_start),
                    "datetime_lt": iso(chunk_end),
                },
                "limit": limit,
            },
        )
        rows = get_zone_node(payload).get("firewallEventsAdaptive", [])
        results.extend(rows)
    # Deduplicate where chunks or API results overlap.
    seen: set[tuple[Any, ...]] = set()
    unique: list[dict[str, Any]] = []
    for row in sorted(results, key=lambda x: x.get("datetime", ""), reverse=True):
        key = (
            row.get("datetime"),
            row.get("rayName"),
            row.get("clientIP"),
            row.get("action"),
            row.get("clientRequestPath"),
        )
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def pull_http(
    client: GraphQLClient,
    zone_id: str,
    start: dt.datetime,
    end: dt.datetime,
    settings: dict[str, Any],
    requested_limit: int,
) -> list[dict[str, Any]]:
    verify_retention("httpRequestsAdaptiveGroups", start, end, settings)
    limit = page_limit(settings, requested_limit)
    results: list[dict[str, Any]] = []
    for chunk_start, chunk_end in chunks(start, end, settings.get("maxDuration")):
        payload = client.query(
            HTTP_QUERY,
            {
                "zoneTag": zone_id,
                "filter": {
                    "datetime_geq": iso(chunk_start),
                    "datetime_lt": iso(chunk_end),
                    "requestSource": "eyeball",
                },
                "limit": limit,
            },
        )
        results.extend(get_zone_node(payload).get("httpRequestsAdaptiveGroups", []))
    return results


def counter_top(counter: Counter, count: int = 20) -> list[dict[str, Any]]:
    return [{"value": key, "count": value} for key, value in counter.most_common(count)]


def summarize(
    label: str,
    start: dt.datetime,
    end: dt.datetime,
    firewall: list[dict[str, Any]],
    http: list[dict[str, Any]],
) -> dict[str, Any]:
    actions = Counter(str(row.get("action") or "unknown") for row in firewall)
    sources = Counter(str(row.get("source") or "unknown") for row in firewall)
    ips = Counter(str(row.get("clientIP") or "unknown") for row in firewall)
    fw_paths = Counter(str(row.get("clientRequestPath") or "/") for row in firewall)
    fw_countries = Counter(str(row.get("clientCountryName") or "unknown") for row in firewall)

    hosts: Counter = Counter()
    paths: Counter = Counter()
    countries: Counter = Counter()
    statuses: Counter = Counter()
    methods: Counter = Counter()
    total_requests = 0
    edge_bytes = 0
    visits = 0

    for row in http:
        count = int(row.get("count") or 0)
        total_requests += count
        dims = row.get("dimensions") or {}
        sums = row.get("sum") or {}
        hosts[str(dims.get("clientRequestHTTPHost") or "unknown")] += count
        paths[str(dims.get("clientRequestPath") or "/")] += count
        countries[str(dims.get("clientCountryName") or "unknown")] += count
        statuses[str(dims.get("edgeResponseStatus") or "unknown")] += count
        methods[str(dims.get("clientRequestHTTPMethodName") or "unknown")] += count
        edge_bytes += int(sums.get("edgeResponseBytes") or 0)
        visits += int(sums.get("visits") or 0)

    return {
        "window": label,
        "start": iso(start),
        "end": iso(end),
        "firewall": {
            "events_returned": len(firewall),
            "actions": counter_top(actions),
            "sources": counter_top(sources),
            "top_client_ips": counter_top(ips),
            "top_paths": counter_top(fw_paths),
            "top_countries": counter_top(fw_countries),
        },
        "http": {
            "aggregated_rows_returned": len(http),
            "estimated_requests": total_requests,
            "edge_response_bytes": edge_bytes,
            "visits": visits,
            "top_hosts": counter_top(hosts),
            "top_paths": counter_top(paths),
            "top_countries": counter_top(countries),
            "status_codes": counter_top(statuses),
            "methods": counter_top(methods),
        },
    }


def print_summary(summary: dict[str, Any]) -> None:
    fw = summary["firewall"]
    http = summary["http"]
    print(
        f"{summary['window']:>3} | "
        f"firewall events={fw['events_returned']:<6} "
        f"http requests={http['estimated_requests']:<10} "
        f"http rows={http['aggregated_rows_returned']}"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Pull Cloudflare GraphQL security and HTTP analytics"
    )
    parser.add_argument(
        "--zone-id",
        default=os.getenv("CLOUDFLARE_ZONE_ID"),
        help="Cloudflare zone ID; defaults to CLOUDFLARE_ZONE_ID",
    )
    parser.add_argument(
        "--token-env",
        default="CLOUDFLARE_API_TOKEN",
        help="Environment variable holding the API token",
    )
    parser.add_argument("--output", type=Path, default=Path("output"))
    parser.add_argument(
        "--firewall-limit",
        type=int,
        default=10000,
        help="Maximum firewall rows requested per chunk",
    )
    parser.add_argument(
        "--http-limit",
        type=int,
        default=10000,
        help="Maximum HTTP aggregate rows requested per chunk",
    )
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--retries", type=int, default=3)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    token = os.getenv(args.token_env)
    if not token:
        print(f"ERROR: {args.token_env} is not set", file=sys.stderr)
        return 2
    if not args.zone_id:
        print("ERROR: provide --zone-id or set CLOUDFLARE_ZONE_ID", file=sys.stderr)
        return 2
    if args.firewall_limit < 1 or args.http_limit < 1:
        print("ERROR: limits must be positive", file=sys.stderr)
        return 2

    end = utc_now()
    windows = {
        "5m": end - dt.timedelta(minutes=5),
        "10m": end - dt.timedelta(minutes=10),
        "24h": end - dt.timedelta(hours=24),
    }
    run_dir = args.output / end.strftime("%Y%m%dT%H%M%SZ")
    client = GraphQLClient(token, timeout=args.timeout, retries=args.retries)

    try:
        settings = dataset_settings(client, args.zone_id)
        write_json(run_dir / "settings.json", settings)

        fw_settings = settings.get("firewallEventsAdaptive") or {}
        http_settings = settings.get("httpRequestsAdaptiveGroups") or {}
        manifest: dict[str, Any] = {
            "collected_at": iso(end),
            "zone_id": args.zone_id,
            "windows": {},
            "notes": [
                "firewallEventsAdaptive contains individual security events.",
                "httpRequestsAdaptiveGroups contains aggregated analytics, not raw HTTP request logs.",
                "Results can be sampled and row-limited by Cloudflare plan and dataset settings.",
            ],
        }

        for label, start in windows.items():
            directory = run_dir / label
            firewall = pull_firewall(
                client,
                args.zone_id,
                start,
                end,
                fw_settings,
                args.firewall_limit,
            )
            http = pull_http(
                client,
                args.zone_id,
                start,
                end,
                http_settings,
                args.http_limit,
            )
            summary = summarize(label, start, end, firewall, http)

            write_json(directory / "firewall_events.json", firewall)
            write_json(directory / "http_analytics.json", http)
            write_json(directory / "summary.json", summary)
            write_csv(directory / "firewall_events.csv", firewall)
            write_csv(directory / "http_analytics.csv", http)

            manifest["windows"][label] = {
                "start": iso(start),
                "end": iso(end),
                "firewall_events": len(firewall),
                "http_aggregate_rows": len(http),
                "estimated_http_requests": summary["http"]["estimated_requests"],
            }
            print_summary(summary)

        write_json(run_dir / "manifest.json", manifest)
        print(f"\nSaved collection to: {run_dir}")
        return 0

    except CollectorError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
