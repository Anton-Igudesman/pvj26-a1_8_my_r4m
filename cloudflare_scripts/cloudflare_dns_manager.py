#!/usr/bin/env python3
"""
cf_dns_defense.py

Defensive Cloudflare DNS control utility for an authorized lab or CTF zone.

Safety model:
- Dry-run by default; writes require --execute.
- Restricts all operations to one configured Cloudflare zone.
- Restricts record names and record types through explicit allowlists.
- Apex, wildcard, NS, MX, deletion, and proxied-state changes can be gated.
- Creates a pre-change backup before every executing write operation.
- Restore requires a tool-generated backup plus a confirmation phrase.
- Uses an API token from an environment variable; never stores the token.
- Writes a local JSONL audit log without secrets.

Python: 3.10+
Dependency: requests
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

import requests


API_BASE = "https://api.cloudflare.com/client/v4"
BACKUP_FORMAT = "cf-dns-defense-backup-v1"
PLAN_FORMAT = "cf-dns-defense-plan-v1"
TOOL_VERSION = "1.0.0"
DEFAULT_CONFIG = "cf_dns_defense.json"
DEFAULT_AUDIT_LOG = "cf_dns_defense.audit.jsonl"
DEFAULT_BACKUP_DIR = "backups"

SUPPORTED_TYPES = {
    "A", "AAAA", "CNAME", "TXT", "MX", "SRV", "CAA",
    "NS", "PTR", "NAPTR", "CERT", "DNSKEY", "DS", "HTTPS",
    "LOC", "OPENPGPKEY", "SMIMEA", "SSHFP", "SVCB", "TLSA", "URI"
}
PROXY_CAPABLE_TYPES = {"A", "AAAA", "CNAME"}
SENSITIVE_TYPES = {"MX", "NS", "DNSKEY", "DS"}
DNS_NAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?$"
)


class DefenseError(RuntimeError):
    pass


@dataclass(frozen=True)
class Config:
    zone_name: str
    zone_id: Optional[str]
    token_env: str
    allowed_names: tuple[str, ...]
    allowed_name_suffixes: tuple[str, ...]
    allowed_types: frozenset[str]
    allow_apex_changes: bool
    allow_wildcards: bool
    allow_delete: bool
    allow_sensitive_types: bool
    allow_proxy_changes: bool
    max_changes_per_run: int
    default_ttl: int
    backup_dir: Path
    audit_log: Path
    request_timeout_seconds: int
    retries: int
    user_agent: str
    require_comment_prefix: Optional[str]


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def canonical_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


def load_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError as exc:
        raise DefenseError(f"File not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise DefenseError(f"Invalid JSON in {path}: {exc}") from exc


def atomic_write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def sha256_json(data: Any) -> str:
    compact = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(compact).hexdigest()


def audit(config: Config, event: str, **fields: Any) -> None:
    record = {
        "timestamp": utc_now(),
        "event": event,
        "tool_version": TOOL_VERSION,
        **fields,
    }
    config.audit_log.parent.mkdir(parents=True, exist_ok=True)
    with config.audit_log.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def read_config(path: Path) -> Config:
    raw = load_json(path)
    zone_name = canonical_name(str(raw.get("zone_name", "")))
    if not zone_name or not DNS_NAME_RE.fullmatch(zone_name):
        raise DefenseError("config.zone_name must be a valid DNS zone name")

    allowed_types = frozenset(str(t).upper() for t in raw.get("allowed_types", []))
    unknown = allowed_types - SUPPORTED_TYPES
    if unknown:
        raise DefenseError(f"Unsupported configured DNS types: {sorted(unknown)}")
    if not allowed_types:
        raise DefenseError("config.allowed_types cannot be empty")

    allowed_names = tuple(canonical_name(n) for n in raw.get("allowed_names", []))
    allowed_suffixes = tuple(canonical_name(n) for n in raw.get("allowed_name_suffixes", []))
    if not allowed_names and not allowed_suffixes:
        raise DefenseError("Configure at least one allowed_names or allowed_name_suffixes entry")

    for item in (*allowed_names, *allowed_suffixes):
        if not item or not DNS_NAME_RE.fullmatch(item):
            raise DefenseError(f"Invalid configured DNS name: {item!r}")
        if not (item == zone_name or item.endswith("." + zone_name)):
            raise DefenseError(f"Configured name is outside zone {zone_name}: {item}")

    default_ttl = int(raw.get("default_ttl", 300))
    validate_ttl(default_ttl)

    max_changes = int(raw.get("max_changes_per_run", 20))
    if max_changes < 1:
        raise DefenseError("max_changes_per_run must be at least 1")

    timeout = int(raw.get("request_timeout_seconds", 20))
    retries = int(raw.get("retries", 3))
    if timeout < 1 or retries < 0:
        raise DefenseError("Invalid timeout or retries value")

    prefix = raw.get("require_comment_prefix")
    if prefix is not None:
        prefix = str(prefix)
        if not prefix:
            prefix = None

    return Config(
        zone_name=zone_name,
        zone_id=raw.get("zone_id") or None,
        token_env=str(raw.get("token_env", "CLOUDFLARE_API_TOKEN")),
        allowed_names=allowed_names,
        allowed_name_suffixes=allowed_suffixes,
        allowed_types=allowed_types,
        allow_apex_changes=bool(raw.get("allow_apex_changes", False)),
        allow_wildcards=bool(raw.get("allow_wildcards", False)),
        allow_delete=bool(raw.get("allow_delete", False)),
        allow_sensitive_types=bool(raw.get("allow_sensitive_types", False)),
        allow_proxy_changes=bool(raw.get("allow_proxy_changes", True)),
        max_changes_per_run=max_changes,
        default_ttl=default_ttl,
        backup_dir=Path(raw.get("backup_dir", DEFAULT_BACKUP_DIR)),
        audit_log=Path(raw.get("audit_log", DEFAULT_AUDIT_LOG)),
        request_timeout_seconds=timeout,
        retries=retries,
        user_agent=str(raw.get("user_agent", f"cf-dns-defense/{TOOL_VERSION}")),
        require_comment_prefix=prefix,
    )


def validate_ttl(ttl: int) -> None:
    if ttl != 1 and not 60 <= ttl <= 86400:
        raise DefenseError("TTL must be 1 (automatic) or between 60 and 86400 seconds")


def name_is_allowed(config: Config, name: str) -> bool:
    n = canonical_name(name)
    if n in config.allowed_names:
        return True
    return any(n == s or n.endswith("." + s) for s in config.allowed_name_suffixes)


def validate_name(config: Config, name: str) -> str:
    n = canonical_name(name)
    if not n or not DNS_NAME_RE.fullmatch(n):
        raise DefenseError(f"Invalid DNS record name: {name!r}")
    if not (n == config.zone_name or n.endswith("." + config.zone_name)):
        raise DefenseError(f"Record is outside configured zone {config.zone_name}: {n}")
    if n == config.zone_name and not config.allow_apex_changes:
        raise DefenseError("Apex changes are disabled by configuration")
    if "*" in n and not config.allow_wildcards:
        raise DefenseError("Wildcard changes are disabled by configuration")
    if not name_is_allowed(config, n):
        raise DefenseError(f"Record name is not allowlisted: {n}")
    return n


def validate_type(config: Config, record_type: str) -> str:
    rtype = record_type.upper()
    if rtype not in SUPPORTED_TYPES:
        raise DefenseError(f"Unsupported DNS record type: {rtype}")
    if rtype not in config.allowed_types:
        raise DefenseError(f"DNS record type is not allowlisted: {rtype}")
    if rtype in SENSITIVE_TYPES and not config.allow_sensitive_types:
        raise DefenseError(f"Sensitive DNS type {rtype} is disabled by configuration")
    return rtype


def validate_content(record_type: str, content: str) -> str:
    content = str(content).strip()
    if not content:
        raise DefenseError("Record content cannot be empty")
    if record_type == "A":
        try:
            ipaddress.IPv4Address(content)
        except ipaddress.AddressValueError as exc:
            raise DefenseError(f"Invalid IPv4 address: {content}") from exc
    elif record_type == "AAAA":
        try:
            ipaddress.IPv6Address(content)
        except ipaddress.AddressValueError as exc:
            raise DefenseError(f"Invalid IPv6 address: {content}") from exc
    elif record_type in {"CNAME", "NS", "PTR"}:
        target = canonical_name(content)
        if not DNS_NAME_RE.fullmatch(target):
            raise DefenseError(f"Invalid DNS target: {content}")
        content = target
    return content


def normalize_record_input(config: Config, raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise DefenseError("Each record must be a JSON object")
    rtype = validate_type(config, str(raw.get("type", "")))
    name = validate_name(config, str(raw.get("name", "")))
    content = validate_content(rtype, str(raw.get("content", "")))
    ttl = int(raw.get("ttl", config.default_ttl))
    validate_ttl(ttl)

    result: dict[str, Any] = {
        "type": rtype,
        "name": name,
        "content": content,
        "ttl": ttl,
    }

    if "proxied" in raw:
        if rtype not in PROXY_CAPABLE_TYPES and raw["proxied"]:
            raise DefenseError(f"{rtype} records cannot be proxied")
        result["proxied"] = bool(raw["proxied"])

    if "priority" in raw and raw["priority"] is not None:
        result["priority"] = int(raw["priority"])

    if "data" in raw and raw["data"] is not None:
        if not isinstance(raw["data"], dict):
            raise DefenseError("record.data must be a JSON object")
        result["data"] = raw["data"]

    if "comment" in raw and raw["comment"] is not None:
        comment = str(raw["comment"])
        if len(comment) > 100:
            raise DefenseError("Record comment exceeds 100 characters")
        if config.require_comment_prefix and not comment.startswith(config.require_comment_prefix):
            raise DefenseError(
                f"Record comment must begin with {config.require_comment_prefix!r}"
            )
        result["comment"] = comment

    if "tags" in raw and raw["tags"] is not None:
        if not isinstance(raw["tags"], list) or not all(isinstance(x, str) for x in raw["tags"]):
            raise DefenseError("record.tags must be an array of strings")
        result["tags"] = raw["tags"]

    return result


class CloudflareClient:
    def __init__(self, config: Config):
        token = os.environ.get(config.token_env)
        if not token:
            raise DefenseError(
                f"Environment variable {config.token_env} is not set"
            )
        self.config = config
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": config.user_agent,
        })

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        url = API_BASE + path
        last_error: Optional[Exception] = None
        for attempt in range(self.config.retries + 1):
            try:
                response = self.session.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    timeout=self.config.request_timeout_seconds,
                )
                if response.status_code == 429 or 500 <= response.status_code < 600:
                    if attempt < self.config.retries:
                        time.sleep(min(2 ** attempt, 8))
                        continue
                try:
                    payload = response.json()
                except ValueError as exc:
                    raise DefenseError(
                        f"Cloudflare returned HTTP {response.status_code} with non-JSON data"
                    ) from exc
                if not response.ok or not payload.get("success", False):
                    errors = payload.get("errors") or []
                    messages = "; ".join(
                        f"{e.get('code', '?')}: {e.get('message', 'unknown error')}"
                        for e in errors
                    ) or response.text[:300]
                    raise DefenseError(
                        f"Cloudflare API {method} {path} failed "
                        f"(HTTP {response.status_code}): {messages}"
                    )
                return payload
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_error = exc
                if attempt < self.config.retries:
                    time.sleep(min(2 ** attempt, 8))
                    continue
                break
        raise DefenseError(f"Cloudflare API connection failed: {last_error}")

    def verify_token(self) -> dict[str, Any]:
        return self.request("GET", "/user/tokens/verify").get("result", {})

    def resolve_zone_id(self) -> str:
        if self.config.zone_id:
            payload = self.request("GET", f"/zones/{self.config.zone_id}")
            zone = payload.get("result") or {}
            if canonical_name(zone.get("name", "")) != self.config.zone_name:
                raise DefenseError(
                    "Configured zone_id does not match configured zone_name"
                )
            return self.config.zone_id

        payload = self.request(
            "GET", "/zones", params={"name": self.config.zone_name, "status": "active"}
        )
        zones = payload.get("result") or []
        exact = [z for z in zones if canonical_name(z.get("name", "")) == self.config.zone_name]
        if len(exact) != 1:
            raise DefenseError(
                f"Expected one active zone named {self.config.zone_name}; found {len(exact)}"
            )
        return str(exact[0]["id"])

    def list_records(self, zone_id: str) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        page = 1
        while True:
            payload = self.request(
                "GET",
                f"/zones/{zone_id}/dns_records",
                params={"page": page, "per_page": 5000, "order": "name", "direction": "asc"},
            )
            records.extend(payload.get("result") or [])
            info = payload.get("result_info") or {}
            total_pages = int(info.get("total_pages") or 1)
            if page >= total_pages:
                break
            page += 1
        return records

    def create_record(self, zone_id: str, record: dict[str, Any]) -> dict[str, Any]:
        return self.request(
            "POST", f"/zones/{zone_id}/dns_records", json_body=record
        ).get("result", {})

    def patch_record(
        self, zone_id: str, record_id: str, record: dict[str, Any]
    ) -> dict[str, Any]:
        return self.request(
            "PATCH",
            f"/zones/{zone_id}/dns_records/{record_id}",
            json_body=record,
        ).get("result", {})

    def delete_record(self, zone_id: str, record_id: str) -> dict[str, Any]:
        return self.request(
            "DELETE", f"/zones/{zone_id}/dns_records/{record_id}"
        ).get("result", {})


def public_record(record: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "id", "type", "name", "content", "ttl", "proxied", "proxiable",
        "priority", "data", "comment", "tags", "created_on", "modified_on"
    )
    return {k: copy.deepcopy(record[k]) for k in fields if k in record}


def comparable_record(record: dict[str, Any]) -> dict[str, Any]:
    fields = ("type", "name", "content", "ttl", "proxied", "priority", "data", "comment", "tags")
    result = {k: copy.deepcopy(record[k]) for k in fields if k in record}
    result["name"] = canonical_name(result["name"])
    result["type"] = result["type"].upper()
    return result


def key_of(record: dict[str, Any]) -> tuple[str, str]:
    return canonical_name(record["name"]), str(record["type"]).upper()


def exact_identity(record: dict[str, Any]) -> tuple[str, str, str]:
    return (
        canonical_name(record["name"]),
        str(record["type"]).upper(),
        str(record.get("content", "")),
    )


def make_backup(
    config: Config,
    zone_id: str,
    records: list[dict[str, Any]],
    *,
    reason: str,
    output: Optional[Path] = None,
) -> Path:
    data = {
        "format": BACKUP_FORMAT,
        "tool_version": TOOL_VERSION,
        "created_at": utc_now(),
        "created_by_host": socket.gethostname(),
        "zone_name": config.zone_name,
        "zone_id": zone_id,
        "reason": reason,
        "records": [public_record(r) for r in records],
    }
    data["records_sha256"] = sha256_json(data["records"])
    if output is None:
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        output = config.backup_dir / f"{config.zone_name}-{stamp}.json"
    atomic_write_json(output, data)
    audit(
        config,
        "backup_created",
        path=str(output),
        reason=reason,
        zone_name=config.zone_name,
        record_count=len(records),
        records_sha256=data["records_sha256"],
    )
    return output


def load_and_validate_backup(config: Config, path: Path, zone_id: str) -> dict[str, Any]:
    data = load_json(path)
    if data.get("format") != BACKUP_FORMAT:
        raise DefenseError("Not a cf-dns-defense backup")
    if canonical_name(data.get("zone_name", "")) != config.zone_name:
        raise DefenseError("Backup zone_name does not match configured zone")
    if str(data.get("zone_id", "")) != zone_id:
        raise DefenseError("Backup zone_id does not match configured zone")
    records = data.get("records")
    if not isinstance(records, list):
        raise DefenseError("Backup records field is invalid")
    if data.get("records_sha256") != sha256_json(records):
        raise DefenseError("Backup integrity check failed")
    return data


def diff_records(
    current: list[dict[str, Any]],
    desired: list[dict[str, Any]],
    *,
    delete_missing: bool,
) -> list[dict[str, Any]]:
    """
    Match primarily by name+type. Multiple records with the same name+type are
    matched by exact content first; unmatched desired records are creates and
    unmatched current records are deletes only when delete_missing is enabled.
    """
    operations: list[dict[str, Any]] = []
    current_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    desired_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for r in current:
        current_groups.setdefault(key_of(r), []).append(r)
    for r in desired:
        desired_groups.setdefault(key_of(r), []).append(r)

    all_keys = sorted(set(current_groups) | set(desired_groups))
    for key in all_keys:
        cur = list(current_groups.get(key, []))
        des = list(desired_groups.get(key, []))

        used_cur: set[int] = set()
        used_des: set[int] = set()

        for di, d in enumerate(des):
            for ci, c in enumerate(cur):
                if ci in used_cur:
                    continue
                if exact_identity(c) == exact_identity(d):
                    used_cur.add(ci)
                    used_des.add(di)
                    if comparable_record(c) != comparable_record(d):
                        operations.append({
                            "action": "update",
                            "record_id": c["id"],
                            "before": public_record(c),
                            "after": d,
                        })
                    break

        remaining_cur = [(i, c) for i, c in enumerate(cur) if i not in used_cur]
        remaining_des = [(i, d) for i, d in enumerate(des) if i not in used_des]

        if len(remaining_cur) == 1 and len(remaining_des) == 1:
            _, c = remaining_cur[0]
            _, d = remaining_des[0]
            operations.append({
                "action": "update",
                "record_id": c["id"],
                "before": public_record(c),
                "after": d,
            })
            remaining_cur = []
            remaining_des = []

        for _, d in remaining_des:
            operations.append({"action": "create", "after": d})

        if delete_missing:
            for _, c in remaining_cur:
                operations.append({
                    "action": "delete",
                    "record_id": c["id"],
                    "before": public_record(c),
                })

    return operations


def validate_operation(config: Config, op: dict[str, Any]) -> None:
    action = op.get("action")
    if action not in {"create", "update", "delete"}:
        raise DefenseError(f"Invalid action in plan: {action!r}")
    target = op.get("after") if action in {"create", "update"} else op.get("before")
    if not isinstance(target, dict):
        raise DefenseError(f"Operation {action} lacks record data")

    validate_name(config, str(target.get("name", "")))
    validate_type(config, str(target.get("type", "")))

    if action == "delete" and not config.allow_delete:
        raise DefenseError("Deletion is disabled by configuration")

    if action == "update":
        before = op.get("before") or {}
        before_proxied = before.get("proxied")
        after_proxied = target.get("proxied", before_proxied)
        if before_proxied != after_proxied and not config.allow_proxy_changes:
            raise DefenseError("Proxy-state changes are disabled by configuration")


def print_operations(ops: list[dict[str, Any]]) -> None:
    if not ops:
        print("No changes.")
        return
    for index, op in enumerate(ops, 1):
        action = op["action"].upper()
        record = op.get("after") or op.get("before") or {}
        name = record.get("name", "?")
        rtype = record.get("type", "?")
        content = record.get("content", "")
        print(f"{index:>3}. {action:<6} {rtype:<6} {name} -> {content}")
        if action == "UPDATE":
            before = comparable_record(op["before"])
            after = comparable_record(op["after"])
            changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
            print(f"     fields: {', '.join(changed)}")


def enforce_change_limit(config: Config, ops: list[dict[str, Any]]) -> None:
    if len(ops) > config.max_changes_per_run:
        raise DefenseError(
            f"Plan contains {len(ops)} changes, exceeding configured "
            f"max_changes_per_run={config.max_changes_per_run}"
        )


def execute_operations(
    client: CloudflareClient,
    config: Config,
    zone_id: str,
    ops: list[dict[str, Any]],
    *,
    reason: str,
) -> None:
    enforce_change_limit(config, ops)
    for op in ops:
        validate_operation(config, op)

    current = client.list_records(zone_id)
    backup_path = make_backup(
        config, zone_id, current, reason=f"automatic pre-change backup: {reason}"
    )
    audit(
        config,
        "change_set_started",
        reason=reason,
        backup_path=str(backup_path),
        operation_count=len(ops),
        operations=ops,
    )

    completed = 0
    try:
        for op in ops:
            action = op["action"]
            if action == "create":
                result = client.create_record(zone_id, op["after"])
            elif action == "update":
                result = client.patch_record(zone_id, op["record_id"], op["after"])
            else:
                result = client.delete_record(zone_id, op["record_id"])
            completed += 1
            audit(
                config,
                "change_applied",
                action=action,
                record_id=result.get("id") or op.get("record_id"),
                record=op.get("after") or op.get("before"),
            )
    except Exception as exc:
        audit(
            config,
            "change_set_failed",
            reason=reason,
            completed=completed,
            total=len(ops),
            error=str(exc),
            recovery_backup=str(backup_path),
        )
        raise DefenseError(
            f"Change set failed after {completed}/{len(ops)} operations. "
            f"Recovery backup: {backup_path}. Error: {exc}"
        ) from exc

    audit(
        config,
        "change_set_completed",
        reason=reason,
        completed=completed,
        backup_path=str(backup_path),
    )
    print(f"Applied {completed} change(s).")
    print(f"Pre-change backup: {backup_path}")


def desired_from_file(config: Config, path: Path) -> tuple[list[dict[str, Any]], bool]:
    raw = load_json(path)
    if isinstance(raw, list):
        records_raw = raw
        delete_missing = False
    elif isinstance(raw, dict):
        if raw.get("format") not in {None, PLAN_FORMAT}:
            raise DefenseError("Unsupported plan format")
        records_raw = raw.get("records")
        delete_missing = bool(raw.get("delete_missing", False))
    else:
        raise DefenseError("Plan must be a JSON array or object")
    if not isinstance(records_raw, list):
        raise DefenseError("Plan records must be a JSON array")
    desired = [normalize_record_input(config, r) for r in records_raw]
    identities = [exact_identity(r) for r in desired]
    if len(identities) != len(set(identities)):
        raise DefenseError("Plan contains duplicate name/type/content records")
    return desired, delete_missing


def scoped_current_records(config: Config, all_records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for r in all_records:
        name = canonical_name(r.get("name", ""))
        rtype = str(r.get("type", "")).upper()
        if name_is_allowed(config, name) and rtype in config.allowed_types:
            if rtype not in SENSITIVE_TYPES or config.allow_sensitive_types:
                if name != config.zone_name or config.allow_apex_changes:
                    if "*" not in name or config.allow_wildcards:
                        result.append(r)
    return result


def build_upsert_ops(
    current: list[dict[str, Any]], desired_record: dict[str, Any]
) -> list[dict[str, Any]]:
    same_key = [r for r in current if key_of(r) == key_of(desired_record)]
    exact = [r for r in same_key if str(r.get("content", "")) == desired_record["content"]]
    if exact:
        record = exact[0]
        if comparable_record(record) == comparable_record(desired_record):
            return []
        return [{
            "action": "update",
            "record_id": record["id"],
            "before": public_record(record),
            "after": desired_record,
        }]
    if len(same_key) == 1:
        record = same_key[0]
        return [{
            "action": "update",
            "record_id": record["id"],
            "before": public_record(record),
            "after": desired_record,
        }]
    if len(same_key) > 1:
        raise DefenseError(
            "Multiple records share this name/type. Use an apply plan so the "
            "desired multi-value set is explicit."
        )
    return [{"action": "create", "after": desired_record}]


def restore_operations(
    config: Config,
    current_all: list[dict[str, Any]],
    backup_records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    current = scoped_current_records(config, current_all)
    desired: list[dict[str, Any]] = []
    for r in backup_records:
        try:
            desired.append(normalize_record_input(config, r))
        except DefenseError:
            # A backup may contain records outside the present allowlist.
            # Restore intentionally ignores those rather than bypassing policy.
            continue
    return diff_records(current, desired, delete_missing=True)


def parse_bool_text(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in {"true", "1", "yes", "on"}:
        return True
    if lowered in {"false", "0", "no", "off"}:
        return False
    raise argparse.ArgumentTypeError("Expected true or false")


def add_common_write_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually modify Cloudflare. Without this flag, only print the plan.",
    )
    parser.add_argument(
        "--reason",
        required=True,
        help="Reason written to the audit log and automatic backup.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Defensive, allowlisted Cloudflare DNS control utility"
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG,
        type=Path,
        help=f"Configuration JSON file (default: {DEFAULT_CONFIG})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("verify", help="Verify API token and zone access")
    list_p = sub.add_parser("list", help="List records in the configured zone")
    list_p.add_argument("--all", action="store_true", help="Include records outside the allowlist")
    list_p.add_argument("--json", action="store_true", help="Output JSON")

    backup_p = sub.add_parser("backup", help="Back up all zone DNS records")
    backup_p.add_argument("--output", type=Path)
    backup_p.add_argument("--reason", default="manual backup")

    upsert = sub.add_parser("upsert", help="Create or update one allowlisted record")
    upsert.add_argument("--type", required=True)
    upsert.add_argument("--name", required=True)
    upsert.add_argument("--content", required=True)
    upsert.add_argument("--ttl", type=int)
    upsert.add_argument("--proxied", type=parse_bool_text)
    upsert.add_argument("--priority", type=int)
    upsert.add_argument("--comment")
    add_common_write_flags(upsert)

    apply_p = sub.add_parser("apply", help="Reconcile allowlisted records with a JSON plan")
    apply_p.add_argument("plan", type=Path)
    apply_p.add_argument(
        "--delete-missing",
        action="store_true",
        help="Delete allowlisted current records missing from the plan; config must permit deletion.",
    )
    add_common_write_flags(apply_p)

    delete_p = sub.add_parser("delete", help="Delete one exact allowlisted record")
    delete_p.add_argument("--type", required=True)
    delete_p.add_argument("--name", required=True)
    delete_p.add_argument("--content", required=True)
    delete_p.add_argument(
        "--confirm-delete",
        required=True,
        help='Must exactly equal "DELETE <fqdn> <type>"',
    )
    add_common_write_flags(delete_p)

    proxy_p = sub.add_parser("proxy", help="Toggle proxying for one exact record")
    proxy_p.add_argument("--type", required=True, choices=sorted(PROXY_CAPABLE_TYPES))
    proxy_p.add_argument("--name", required=True)
    proxy_p.add_argument("--content", required=True)
    proxy_p.add_argument("--enabled", required=True, type=parse_bool_text)
    add_common_write_flags(proxy_p)

    restore_p = sub.add_parser("restore", help="Restore allowlisted records from a backup")
    restore_p.add_argument("backup", type=Path)
    restore_p.add_argument(
        "--confirm-restore",
        required=True,
        help='Must exactly equal "RESTORE <zone-name>"',
    )
    add_common_write_flags(restore_p)

    return parser


def main() -> int:
    args = build_parser().parse_args()
    config = read_config(args.config)
    client = CloudflareClient(config)

    try:
        if args.command == "verify":
            token = client.verify_token()
            if token.get("status") != "active":
                raise DefenseError(f"Token status is {token.get('status')!r}, not active")
            zone_id = client.resolve_zone_id()
            client.list_records(zone_id)
            print(f"Token: {token.get('status', 'unknown')}")
            print(f"Zone:  {config.zone_name}")
            print(f"ID:    {zone_id}")
            print("DNS access: OK")
            audit(config, "verification_succeeded", zone_id=zone_id)
            return 0

        zone_id = client.resolve_zone_id()
        records = client.list_records(zone_id)

        if args.command == "list":
            visible = records if args.all else scoped_current_records(config, records)
            if args.json:
                print(json.dumps([public_record(r) for r in visible], indent=2, sort_keys=True))
            else:
                for r in visible:
                    proxied = "proxied" if r.get("proxied") else "dns-only"
                    print(
                        f"{r.get('type', ''):<6} {r.get('name', ''):<45} "
                        f"{str(r.get('content', '')):<45} ttl={r.get('ttl')} {proxied}"
                    )
                print(f"{len(visible)} record(s)")
            return 0

        if args.command == "backup":
            path = make_backup(
                config, zone_id, records, reason=args.reason, output=args.output
            )
            print(path)
            return 0

        if args.command == "upsert":
            raw: dict[str, Any] = {
                "type": args.type,
                "name": args.name,
                "content": args.content,
            }
            if args.ttl is not None:
                raw["ttl"] = args.ttl
            if args.proxied is not None:
                raw["proxied"] = args.proxied
            if args.priority is not None:
                raw["priority"] = args.priority
            if args.comment is not None:
                raw["comment"] = args.comment
            desired = normalize_record_input(config, raw)
            ops = build_upsert_ops(records, desired)

        elif args.command == "apply":
            desired, file_delete_missing = desired_from_file(config, args.plan)
            delete_missing = bool(args.delete_missing or file_delete_missing)
            if delete_missing and not config.allow_delete:
                raise DefenseError("Plan requests deletion, but config.allow_delete is false")
            current = scoped_current_records(config, records)
            ops = diff_records(current, desired, delete_missing=delete_missing)

        elif args.command == "delete":
            name = validate_name(config, args.name)
            rtype = validate_type(config, args.type)
            content = validate_content(rtype, args.content)
            expected = f"DELETE {name} {rtype}"
            if args.confirm_delete != expected:
                raise DefenseError(f"Confirmation mismatch. Expected: {expected!r}")
            matches = [
                r for r in records
                if canonical_name(r.get("name", "")) == name
                and str(r.get("type", "")).upper() == rtype
                and str(r.get("content", "")) == content
            ]
            if len(matches) != 1:
                raise DefenseError(f"Expected one exact matching record; found {len(matches)}")
            ops = [{
                "action": "delete",
                "record_id": matches[0]["id"],
                "before": public_record(matches[0]),
            }]

        elif args.command == "proxy":
            if not config.allow_proxy_changes:
                raise DefenseError("Proxy-state changes are disabled by configuration")
            name = validate_name(config, args.name)
            rtype = validate_type(config, args.type)
            content = validate_content(rtype, args.content)
            matches = [
                r for r in records
                if canonical_name(r.get("name", "")) == name
                and str(r.get("type", "")).upper() == rtype
                and str(r.get("content", "")) == content
            ]
            if len(matches) != 1:
                raise DefenseError(f"Expected one exact matching record; found {len(matches)}")
            before = matches[0]
            after = comparable_record(before)
            after["proxied"] = args.enabled
            after = normalize_record_input(config, after)
            ops = [] if comparable_record(before) == after else [{
                "action": "update",
                "record_id": before["id"],
                "before": public_record(before),
                "after": after,
            }]

        elif args.command == "restore":
            expected = f"RESTORE {config.zone_name}"
            if args.confirm_restore != expected:
                raise DefenseError(f"Confirmation mismatch. Expected: {expected!r}")
            if not config.allow_delete:
                raise DefenseError(
                    "Restore reconciliation may delete records; config.allow_delete must be true"
                )
            backup = load_and_validate_backup(config, args.backup, zone_id)
            ops = restore_operations(config, records, backup["records"])

        else:
            raise DefenseError(f"Unknown command: {args.command}")

        enforce_change_limit(config, ops)
        for op in ops:
            validate_operation(config, op)

        print_operations(ops)
        if not ops:
            return 0

        if not args.execute:
            print("\nDRY RUN: no Cloudflare changes were made. Add --execute to apply.")
            audit(
                config,
                "dry_run",
                command=args.command,
                reason=args.reason,
                operation_count=len(ops),
                operations=ops,
            )
            return 0

        execute_operations(
            client, config, zone_id, ops, reason=args.reason
        )
        return 0

    except DefenseError as exc:
        try:
            audit(config, "error", command=getattr(args, "command", None), error=str(exc))
        except Exception:
            pass
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
