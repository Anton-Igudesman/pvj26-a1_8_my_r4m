"""Baseline schema, integrity, import, and comparison logic."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
import os
from tempfile import NamedTemporaryFile

from .resolver import QTYPE, canonical_name

SCHEMA = "dns-guardian/v1"

class BaselineError(ValueError):
    pass

def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

def _payload(document: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value for key,
        value in document.items() if key != "integrity"
    }

def seal(
    document: dict[str, Any],
    key: bytes | None = None
) -> dict[str, Any]:
    document = dict(document)
    payload = _canonical_bytes(_payload(document))
    
    if key is None:
        integrity = {
            "algorithm": "sha256", 
            "digest": hashlib.sha256(payload).hexdigest()
        }
    else:
        integrity = {"algorithm": "hmac-sha256", "digest": hmac.new(key, payload, hashlib.sha256).hexdigest()}
    
    document["integrity"] = integrity
    
    return document

def verify(document: dict[str, Any], key: bytes | None = None) -> None:
    integrity = document.get("integrity")
    
    if not isinstance(integrity, dict) or not isinstance(integrity.get("digest"), str):
        raise BaselineError("baseline has no integrity seal")
    
    algorithm = integrity.get("algorithm")
    
    if algorithm == "hmac-sha256" and key is None:
        raise BaselineError("baseline is HMAC-signed; provide --hmac-key-file")
    
    expected = seal(_payload(document), key if algorithm == "hmac-sha256" else None)["integrity"]
    
    if algorithm not in ("sha256", "hmac-sha256") or not hmac.compare_digest(integrity["digest"], expected["digest"]):
        raise BaselineError("baseline integrity check failed")

def _record_identity(record: dict[str, Any]) -> tuple[str, str, str]:
    return (record["name"], record["type"], record["value"])

def normalize_observation(observation: dict[str, Any]) -> dict[str, Any]:
    result = {
        "name": canonical_name(str(observation["name"])),
        "type": str(observation["type"]).upper(),
        "rcode": str(observation.get("rcode", "NOERROR")).upper(),
        "answers": [],
    }
    if result["type"] not in QTYPE:
        raise BaselineError(f"unsupported query type: {result['type']}")
    
    if not isinstance(observation.get("answers", []), list):
        raise BaselineError("answers must be a list")
    unique: dict[tuple[str, str, str], dict[str, str]] = {}
    
    for item in observation.get("answers", []):
        if not isinstance(item, dict):
            raise BaselineError("each answer must be an object")
        
        record = {
            "name": canonical_name(str(item["name"])),
            "type": str(item["type"]).upper(),
            "value": str(item["value"]),
        }
        
        unique[_record_identity(record)] = record
    result["answers"] = sorted(unique.values(), key=_record_identity)
    
    if observation.get("require_ad") is True:
        result["require_ad"] = True
    
    return result

def build(observations: Iterable[dict[str, Any]], resolvers: list[str], key: bytes | None = None) -> dict[str, Any]:
    queries = sorted((normalize_observation(item) for item in observations), key=lambda item: (item["name"], item["type"]))
    
    if not queries:
        raise BaselineError("cannot create an empty baseline")
    keys = [(item["name"], item["type"]) for item in queries]
    
    if len(keys) != len(set(keys)):
        raise BaselineError("baseline contains duplicate name/type queries")
    
    document = {
        "schema": SCHEMA,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "resolvers": sorted(set(resolvers)),
        "queries": queries,
    }
    
    return seal(document, key)

def validate(document: Any, key: bytes | None = None) -> dict[str, Any]:
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise BaselineError(f"unsupported baseline schema (expected {SCHEMA})")
    
    verify(document, key)
    
    if not isinstance(document.get("queries"), list) or not isinstance(document.get("resolvers"), list):
        raise BaselineError("invalid baseline structure")
    
    normalized = [normalize_observation(item) for item in document["queries"]]
    keys = [(item["name"], item["type"]) for item in normalized]
    
    if len(keys) != len(set(keys)):
        raise BaselineError("baseline contains duplicate name/type queries")
    
    return document

def load(path: str | Path, key: bytes | None = None) -> dict[str, Any]:
    
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    
    return validate(document, key)

def save(
    document: dict[str, Any],
    path: str | Path
) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    # Finish JSON conversion before touching any file on disk
    formatted_document = json.dumps(
        document,
        indent=2,
        sort_keys=True
    ) + "\n"

    temporary_path: Path | None = None

    try:
        # Keep the temporary file beside the target so replacement stays atomic
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            delete=False
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(formatted_document)

            # Push Python's buffered content to the operating system before swapping files
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        # Limit baseline modification to the account running DNS Guardian
        temporary_path.chmod(0o600)

        # Readers see either the previous complete file or the new complete file
        os.replace(temporary_path, target)

    except OSError:
        # Remove an unfinished temporary file while preserving the trusted baseline
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

        raise

def import_document(source: str | Path, key: bytes | None = None) -> dict[str, Any]:
    """Import either a Guardian baseline or a simple standing JSON document.

    Standing JSON may be a list of {name,type,answers,rcode?} observations, or
    an object containing that list under ``queries``.
    """
    try:
        raw = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"cannot import {source}: {exc}") from exc
    
    if isinstance(raw, dict) and raw.get("schema") == SCHEMA:
        validate(raw, key)
        return seal(_payload(raw), key)
    
    observations = raw.get("queries") if isinstance(raw, dict) else raw
    
    if not isinstance(observations, list):
        raise BaselineError("standing JSON must be a list or an object with a queries list")
    
    resolvers = raw.get(
        "resolvers",
        ["imported-standing"]) if isinstance(raw, dict) else ["imported-standing"]
    
    return build(observations,
                [str(item) for item in resolvers],
                key
                )

def compare(expected: dict[str, Any], observed: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    
    if observed.get("error"):
        return [{"kind": "query_error", "detail": observed["error"]}]
    
    actual = normalize_observation(observed)
    
    if expected["rcode"] != actual["rcode"]:
        changes.append({"kind": "rcode_changed", "expected": expected["rcode"], "observed": actual["rcode"]})
    
    expected_answers = {_record_identity(item) for item in expected["answers"]}
    actual_answers = {_record_identity(item) for item in actual["answers"]}
    
    for record in sorted(expected_answers - actual_answers):
        changes.append({"kind": "answer_missing", "answer": {"name": record[0], "type": record[1], "value": record[2]}})
    
    for record in sorted(actual_answers - expected_answers):
        changes.append({"kind": "answer_unexpected", "answer": {"name": record[0], "type": record[1], "value": record[2]}})
    
    if expected.get("require_ad") and not observed.get("flags", {}).get("ad", False):
        changes.append({"kind": "dnssec_ad_missing"})
    
    return changes
