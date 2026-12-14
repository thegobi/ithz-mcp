"""Verify old event bytes without rewriting them. New metadata lives in the manifest."""
from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from typing import Any

from .hashing import stable_json_hash
from .observability import now

EVENT_SCHEMA = "ithz_mcp_memory_event_v1"
CHAIN = "append_receipts_v1"
HEX = re.compile(r"[a-f0-9]{64}")


class OperationConflict(ValueError):
    pass


def strict_value(value: Any, depth: int = 0):
    """JSON adapters must reject unpaired escapes even in member names."""
    if depth > 64:
        raise ValueError("JSON nesting limit exceeded")
    if isinstance(value, str):
        value.encode("utf-8", "strict")
    elif isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON keys must be strings")
            key.encode("utf-8", "strict")
            strict_value(child, depth + 1)
    elif isinstance(value, (list, tuple)):
        for child in value:
            strict_value(child, depth + 1)
    elif type(value) is float and not math.isfinite(value):
        raise ValueError("invalid JSON number")
    elif value is not None and type(value) not in (int, float, bool):
        raise ValueError("unsupported JSON value")
    return value


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def loads(value: bytes | str):
    text = value.decode("utf-8-sig", "strict") if isinstance(value, bytes) else value
    return strict_value(json.loads(text, object_pairs_hook=_unique))


def rows(data: bytes):
    values = [loads(line) for line in data.decode("utf-8-sig", "strict").split("\n") if line.strip()]
    if not all(isinstance(value, dict) for value in values):
        raise ValueError("invalid JSONL row")
    return values


def append_bytes(raw: bytes, addition: bytes) -> bytes:
    if not addition:
        return raw
    return raw + (b"\n" if raw and not raw.endswith(b"\n") else b"") + addition


def content_hash(event: dict, *, empty_metadata: bool = False) -> str:
    fields = {k: event.get(k) for k in ("kind", "source", "tags", "text", "metadata")}
    if empty_metadata:
        fields["metadata"] = {}
    git = event.get("git")
    fields["git"] = ({k: git.get(k) for k in ("available", "git_branch", "git_commit_hash", "git_commit_subject")}
                     if isinstance(git, dict) else None)
    return stable_json_hash(fields)


def event_errors(event: dict, position: int, prior: set[str] | dict[str, Any]) -> list[str]:
    errors = []
    eid = event.get("event_id")
    if event.get("schema") != EVENT_SCHEMA:
        return ["unsupported_event_schema"]
    if eid != f"evt_{position:06d}":
        errors.append("event_sequence_invalid")
    if (not all(isinstance(event.get(k), str) and event[k].strip() for k in ("text", "source", "kind"))
            or not isinstance(event.get("tags"), list) or not all(isinstance(t, str) for t in event["tags"])
            or ("git" in event and not isinstance(event["git"], dict))
            or ("metadata" in event and not isinstance(event["metadata"], dict))):
        errors.append("invalid_event_shape")
    digest = event.get("semantic_event_hash")
    if content_hash(event) != digest:
        # Early V1 writers hashed {} but omitted empty metadata in storage.
        if "metadata" in event or content_hash(event, empty_metadata=True) != digest:
            errors.append("event_content_hash_invalid")
    edges = event.get("supersedes")
    if edges is not None:
        edges = [edges] if isinstance(edges, str) else edges
        if (not isinstance(edges, list) or not all(isinstance(e, str) and e in prior for e in edges)
                or len(set(edges)) != len(edges)):
            errors.append("invalid_supersession_edge")
    return errors


def operation_id(value: str | None) -> str:
    if value is None:
        return uuid.uuid4().hex
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}", value):
        raise ValueError("invalid operation_id")
    return value


def request_digest(specs, extra, manifest, git):
    return stable_json_hash({"events": specs, "include_git": bool(git), "manifest": manifest or {},
                            "extras": {key: hashlib.sha256(data).hexdigest() for key, data in (extra or {}).items()}})


def digest_id(oid):
    return hashlib.sha256(oid.encode("ascii")).hexdigest()


def validate_manifest(manifest: dict, events: list[dict], raw: bytes) -> dict:
    if manifest.get("schema") != "ithz_mcp_native_archive_v1":
        raise ValueError("unsupported_archive_manifest")
    if type(manifest.get("memory_event_count", 0)) is not int or manifest.get("memory_event_count", 0) != len(events):
        raise ValueError("manifest_event_count_invalid")
    if any(e.get("schema") != EVENT_SCHEMA for e in events):
        raise ValueError("unsupported_event_schema")
    chain = manifest.get(CHAIN, [])
    if not isinstance(chain, list):
        raise ValueError("invalid_append_receipts")
    found = {}
    tail, parent = None, None
    for item in chain:
        if not isinstance(item, dict):
            raise ValueError("invalid_append_receipt")
        key = item.get("id_hash")
        first, last = item.get("first"), item.get("last")
        if (type(first) is not int or type(last) is not int or not 1 <= first <= last <= len(events)
                or (tail is not None and first != tail + 1) or item.get("parent") != parent
                or not all(isinstance(item.get(k), str) and HEX.fullmatch(item[k]) for k in
                           ("id_hash", "request_hash", "source_generation", "events_hash", "hash"))
                or key in found or stable_json_hash(events[first-1:last]) != item.get("events_hash")
                or stable_json_hash({k: v for k, v in item.items() if k != "hash"}) != item["hash"]):
            raise ValueError("invalid_append_receipt")
        found[key] = item
        tail, parent = last, item["hash"]
    if chain or "history_sha256" in manifest:
        if not chain or tail != len(events) or hashlib.sha256(raw).hexdigest() != manifest.get("history_sha256"):
            raise ValueError("history_commitment_invalid")
    return found


def record(manifest, oid, request_hash, source, events, raw, additions, *, imported_id=None, recorded_utc=None, checkpoint=None):
    chain = manifest.setdefault(CHAIN, [])
    item = {"id_hash": imported_id or digest_id(oid), "request_hash": request_hash, "source_generation": source,
            "first": len(events) - len(additions) + 1, "last": len(events), "recorded_utc": recorded_utc or now(),
            "events_hash": stable_json_hash(additions), "parent": chain[-1]["hash"] if chain else None}
    if checkpoint is not None:
        item["checkpoint"] = checkpoint
    item["hash"] = stable_json_hash(item)
    chain.append(item)
    manifest["history_sha256"] = hashlib.sha256(raw).hexdigest()
    return item


def prompt_high_water(rows, floor=0):
    """IDs can have holes when a local-only row was excluded from team history."""
    if type(floor) is not int or floor < 0:
        raise ValueError("invalid_prompt_high_water")
    seen = set()
    for row in rows:
        key = row.get("record_id")
        if not isinstance(key, str) or not re.fullmatch(r"pr_\d{6,12}", key, re.ASCII) or key in seen:
            raise ValueError("invalid_or_duplicate_prompt_id")
        suffix = key[3:]
        if (not int(suffix) or f"{int(suffix):06d}" != suffix or
                row.get("prompt_id") != "prompt_" + suffix or row.get("response_id") != "response_" + suffix):
            raise ValueError("prompt_identity_mismatch")
        seen.add(key)
        floor = max(floor, int(suffix))
    return floor
