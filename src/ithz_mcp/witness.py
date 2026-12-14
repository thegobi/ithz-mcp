"""External Ed25519 history witness. The proposer can prepare, never sign.

Clients must obtain project identity, verifying key and latest head from the
independent operator. A chain stored beside an archive is not a trusted pin.
"""
from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

from . import generations, history, verification
from .canonical_json import dumps
from .hashing import stable_json_hash

LEGACY = "ithz.witness.v1"
VERSION = "ithz.witness.v2"
DOMAIN = b"ithz:history-witness:v2\0"
PROJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
ZERO = "0"*64


def signed_bytes(body):
    if not isinstance(body, dict) or body.get("schema") not in (VERSION, LEGACY):
        raise ValueError("invalid_witness_version")
    domain = DOMAIN if body["schema"] == VERSION else b"ithz:history-witness:v1\0"
    return domain + dumps(history.strict_value(body)).encode("utf-8")


def verify_ed25519(public_key_hex, payload, signature):
    """No fallback verifier or shared secret if the crypto backend is missing."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:
        raise ValueError("verifier_unavailable") from exc
    if not isinstance(public_key_hex, str) or not verification.SHA.fullmatch(public_key_hex):
        raise ValueError("invalid_verifier_key")
    if not isinstance(signature, str) or len(signature) != 88:
        raise ValueError("invalid_signature")
    try:
        encoded = base64.b64decode(signature, validate=True)
        if len(encoded) != 64 or base64.b64encode(encoded).decode() != signature:
            raise ValueError("noncanonical_signature")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(encoded, payload)
    except (ValueError, InvalidSignature, TypeError) as exc:
        raise ValueError("invalid_signature") from exc


def _streams(files, schema=VERSION):
    from . import native_archive_store as store
    from .instruction_memory import INSTRUCTION_LOG_PATHS
    logs = (store.EVENT_LOG_PATH, store.PROMPT_LOG_PATH, *INSTRUCTION_LOG_PATHS.values(),
            "zones/cross_zone_events.jsonl")
    if schema == VERSION:
        logs += (store.WORKFLOW_PROMPT_LOG_PATH,)
    return {path: files.get(path, b"") for path in logs}


def _fixed(files, count):
    from . import native_archive_store as store
    fields = {"index.json", "context_units.jsonl", "project.md", "scan.json", store.SOURCE_SEARCH_INDEX_PATH}
    return stable_json_hash({key: hashlib.sha256(data).hexdigest() for key, data in files.items()
                             if key in fields or key.startswith("source/") or
                             (re.fullmatch(r"snapshots/snapshot_[0-9]+\.json", key)
                              and int(key.rsplit("_", 1)[1][:-5]) <= count)})


def _body(files, generation, project_id, sequence, previous, schema=VERSION):
    if (not isinstance(project_id, str) or not PROJECT.fullmatch(project_id) or
            type(sequence) is not int or sequence < 1 or not verification.SHA.fullmatch(generation) or
            not verification.SHA.fullmatch(previous) or ((sequence == 1) != (previous == ZERO))):
        raise ValueError("invalid_witness_identity")
    doc = history.loads(files["manifest.json"])
    count = doc.get("snapshot_count", 0)
    if type(count) is not int or type(doc.get("memory_event_count", 0)) is not int:
        raise ValueError("invalid_witness_count")
    return {"schema": schema, "project_id": project_id, "sequence": sequence, "previous": previous,
            "generation": generation, "events": doc.get("memory_event_count", 0), "snapshots": count,
            "fixed_sha256": _fixed(files, count), "receipt_count": len(doc.get(history.CHAIN, [])),
            "receipts": stable_json_hash(doc.get(history.CHAIN, [])),
            "streams": {k: {"size": len(v), "sha256": hashlib.sha256(v).hexdigest()}
                        for k, v in _streams(files, schema).items()}}


@generations.consistent
def request(project, project_id, sequence=1, previous=ZERO, native_exe=None):
    """Unsigned digest proposal. A separate custodian must verify the archive itself."""
    from . import native_archive_store as s
    pinned = generations.view(s.project_archive_path(Path(project)), s.locate_native_ithz(native_exe))
    files = pinned.inventory()
    review = verification.inspect_files(files, deep=True)
    if not review["valid"]:
        raise ValueError("archive_not_verifiable")
    return _body(files, pinned.sha, project_id, sequence, previous)


def _compare(files, generation, doc, body):
    from . import native_archive_store as s
    existing = _streams(files, body["schema"])
    keys = set(_body(files, generation, body["project_id"], body["sequence"], body["previous"]))
    if set(body) != keys or set(body["streams"]) != set(existing):
        raise ValueError("invalid_anchor_fields")
    if not verification.SHA.fullmatch(body["generation"]):
        raise ValueError("invalid_anchor_generation")
    for field in ("events", "snapshots", "receipt_count"):
        if type(body[field]) is not int or body[field] < 0:
            raise ValueError("invalid_anchor_count")
    for name, data in existing.items():
        row = body["streams"][name]
        n = row["size"]
        if type(n) is not int or not 0 <= n <= len(data):
            raise ValueError("archive_shorter_than_anchor")
        if hashlib.sha256(memoryview(data)[:n]).hexdigest() != row["sha256"]:
            raise ValueError("anchored_history_rewritten")
        if 0 < n < len(data) and data[n-1:n] != b"\n" and data[n:n+1] != b"\n":
            raise ValueError("invalid_append_boundary")
    size = body["streams"][s.EVENT_LOG_PATH]["size"]
    if len(history.rows(existing[s.EVENT_LOG_PATH][:size])) != body["events"]:
        raise ValueError("anchor_event_count_mismatch")
    receipts = doc.get(history.CHAIN, [])
    n = body["receipt_count"]
    if len(receipts) < n or stable_json_hash(receipts[:n]) != body["receipts"]:
        raise ValueError("anchored_receipts_changed")
    if (doc.get("snapshot_count", 0) < body["snapshots"] or
            _fixed(files, body["snapshots"]) != body["fixed_sha256"]):
        raise ValueError("anchored_inventory_changed")


def check(files, generation, *, project_id, public_key_hex, pinned_head, chain):
    """Verify every signed predecessor, against an independently pinned latest head."""
    if not isinstance(chain, list) or not 1 <= len(chain) <= 1024:
        raise ValueError("missing_or_excessive_anchor_history")
    if not isinstance(pinned_head, str) or not verification.SHA.fullmatch(pinned_head):
        raise ValueError("invalid_anchor_pin")
    history.strict_value(chain)
    doc = history.loads(files["manifest.json"])
    parent = ZERO
    prior = None
    for sequence, item in enumerate(chain, 1):
        if not isinstance(item, dict) or set(item) != {"body", "signature"}:
            raise ValueError("invalid_anchor_envelope")
        body = item["body"]
        verify_ed25519(public_key_hex, signed_bytes(body), item["signature"])
        if (body.get("schema") not in (VERSION, LEGACY) or body.get("project_id") != project_id
                or body.get("sequence") != sequence or body.get("previous") != parent):
            raise ValueError("anchor_chain_or_scope")
        if prior and prior["schema"] == VERSION and body["schema"] != VERSION:
            raise ValueError("anchor_scope_downgrade")
        _compare(files, generation, doc, body)
        if prior and (any(body[k] < prior[k] for k in ("events", "snapshots", "receipt_count")) or any(
                body["streams"][key]["size"] < row["size"] for key, row in prior["streams"].items())):
            raise ValueError("nonmonotonic_anchor_history")
        parent, prior = stable_json_hash(item), body
    if parent != pinned_head:
        raise ValueError("anchor_head_mismatch")
    if prior["generation"] == generation:
        if prior != _body(files, generation, project_id, len(chain), prior["previous"], prior["schema"]):
            raise ValueError("anchor_generation_mismatch")
        status = "pinned_generation"
    elif doc.get("memory_event_count", 0) > prior["events"]:
        status = "consistent_extension_unwitnessed_tail"
    else:
        raise ValueError("archive_replaced_or_unwitnessed_nonappend")
    return {"external_anchor": status, "witness_schema": prior["schema"],
            "workflow_prefix_witnessed": prior["schema"] == VERSION, "witnessed_events": prior["events"], "witness_head": pinned_head,
            "witness_chain_length": len(chain), "entire_generation_witnessed": status == "pinned_generation"}


@generations.consistent
def verify(project, *, project_id, public_key_hex, pinned_head, chain, native_exe=None):
    from . import native_archive_store as s
    pinned = generations.view(s.project_archive_path(Path(project)), s.locate_native_ithz(native_exe))
    files = pinned.inventory()
    result = verification.inspect_files(files, deep=True)
    if not result["valid"]:
        return result
    try:
        anchor = check(files, pinned.sha, project_id=project_id, public_key_hex=public_key_hex,
                       pinned_head=pinned_head, chain=chain)
        return {**result, **anchor, "generation": pinned.sha}
    except (KeyError, TypeError, ValueError, AttributeError) as err:
        code = str(err)
        return {**result, "valid": False, "external_anchor": "failed",
                "errors": [code if re.fullmatch(r"[a-z_]{3,88}", code) else "invalid_witness"]}
