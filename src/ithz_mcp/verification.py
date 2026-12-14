"""V1 integrity is separate from signed authority. No signing keys are discovered here."""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from pathlib import Path

from . import evidence, generations, history, observability
from .canonical_json import dumps, dump_pretty
from .hashing import stable_json_hash, sha256_bytes

SEAL = "inventory_commitment_v1"
MANIFEST = "manifest.json"
SHA = re.compile("[0-9a-f]{64}")


def local_digest(files, doc):
    """Cover every logical byte and the unsealed canonical manifest."""
    root = hashlib.sha256(b"ithz.inventory.v1\0")
    manifest = {k: v for k, v in doc.items() if k != SEAL}
    root.update(hashlib.sha256(dumps(manifest).encode()).digest())
    for name in sorted(files.keys() - {MANIFEST}):
        raw = name.encode()
        root.update(len(raw).to_bytes(4, "big"))
        root.update(raw)
        root.update(hashlib.sha256(files[name]).digest())
    return root.hexdigest()


def stamp(files, prior_generation):
    doc = history.loads(files[MANIFEST])
    if doc.get("schema") != "ithz_mcp_native_archive_v1":
        raise ValueError("unsupported_archive_manifest")
    doc[SEAL] = {"schema": "ithz.inventory.v1", "parent_generation": prior_generation,
                 "entry_count": len(files), "content_sha256": local_digest(files, doc)}
    doc[SEAL]["self_sha256"] = stable_json_hash(doc[SEAL])
    return dump_pretty(doc).encode()


def local_status(files):
    doc = history.loads(files[MANIFEST])
    if SEAL not in doc:
        return "legacy_unsealed"
    seal = doc[SEAL]
    if not isinstance(seal, dict):
        raise ValueError("invalid_inventory_commitment")
    parent = seal.get("parent_generation")
    if parent is not None and (not isinstance(parent, str) or not SHA.fullmatch(parent)):
        raise ValueError("invalid_inventory_parent")
    if files[MANIFEST] != stamp(files, parent):
        raise ValueError("archive_inventory_commitment_mismatch")
    return "local_consistency_only"


def prepare_update(files, changes, before):
    """No implicit rewrite of event history, even when updating projections."""
    from . import native_archive_store as store
    local_status(files)
    prior = history.loads(files[MANIFEST])
    proposed = history.loads(changes.get(MANIFEST, files[MANIFEST]))
    event_data = changes.get(store.EVENT_LOG_PATH)
    if event_data is not None:
        if not event_data.startswith(files[store.EVENT_LOG_PATH]):
            raise ValueError("historical_event_bytes_would_change")
        if event_data != files[store.EVENT_LOG_PATH]:
            if MANIFEST not in changes:
                raise ValueError("event_history_requires_manifest")
            old = prior.get(history.CHAIN, [])
            if proposed.get(history.CHAIN, [])[:len(old)] != old:
                raise ValueError("historical_receipts_would_change")
            events = history.rows(event_data)
            history.validate_manifest(proposed, events, event_data)
            if store._validate_append_only_events(events):
                raise ValueError("invalid_event_history")
    export = bool(proposed.get("merge_driver") != prior.get("merge_driver")
                  and proposed.get("merge_driver", {}).get("private_local_only_skipped"))
    for name, old in files.items():
        if name not in changes:
            continue
        if name.startswith(("context-commits/ctx_", "snapshots/snapshot_")) and name != store.SNAPSHOT_INDEX_PATH:
            if changes[name] != old:
                raise ValueError("immutable_history_entry_changed")
        if ((name.startswith("instructions/") and name.endswith(".jsonl"))
                or name == "zones/cross_zone_events.jsonl" or (name == store.PROMPT_LOG_PATH and not export)):
            if not changes[name].startswith(old):
                raise ValueError("historical_log_bytes_would_change")
    files.update(changes)
    files[MANIFEST] = stamp(files, before)
    return {**changes, MANIFEST: files[MANIFEST]}


def _workflow(files, doc):
    from . import native_archive_store as s
    from .workflow_profiles import workflow_profile_path, _profile_index, safe_workflow_id
    paths = {k for k in files if k.startswith("workflows/profiles/")}
    if not paths and s.WORKFLOW_INDEX_PATH not in files:
        if doc.get("workflow_index_hash") or doc.get("workflow_profile_count"):
            raise ValueError("missing_workflow_index")
        return
    profiles = {}
    for path in sorted(paths):
        row = history.loads(files[path])
        pid = row["profile_id"]
        if (safe_workflow_id(pid) != pid or path != workflow_profile_path(pid) or pid in profiles or
                row.get("profile_hash") != stable_json_hash({k: v for k, v in row.items() if k != "profile_hash"})):
            raise ValueError("workflow_identity_or_hash")
        profiles[pid] = row
    index = history.loads(files[s.WORKFLOW_INDEX_PATH])
    default = index["default_profile"]
    if ((default and default not in profiles) or index != _profile_index(profiles, default)
            or doc.get("workflow_profile_count", len(profiles)) != len(profiles)
            or doc.get("workflow_index_hash", index["workflow_index_hash"]) != index["workflow_index_hash"]
            or doc.get("workflow_default_profile", default) != default):
        raise ValueError("workflow_index_mismatch")
    history.rows(files.get(s.WORKFLOW_PROMPT_LOG_PATH, b""))


def _zones(files):
    if "zones/linked_zones.json" in files:
        obj = history.loads(files["zones/linked_zones.json"])
        if (obj.get("linked_zone_hash") != stable_json_hash({"zones": obj["zones"]}) or
                len({row["name"] for row in obj["zones"]}) != len(obj["zones"])):
            raise ValueError("linked_zone_digest")
    for pos, event in enumerate(history.rows(files.get("zones/cross_zone_events.jsonl", b"")), 1):
        body = {k: event[k] for k in ("target_zone", "event", "target_archive")}
        if event.get("event_id") != f"xz_{pos:06}" or event["semantic_event_hash"] != stable_json_hash(body):
            raise ValueError("cross_zone_integrity")



def _legacy_prefix(events):
    # Early untyped v1 snapshots predate verification_state and synthesis.
    rows = []
    for event in events:
        item = {k: event[k] for k in ("event_id", "kind", "source", "tags", "text", "semantic_event_hash")}
        git = event.get("git") or {}
        item["git"] = {k: git[k] for k in ("available", "git_branch", "git_commit_hash",
                                          "git_commit_short_hash", "git_commit_subject", "git_commit_ref_names") if k in git}
        rows.append(item)
    return stable_json_hash({"schema": "ithz_mcp_current_index_v1", "events": rows})


def _snapshots(files, doc, events, deep):
    from . import native_archive_store as s
    index = history.loads(files[s.SNAPSHOT_INDEX_PATH]) if s.SNAPSHOT_INDEX_PATH in files else {}
    snaps = index.get("snapshots", [])
    if (len(snaps) != doc.get("snapshot_count", 0) or
            (snaps and (doc.get("latest_snapshot_id") != snaps[-1].get("snapshot_id") or
                        index.get("snapshot_index_hash") != stable_json_hash({"snapshots": snaps})))):
        raise ValueError("snapshot_index_mismatch")
    paths = {k for k in files if k.startswith("snapshots/")} - {s.SNAPSHOT_INDEX_PATH}
    last, counts, latest = 0, Counter(), {}
    verified = 0
    for pos, summary in enumerate(snaps, 1):
        sid = f"snapshot_{pos:06}"
        path = "snapshots/" + sid + ".json"
        paths.remove(path)
        row = history.loads(files[path])
        size = row["event_count"]
        if (summary.get("snapshot_id") != sid or any(row[k] != v for k, v in summary.items()) or
                type(size) is not int or not last <= size <= len(events)):
            raise ValueError("snapshot_order_mismatch")
        keys = ("label", "event_count", "current_index_hash", "memory_synthesis_hash")
        if row.get("snapshot_hash") != stable_json_hash({k: row[k] for k in keys if k in row}):
            raise ValueError("snapshot_record_digest")
        for ev in events[last:size]:
            counts[ev["kind"]] += 1
            latest[ev["kind"]] = ev["event_id"]
        if row.get("counts_by_kind") != counts or row.get("latest_by_kind") != latest:
            raise ValueError("snapshot_counts_mismatch")
        if deep:
            expected = (_legacy_prefix(events[:size]) if "memory_synthesis_hash" not in row
                        else s._derive_current_index(events[:size])["current_index_hash"])
            if row["current_index_hash"] != expected:
                raise ValueError("snapshot_prefix_mismatch")
            verified += 1
        last = size
    if paths:
        raise ValueError("snapshot_inventory_mismatch")
    return verified


def _sources(files, doc):
    from . import native_archive_store as s
    idx, scan = history.loads(files["index.json"]), history.loads(files["scan.json"])
    for key in ("index_hash", "scan_hash", "project_semantic_hash"):
        if key in doc and idx.get(key) != doc[key]:
            raise ValueError("index_manifest_mismatch")
    if scan["scan_hash"] != doc["scan_hash"]:
        raise ValueError("scan_manifest_mismatch")
    evidence.checked_sources(history.loads(files.get(s.SOURCE_SEARCH_INDEX_PATH, files["index.json"])), doc)
    if doc.get("context_units_storage_mode") == "full":
        if history.rows(files["context_units.jsonl"]) != idx["units"]:
            raise ValueError("source_unit_mismatch")
    if doc.get("context_units_storage_mode") == "compact" and files["context_units.jsonl"]:
        raise ValueError("unexpected_source_units")
    sources = {k: v for k, v in files.items() if k.startswith("source/")}
    if (len(sources) != doc.get("source_file_count", 0) or
            sum(map(len, sources.values())) != doc.get("source_bytes", 0)):
        raise ValueError("source_inventory_mismatch")
    for entry in scan.get("files", []):
        key = "source/" + entry["path"]
        if key in sources and sha256_bytes(sources[key]) != entry["sha256"]:
            raise ValueError("source_file_mismatch")


def _prompts(rows, doc):
    high = history.prompt_high_water(rows, doc.get("prompt_id_high_water", 0))
    if (len(rows) != doc.get("prompt_record_count", 0) or
            ("prompt_id_high_water" in doc and high != doc["prompt_id_high_water"])):
        raise ValueError("prompt_inventory_mismatch")
    for row in rows:
        if "semantic_prompt_hash" in row and "response_summary" in row and "semantic_response_hash" not in row:
            body = {k: row[k] for k in ("task", "mode", "prompt_summary", "response_summary")}
            if stable_json_hash(body) != row["semantic_prompt_hash"]:
                raise ValueError("prompt_semantic_hash")




def inspect_files(files, *, deep=False, allow_extensions=False):
    """Complete offline v1 scan. Return bounded codes only, never archive data."""
    from . import native_archive_store as s
    from .instruction_memory import INSTRUCTION_INDEX_PATH, INSTRUCTION_LOG_PATHS
    errors, warnings = [], []
    counters = {"logical_entries": len(files)}
    local = "invalid"
    try:
        if "project.md" not in files:
            raise ValueError("missing_bootstrap")
        counters["dataset_sha256"] = generations.dataset_hash(files)
        local = local_status(files)
        doc = history.loads(files[MANIFEST])
        raw = files[s.EVENT_LOG_PATH]
        events = history.rows(raw)
        errors.extend(s._validate_append_only_events(events))
        history.validate_manifest(doc, events, raw)
        if errors:
            raise ValueError("event_content_invalid")
        counters.update(event_count=len(events), event_prefix_sha256=sha256_bytes(raw))
        typed = any("memory_record" in (e.get("metadata") or {}) for e in events)
        prompts = history.rows(files[s.PROMPT_LOG_PATH])
        _prompts(prompts, doc)
        _sources(files, doc)
        _workflow(files, doc)
        _zones(files)
        if typed and deep:
            warnings.append("live_policy_cannot_reconstruct_past_trust")
        counters["snapshot_prefixes_verified"] = _snapshots(files, doc, events, deep and not typed)
        counters["instruction_count"] = len(evidence.instruction_rows(None, None, doc, events, files=files))
        layers = s._derive_layered_indexes(events, prompts)
        expected = s._layer_update_bytes(events, prompts, layers=layers)
        counters["derived_entries"] = len(expected)
        for key, name in (("current_index_hash", s.CURRENT_INDEX_PATH),
                          ("memory_synthesis_hash", s.MEMORY_SYNTHESIS_PATH),
                          ("project_ledger_hash", s.PROJECT_LEDGER_SUMMARY_PATH),
                          ("prompt_summary_index_hash", s.PROMPT_SUMMARY_INDEX_PATH)):
            if key in doc and doc[key] != history.loads(files[name])[key]:
                errors.append("manifest_projection_mismatch:" + key)
        for name, data in expected.items():
            if name == s.EVENT_LOG_PATH or files.get(name) == data:
                continue
            if name not in files:
                errors.append("missing_derived_entry")
            elif name.endswith(".json") and history.loads(files[name]) == history.loads(data):
                warnings.append("historical_json_framing")
            elif name.endswith(".jsonl") and history.rows(files[name]) == history.rows(data):
                warnings.append("historical_jsonl_framing")
            elif typed and name in (s.MEMORY_SYNTHESIS_PATH, s.CURRENT_INDEX_PATH, s.SEARCH_INDEX_PATH):
                errors.append("stale_or_mismatched_policy_projection")
            else:
                errors.append("derived_content_mismatch")
        allowed = set(expected) | set(INSTRUCTION_LOG_PATHS.values()) | {
            MANIFEST, "project.md", "index.json", "scan.json", "context_units.jsonl", s.SOURCE_SEARCH_INDEX_PATH,
            s.PROMPT_LOG_PATH, s.WORKFLOW_INDEX_PATH, s.WORKFLOW_PROMPT_LOG_PATH, INSTRUCTION_INDEX_PATH,
            "zones/linked_zones.json", "zones/cross_zone_events.jsonl"}
        extra = [name for name in files.keys()-allowed if not name.startswith(("source/", "snapshots/", "workflows/profiles/"))]
        if extra:
            counters["extension_entries"] = len(extra)
            (warnings if allow_extensions else errors).append("unclassified_inventory_entries")
        if local == "legacy_unsealed":
            warnings.append("legacy_compact_provenance_needs_external_reference")
        if not deep and doc.get("snapshot_count"):
            warnings.append("snapshot_digests_checked_without_prefix_replay")
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, RecursionError) as exc:
        msg = str(exc)
        errors.append(msg if re.fullmatch(r"[a-z_]{3,88}", msg) else "malformed_or_missing_layer")
    return {"schema": "ithz.integrity.v1", **counters, "local_commitment": local,
            "valid": not errors, "errors": list(dict.fromkeys(errors))[:32],
            "warnings": sorted(set(warnings)), "external_anchor": "unverified",
            "authorization": "none"}


@generations.consistent
def verify_archive(project, native_exe=None, *, deep=False):
    from . import native_archive_store as s
    root = Path(project).resolve()
    pinned = generations.view(s.project_archive_path(root), s.locate_native_ithz(native_exe))
    with observability.phase("inspect_archive"):
        return {**inspect_files(pinned.inventory(), deep=deep), "generation": pinned.sha}

