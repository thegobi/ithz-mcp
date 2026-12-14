from __future__ import annotations

from contextlib import contextmanager
import os
import shutil
import re
from . import generations, history, publication
from .hashing import sha256_bytes
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .canonical_json import dump_pretty, dumps
from .hashing import sha256_file, stable_json_hash
from .native_archive_store import (
    ARCHIVE_NAME,
    CONTEXT_COMMIT_INDEX_PATH,
    DECISION_LOG_PATH,
    EVENT_LOG_PATH,
    PROMPT_LOG_PATH,
    REF_HEAD_PATH,
    REF_INDEX_PATH,
    REF_MAIN_PATH,
    WORKFLOW_INDEX_PATH,
    WORKFLOW_PROMPT_LOG_PATH,
    _validate_append_only_events,
    _verify_candidate,
    _derive_layered_indexes,
    _archive_write_lock,
    _jsonl_bytes,
    _layer_update_bytes,
    _load_archive_json_optional,
    _load_archive_jsonl_optional,
    _prompt_semantic_key,
    extract_archive_file_bytes,
    locate_native_ithz,
    native_archive_status,
    project_archive_path,
    update_archive_files_bytes,
)
from .safety import redaction_block_reason
from .workflow_profiles import workflow_profile_path


@contextmanager
def _archive_project(archive: Path):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        project = root / "project"
        project.mkdir()
        shutil.copy2(archive, project / ARCHIVE_NAME)
        yield project


def _read_text_optional(project: Path, inner_path: str, default: str = "") -> str:
    try:
        return extract_archive_file_bytes(project, inner_path).decode("utf-8-sig").strip()
    except RuntimeError as exc:
        if "path not found" in str(exc):
            return default
        raise


@generations.consistent
def _archive_layers(archive: Path) -> dict[str, Any]:
    with _archive_project(archive) as project:
        status = native_archive_status(project)
        events = _load_archive_jsonl_optional(project, EVENT_LOG_PATH)
        prompts = _load_archive_jsonl_optional(project, PROMPT_LOG_PATH)
        decisions = _load_archive_jsonl_optional(project, DECISION_LOG_PATH)
        manifest = _load_archive_json_optional(project, "manifest.json", {})
        commit_index = _load_archive_json_optional(project, CONTEXT_COMMIT_INDEX_PATH, {})
        ref_index = _load_archive_json_optional(project, REF_INDEX_PATH, {})
        workflow_index = _load_archive_json_optional(project, WORKFLOW_INDEX_PATH, {"profiles": [], "default_profile": ""})
        workflow_prompts = _load_archive_jsonl_optional(project, WORKFLOW_PROMPT_LOG_PATH)
        workflow_profiles = {}
        if isinstance(workflow_index, dict):
            for row in workflow_index.get("profiles", []):
                profile_id = str(row.get("profile_id", ""))
                if profile_id:
                    workflow_profiles[profile_id] = _load_archive_json_optional(project, workflow_profile_path(profile_id), {})
        view = generations.view(project_archive_path(project), locate_native_ithz())
        files = view.inventory()
        derived = set(_layer_update_bytes([], [])) | {"manifest.json", PROMPT_LOG_PATH, WORKFLOW_INDEX_PATH, WORKFLOW_PROMPT_LOG_PATH}
        aux = {k: sha256_bytes(v) for k, v in files.items() if k not in derived and
               not k.startswith(("context-commits/", "workflows/profiles/"))}
        return {
            "raw": files[EVENT_LOG_PATH],
            "prompt_raw": files.get(PROMPT_LOG_PATH, b""),
            "aux": aux,
            "archive": str(archive),
            "status": status,
            "manifest": manifest,
            "events": events,
            "prompts": prompts,
            "decisions": decisions,
            "commit_index": commit_index,
            "ref_index": ref_index,
            "workflow_index": workflow_index,
            "workflow_profiles": workflow_profiles,
            "workflow_prompts": workflow_prompts,
            "workflow_raw": files.get(WORKFLOW_PROMPT_LOG_PATH, b""),
            "HEAD": _read_text_optional(project, REF_HEAD_PATH),
            "main": _read_text_optional(project, REF_MAIN_PATH),
            "archive_sha256": status["archive_sha256"],
        }


def git_diff_ithz(archive: Path) -> str:
    layers = _archive_layers(archive)
    manifest = layers["manifest"]
    ref_index = layers["ref_index"] if isinstance(layers["ref_index"], dict) else {}
    prompts = [p for p in layers["prompts"] if not p.get("local_only")]
    private_count = len(layers["prompts"]) - len(prompts)
    lines = [
        "ITHZ project memory archive",
        f"archive: {archive}",
        f"archive_sha256: {layers['archive_sha256']}",
        f"schema: {manifest.get('schema')}",
        f"archive_semantic_hash: {manifest.get('archive_semantic_hash')}",
        f"project_semantic_hash: {manifest.get('project_semantic_hash')}",
        f"context_commit_count: {layers['commit_index'].get('commit_count', 0) if isinstance(layers['commit_index'], dict) else 0}",
        f"latest_context_commit: {layers.get('HEAD') or ref_index.get('HEAD', '')}",
        f"event_count: {len(layers['events'])}",
        f"decision_count: {len([e for e in layers['events'] if e.get('kind') == 'decision'])}",
        f"gate_result_count: {len([e for e in layers['events'] if e.get('kind') == 'gate'])}",
        f"risk_count: {len([e for e in layers['events'] if e.get('kind') in {'risk', 'must_not_break'}])}",
        f"prompt_summary_count: {len(prompts)}",
        f"private_local_only_count: {private_count}",
        f"workflow_profile_count: {len(layers['workflow_profiles'])}",
        f"workflow_default_profile: {layers['workflow_index'].get('default_profile', '') if isinstance(layers['workflow_index'], dict) else ''}",
        f"refs: {dumps(ref_index.get('refs', {}) if isinstance(ref_index, dict) else {})}",
        f"branches: {dumps(ref_index.get('branches', {}) if isinstance(ref_index, dict) else {})}",
    ]
    for event in layers["events"]:
        lines.append(f"- {event.get('event_id')} [{event.get('kind')}] {str(event.get('text', ''))[:160]}")
    return "\n".join(lines) + "\n"


def _validate_layer_payloads(name: str, layers: dict[str, Any]) -> list[str]:
    errors = []
    if not layers["status"].get("safe_verify_ok"):
        errors.append(f"{name}:archive_verify_failed")
    if _validate_append_only_events(layers["events"]):
        errors.append(f"{name}:invalid_event_history")
    try:
        history.validate_manifest(layers["manifest"], layers["events"], layers["raw"])
    except ValueError:
        errors.append(f"{name}:invalid_manifest_history")
    for event in layers["events"]:
        if redaction_block_reason(dumps(event)):
            errors.append(f"{name}:secret_like_event:{event.get('event_id')}")
    for prompt in layers["prompts"]:
        if prompt.get("local_only"):
            continue
        if redaction_block_reason(dumps(prompt)):
            errors.append(f"{name}:secret_like_prompt:{prompt.get('record_id')}")
    return errors


def _merge_events(base: list[dict[str, Any]], ours: list[dict[str, Any]], theirs: list[dict[str, Any]], ours_receipts=(), theirs_receipts=()) -> tuple[list[dict[str, Any]], list[str]]:
    conflicts: list[str] = []
    for side, records in (("ours", ours), ("theirs", theirs)):
        if records[:len(base)] != base:
            conflicts.append(f"{side}:historical_event_modified")
    if conflicts:
        return [], conflicts
    # Keep every position in our prefix, even repeated identical observations.
    merged = list(ours)
    common = len(base)
    # Equal row contents are not necessarily the same operation. Retain the full
    # range of an independently receipted append, including equivalent observations.
    def identities(chain):
        return {i: (r["id_hash"], r["request_hash"], r["first"], r["last"], r["events_hash"], r.get("checkpoint"))
                for r in chain for i in range(r["first"]-1, r["last"])}
    left, right = identities(ours_receipts), identities(theirs_receipts)
    while common < min(len(ours), len(theirs)) and ours[common] == theirs[common]:
        if left.get(common) != right.get(common):
            break
        common += 1
    for incoming in theirs[common:]:
        event = dict(incoming)
        desired = f"evt_{len(merged)+1:06d}"
        if event.get("event_id") != desired:
            # Never silently remap signed content, citations or references.
            payload = {k: v for k, v in event.items() if k != "event_id"}
            if (event.get("supersedes") or (event.get("metadata") or {}).get("memory_record")
                    or re.search(r"(?i)(?:evt|ctx|dec|snapshot)_\d+", dumps(payload))):
                return [], ["ambiguous_event_reference"]
            event["event_id"] = desired
        merged.append(event)
    return merged, []


def _extend_receipts(manifest, other, merged, start, raw):
    additions = merged[start:]
    if not additions:
        return
    original = other["events"]
    offset = len(original) - len(additions)
    known = {item["id_hash"] for item in manifest.get(history.CHAIN, [])}
    cursor = start
    for item in other["manifest"].get(history.CHAIN, []):
        if item["last"] <= offset:
            continue
        if item["first"] <= offset or item["id_hash"] in known:
            raise ValueError("ambiguous_operation_identity")
        # Bundled effects have snapshot labels, history coordinates or
        # prompt identities tied to the originating branch. Never detach them.
        if "checkpoint" in item:
            raise ValueError("bundled_checkpoint_requires_explicit_reconciliation")
        n = item["last"] - item["first"] + 1
        # Unreceipted historical records can precede a branch's first V1 receipt.
        first = start + item["first"] - offset - 1
        if first != cursor:
            raise ValueError("noncontiguous_operation_history")
        history.record(manifest, None, item["request_hash"], item["source_generation"],
                       merged[:first+n], raw, merged[first:first+n],
                       imported_id=item["id_hash"], recorded_utc=item["recorded_utc"])
        cursor = first + n
        known.add(item["id_hash"])
    if cursor != len(merged):
        history.record(manifest, "merge-" + other["archive_sha256"], stable_json_hash(merged[cursor:]),
                       other["archive_sha256"], merged, raw, merged[cursor:])


def _merge_prompts(base, ours, theirs, references=(), floor=0):
    """Never collapse repetitions or retarget references by semantic similarity."""
    try:
        for side in (base, ours, theirs):
            floor = history.prompt_high_water(side, floor)
    except ValueError:
        return [], ["invalid_prompt_identity"], 0
    if ours[:len(base)] != base or theirs[:len(base)] != base:
        return [], ["historical_prompt_modified"], 0
    # Free text can also be the only durable citation. Identity fields on a
    # prompt are not references to a different prompt.
    prompt_refs = [{k: v for k, v in p.items() if k not in
                    {"record_id", "prompt_id", "response_id", "merged_from_record_id"}}
                   for p in (*ours, *theirs)]
    refs = {hit for content in (*references, *prompt_refs) for hit in re.findall(
        r"(?i)(?:pr|prompt|response)_\d{6,}", dumps(content).lower())}

    def linked(row):
        return any(row[k] in refs for k in ("record_id", "prompt_id", "response_id"))

    combined = [*ours, *theirs[len(base):]]
    private = [row for row in combined if row.get("local_only") or row.get("team_sync_allowed") is False]
    if any(linked(p) for p in private):
        return [], ["private_prompt_reference"], len(private)
    merged, occupied = [], set()
    for row in combined:
        if row.get("local_only") or row.get("team_sync_allowed") is False:
            continue
        item = dict(row)
        if item["record_id"] in occupied:
            if linked(item):
                return [], ["ambiguous_prompt_reference"], len(private)
            floor += 1
            item.update(merged_from_record_id=item["record_id"], record_id=f"pr_{floor:06d}",
                        prompt_id=f"prompt_{floor:06d}", response_id=f"response_{floor:06d}")
        occupied.add(item["record_id"])
        merged.append(item)
    history.prompt_high_water(merged, floor)
    return merged, [], len(private)


def _workflow_hash(profile: dict[str, Any]) -> str:
    existing = profile.get("profile_hash")
    if isinstance(existing, str) and existing:
        return existing
    return stable_json_hash(profile)


def _workflow_prompt_hash(row: dict[str, Any]) -> str:
    existing = row.get("workflow_prompt_hash")
    if isinstance(existing, str) and existing:
        return existing
    return stable_json_hash(row)


def _merge_default_ref(base_default: str, ours_default: str, theirs_default: str) -> tuple[str, list[str]]:
    if ours_default == theirs_default:
        return ours_default, []
    if ours_default == base_default:
        return theirs_default, []
    if theirs_default == base_default:
        return ours_default, []
    return base_default, [f"workflow_default_profile_diverged:ours={ours_default}:theirs={theirs_default}"]


def _merge_workflows(base_layers: dict[str, Any], ours_layers: dict[str, Any], theirs_layers: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, Any], list[dict[str, Any]], list[str]]:
    conflicts: list[str] = []
    base_profiles = base_layers.get("workflow_profiles", {}) if isinstance(base_layers.get("workflow_profiles"), dict) else {}
    ours_profiles = ours_layers.get("workflow_profiles", {}) if isinstance(ours_layers.get("workflow_profiles"), dict) else {}
    theirs_profiles = theirs_layers.get("workflow_profiles", {}) if isinstance(theirs_layers.get("workflow_profiles"), dict) else {}
    merged: dict[str, dict[str, Any]] = {pid: dict(profile) for pid, profile in base_profiles.items()}
    all_ids = sorted(set(base_profiles) | set(ours_profiles) | set(theirs_profiles))
    for pid in all_ids:
        base = base_profiles.get(pid)
        ours = ours_profiles.get(pid)
        theirs = theirs_profiles.get(pid)
        base_hash = _workflow_hash(base) if base else ""
        ours_hash = _workflow_hash(ours) if ours else ""
        theirs_hash = _workflow_hash(theirs) if theirs else ""
        if base is None:
            if ours and theirs and ours_hash != theirs_hash:
                conflicts.append(f"workflow_profile_added_differently:{pid}")
            elif ours:
                merged[pid] = dict(ours)
            elif theirs:
                merged[pid] = dict(theirs)
            continue
        if ours_hash == theirs_hash and ours:
            merged[pid] = dict(ours)
        elif ours_hash == base_hash and theirs:
            merged[pid] = dict(theirs)
        elif theirs_hash == base_hash and ours:
            merged[pid] = dict(ours)
        elif ours_hash != base_hash and theirs_hash != base_hash:
            conflicts.append(f"workflow_profile_diverged:{pid}")
    base_default = str((base_layers.get("workflow_index") or {}).get("default_profile", ""))
    ours_default = str((ours_layers.get("workflow_index") or {}).get("default_profile", base_default))
    theirs_default = str((theirs_layers.get("workflow_index") or {}).get("default_profile", base_default))
    default_profile, default_conflicts = _merge_default_ref(base_default, ours_default, theirs_default)
    conflicts.extend(default_conflicts)
    base_log = base_layers.get("workflow_prompts", [])
    prompt_rows = list(ours_layers.get("workflow_prompts", []))
    other_log = theirs_layers.get("workflow_prompts", [])
    for side in (ours_layers, theirs_layers):
        if (side.get("workflow_prompts", [])[:len(base_log)] != base_log or
                not side.get("workflow_raw", b"").startswith(base_layers.get("workflow_raw", b""))):
            conflicts.append("historical_workflow_modified")
    seen = {(r["profile_id"], r["revision"]): r for r in prompt_rows}
    for row in other_log[len(base_log):]:
        key = (row["profile_id"], row["revision"])
        if key not in seen:
            prompt_rows.append(dict(row))
            seen[key] = row
        elif row != seen[key]:
            conflicts.append("conflicting_workflow_log")
    profile_rows = [
        {
            "profile_id": pid,
            "owner": profile.get("owner", ""),
            "revision": profile.get("revision", 0),
            "profile_hash": _workflow_hash(profile),
            "source_count": len(profile.get("source_docs", [])),
            "prompt_update_count": int(profile.get("prompt_update_count", 0)),
        }
        for pid, profile in sorted(merged.items())
    ]
    index = {"schema": "ithz_mcp_workflow_profile_index_v1", "default_profile": default_profile, "profiles": profile_rows}
    index["workflow_index_hash"] = stable_json_hash({"default_profile": default_profile, "profiles": profile_rows})
    return merged, index, prompt_rows, conflicts


def _merge_receipt(key, events, prompts):
    body = {"pair_sha256": key, "event_count": len(events), "prompt_count": len(prompts),
            "event_prefix": stable_json_hash(events), "prompt_prefix": stable_json_hash(prompts)}
    return {**body, "hash": stable_json_hash(body)}


def _replay_status(key, layers):
    doc = layers["manifest"].get("merge_sources_v1", {})
    if not isinstance(doc, dict):
        raise ValueError("invalid_merge_sources")
    if key not in doc:
        return False
    row = doc[key]
    if not isinstance(row, dict):
        raise ValueError("invalid_merge_receipt")
    n, m = row.get("event_count"), row.get("prompt_count")
    if (type(n) is not int or type(m) is not int or not 0 <= n <= len(layers["events"]) or
            not 0 <= m <= len(layers["prompts"]) or
            _merge_receipt(key, layers["events"][:n], layers["prompts"][:m]) != row):
        raise ValueError("merge_receipt_prefix_mismatch")
    return True


def _safe_report(report, inputs):
    report = report.absolute()
    forbidden = {file.resolve() for file in inputs}
    forbidden.update(Path(str(f)+suffix) for f in tuple(forbidden) for suffix in (".writer", ".lock"))
    if report.resolve() in forbidden or report.is_symlink() or report.suffix.lower() in {".ithz", ".writer", ".lock"}:
        raise ValueError("merge_report_aliases_archive")
    if report.exists():
        publication.regular_file(report)
    report.parent.mkdir(parents=True, exist_ok=True)
    return report


def _report(report, lines, status, sha=None):
    rows = [*lines, f"- publication: {status}", f"- output_sha256: {sha or 'unconfirmed'}"]
    with tempfile.NamedTemporaryFile(dir=report.parent, prefix=".merge-", delete=False) as handle:
        scratch = Path(handle.name)
        handle.write(("\n".join(rows) + "\n").encode())
    try:
        os.replace(scratch, report)
    finally:
        scratch.unlink(missing_ok=True)


def git_merge_ithz(base: Path, ours: Path, theirs: Path, out: Path, report: Path | None = None) -> dict[str, Any]:
    out = out.absolute()
    if out.resolve() in (base.resolve(), theirs.resolve()) and out.resolve() != ours.resolve():
        raise ValueError("merge_output_aliases_input")
    expected = publication.generation(out)
    base_layers = _archive_layers(base)
    ours_layers = _archive_layers(ours)
    theirs_layers = _archive_layers(theirs)
    conflicts = []
    conflicts.extend(_validate_layer_payloads("base", base_layers))
    conflicts.extend(_validate_layer_payloads("ours", ours_layers))
    conflicts.extend(_validate_layer_payloads("theirs", theirs_layers))
    if report is None:
        report = out.with_suffix(out.suffix + ".merge_report.md")
    report = _safe_report(report, (out, base, ours, theirs))
    pair = stable_json_hash({"base": base_layers["archive_sha256"], "incoming": theirs_layers["archive_sha256"]})
    originals = ((base, base_layers), (ours, ours_layers), (theirs, theirs_layers))
    if not conflicts and _replay_status(pair, ours_layers):
        private = any(p.get("local_only") or p.get("team_sync_allowed") is False for p in ours_layers["prompts"])
        if private and out.resolve() != ours.resolve():
            conflicts.append("private_prompts_require_separate_export")
        else:
            digest = ours_layers["archive_sha256"]
            with _archive_write_lock(out, "git_merge_replay"):
                for original, layers in originals:
                    publication.check_generation(original, layers["archive_sha256"])
                publication.check_generation(out, expected)
                if expected != digest:
                    with publication.stage(out) as folder:
                        candidate = folder / "new.ithz"
                        shutil.copyfile(ours, candidate)
                        def same(path):
                            publication.check_generation(path, digest)
                            return _verify_candidate(path, locate_native_ithz())
                        publication.publish(out, candidate, expected, same)
                publication.check_generation(out, digest)
            result = {"schema": "ithz_mcp_git_merge_result_v1", "base": str(base), "ours": str(ours),
                      "theirs": str(theirs), "out": str(out), "report": str(report), "merge_needed": False,
                      "conflicts": [], "event_count": len(ours_layers["events"]),
                      "prompt_summary_count": len(ours_layers["prompts"]),
                      "workflow_profile_count": len(ours_layers["workflow_profiles"]),
                      "private_local_only_skipped": 0, "archive_sha256": digest, "replayed": True}
            try:
                _report(report, ["# ITHZ Merge Report"], "replayed", digest)
            except OSError:
                result["report_error"] = "post_commit_report_unavailable"
            return result
    merged_events, event_conflicts = ([], []) if conflicts else _merge_events(
        base_layers["events"], ours_layers["events"], theirs_layers["events"],
        ours_layers["manifest"].get(history.CHAIN, []), theirs_layers["manifest"].get(history.CHAIN, []))
    conflicts.extend(event_conflicts)
    if any(not side["raw"].startswith(base_layers["raw"]) for side in (ours_layers, theirs_layers)):
        conflicts.append("historical_event_modified:raw_prefix")
    if theirs_layers["aux"] not in (base_layers["aux"], ours_layers["aux"]):
        conflicts.append("unmerged_auxiliary_changes")
    if out.resolve() == ours.resolve() and expected != ours_layers["archive_sha256"]:
        conflicts.append("stale_merge_target")
    for side in (ours_layers, theirs_layers):
        base_chain = base_layers["manifest"].get(history.CHAIN, [])
        if side["manifest"].get(history.CHAIN, [])[:len(base_chain)] != base_chain:
            conflicts.append("historical_receipts_modified")
    events_raw = history.append_bytes(ours_layers["raw"], _jsonl_bytes(merged_events[len(ours_layers["events"]):]))
    manifest = dict(ours_layers["manifest"])
    if history.CHAIN in manifest:
        manifest[history.CHAIN] = list(manifest[history.CHAIN])
    if not conflicts:
        try:
            manifest["memory_event_count"] = len(merged_events)
            _extend_receipts(manifest, theirs_layers, merged_events, len(ours_layers["events"]), events_raw)
            history.validate_manifest(manifest, merged_events, events_raw)
            if _validate_append_only_events(merged_events):
                conflicts.append("invalid_merged_graph")
        except ValueError:
            conflicts.append("conflicting_operation_history")
    sides = (base_layers, ours_layers, theirs_layers)
    high = max((side["manifest"].get("prompt_id_high_water", 0) for side in sides), default=0)
    related = [side[key] for side in sides[1:] for key in ("events", "workflow_profiles", "workflow_prompts")]
    merged_prompts, prompt_conflicts, skipped_private = _merge_prompts(
        base_layers["prompts"], ours_layers["prompts"],
        base_layers["prompts"] if ours_layers["archive_sha256"] == theirs_layers["archive_sha256"]
        else theirs_layers["prompts"], references=related, floor=high)
    if not prompt_conflicts:
        for side in sides:
            high = history.prompt_high_water(side["prompts"], high)
        manifest["prompt_id_high_water"] = history.prompt_high_water(merged_prompts, high)
    if out.resolve() == ours.resolve() and any(
            row.get("local_only") or row.get("team_sync_allowed") is False for row in ours_layers["prompts"]):
        conflicts.append("private_prompts_require_separate_export")
    conflicts.extend(prompt_conflicts)
    merged_workflows, workflow_index, workflow_prompts, workflow_conflicts = _merge_workflows(base_layers, ours_layers, theirs_layers)
    conflicts.extend(workflow_conflicts)
    result = {
        "schema": "ithz_mcp_git_merge_result_v1",
        "base": str(base),
        "ours": str(ours),
        "theirs": str(theirs),
        "out": str(out),
        "merge_needed": bool(conflicts),
        "conflicts": conflicts,
        "event_count": len(merged_events),
        "prompt_summary_count": len(merged_prompts),
        "workflow_profile_count": len(merged_workflows),
        "private_local_only_skipped": skipped_private,
    }
    report_lines = [
        "# ITHZ Merge Report",
        "",
        f"- merge_needed: {str(bool(conflicts)).lower()}",
        f"- conflicts: {len(conflicts)}",
        f"- merged_events: {len(merged_events)}",
        f"- merged_prompt_summaries: {len(merged_prompts)}",
        f"- merged_workflow_profiles: {len(merged_workflows)}",
        f"- private_local_only_skipped: {skipped_private}",
        "",
    ]
    if conflicts:
        report_lines.extend(["## Conflicts", *[f"- {c}" for c in conflicts], ""])
    _report(report, report_lines, "conflict" if conflicts else "pending")
    result.update(report=str(report), replayed=False)
    if conflicts:
        return result
    with _archive_project(ours) as project:
        publication.check_generation(project_archive_path(project), ours_layers["archive_sha256"])
        manifest["memory_event_count"] = len(merged_events)
        manifest["prompt_record_count"] = len(merged_prompts)
        manifest["workflow_profile_count"] = len(merged_workflows)
        manifest["workflow_default_profile"] = workflow_index.get("default_profile", "")
        manifest["workflow_index_hash"] = workflow_index.get("workflow_index_hash", "")
        manifest["merge_driver"] = {
            "schema": "ithz_mcp_git_merge_driver_v1",
            "base_sha256": base_layers["archive_sha256"],
            "ours_sha256": ours_layers["archive_sha256"],
            "theirs_sha256": theirs_layers["archive_sha256"],
            "merged_event_count": len(merged_events),
            "merged_prompt_summary_count": len(merged_prompts),
            "merged_workflow_profile_count": len(merged_workflows),
            "private_local_only_skipped": skipped_private,
        }
        # Repeated delivery of this exact base/source pair is a receipt
        # lookup. Keep separate identical observations from different origins.
        sources = manifest.setdefault("merge_sources_v1", {})
        if any(r.get("local_only") or r.get("team_sync_allowed") is False for r in ours_layers["prompts"]):
            sources = manifest["merge_sources_v1"] = {}
        sources[pair] = _merge_receipt(pair, merged_events, merged_prompts)
        layers = _derive_layered_indexes(merged_events, merged_prompts)
        manifest.update(current_index_hash=layers["current_index"]["current_index_hash"],
                        memory_synthesis_hash=layers["memory_synthesis"]["memory_synthesis_hash"],
                        project_ledger_hash=layers["project_ledger"]["summary"]["project_ledger_hash"],
                        prompt_summary_index_hash=layers["prompt_summary_index"]["prompt_summary_index_hash"])
        manifest["archive_semantic_hash"] = stable_json_hash({"inputs": manifest["merge_driver"],
                                                            "events": sha256_bytes(events_raw), "prompts": merged_prompts})
        layer_updates = _layer_update_bytes(merged_events, merged_prompts, layers=layers)
        layer_updates[EVENT_LOG_PATH] = events_raw
        prior = ours_layers["prompts"]
        if merged_prompts[:len(prior)] == prior:
            layer_updates[PROMPT_LOG_PATH] = history.append_bytes(
                ours_layers["prompt_raw"], _jsonl_bytes(merged_prompts[len(prior):]))
        else:
            layer_updates[PROMPT_LOG_PATH] = _jsonl_bytes(merged_prompts)
        layer_updates[WORKFLOW_INDEX_PATH] = dump_pretty(workflow_index).encode("utf-8")
        layer_updates[WORKFLOW_PROMPT_LOG_PATH] = history.append_bytes(
            ours_layers["workflow_raw"], _jsonl_bytes(workflow_prompts[len(ours_layers["workflow_prompts"]):]))
        for pid, profile in merged_workflows.items():
            layer_updates[workflow_profile_path(pid)] = dump_pretty(profile).encode("utf-8")
        layer_updates["manifest.json"] = dump_pretty(manifest).encode("utf-8")
        from contextlib import nullcontext
        from .verification import separate_export
        scope = (separate_export(project, layer_updates[PROMPT_LOG_PATH], out, ours)
                 if skipped_private and merged_prompts[:len(prior)] != prior else nullcontext())
        with scope:
            update = update_archive_files_bytes(project, layer_updates, expected_archive_sha256=ours_layers["archive_sha256"])
        out.parent.mkdir(parents=True, exist_ok=True)
        with _archive_write_lock(out, "git_merge"), publication.stage(out) as folder:
            candidate = folder / "new.ithz"
            shutil.copyfile(project_archive_path(project), candidate)
            for original, layers in ((base, base_layers), (ours, ours_layers), (theirs, theirs_layers)):
                publication.check_generation(original, layers["archive_sha256"])
            def verify_merge(path):
                publication.check_generation(path, update["archive_sha256_after"])
                if _verify_candidate(path, locate_native_ithz()) != update["decoded_sha256"]:
                    raise ValueError("merge_output_inventory_mismatch")
            receipt = publication.publish(out, candidate, expected, verify_merge)
            result["archive_sha256"] = receipt["archive_sha256_after"]
    try:
        _report(report, report_lines, "committed", result["archive_sha256"])
    except OSError:
        result["report_error"] = "post_commit_report_unavailable"
    return result


def install_git_drivers(repo: Path, dry_run: bool = False) -> dict[str, Any]:
    repo = repo.resolve()
    attrs = repo / ".gitattributes"
    attr_line = "*.ithz merge=ithz diff=ithz binary"
    existing = attrs.read_text(encoding="utf-8") if attrs.exists() else ""
    actions = []
    if attr_line not in existing.splitlines():
        actions.append({"action": "append_gitattributes", "line": attr_line})
        if not dry_run:
            attrs.write_text((existing.rstrip("\n") + "\n" + attr_line + "\n").lstrip("\n"), encoding="utf-8")
    merge_driver = "python -m ithz_mcp git-merge-ithz --base %O --ours %A --theirs %B --out %A"
    diff_driver = "python -m ithz_mcp git-diff-ithz --archive"
    actions.extend(
        [
            {"action": "git_config", "key": "merge.ithz.name", "value": "ITHZ semantic merge driver"},
            {"action": "git_config", "key": "merge.ithz.driver", "value": merge_driver},
            {"action": "git_config", "key": "diff.ithz.textconv", "value": diff_driver},
        ]
    )
    if not dry_run:
        subprocess.run(["git", "config", "merge.ithz.name", "ITHZ semantic merge driver"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "merge.ithz.driver", merge_driver], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "diff.ithz.textconv", diff_driver], cwd=str(repo), check=True)
    return {"repo": str(repo), "dry_run": dry_run, "actions": actions}


def git_driver_status(repo: Path) -> dict[str, Any]:
    repo = repo.resolve()
    attrs = repo / ".gitattributes"
    attr_present = attrs.exists() and "*.ithz merge=ithz diff=ithz binary" in attrs.read_text(encoding="utf-8").splitlines()

    def cfg(key: str) -> str:
        result = subprocess.run(["git", "config", "--get", key], cwd=str(repo), text=True, capture_output=True, check=False)
        return result.stdout.strip()

    return {
        "repo": str(repo),
        "gitattributes_present": attr_present,
        "merge_driver": cfg("merge.ithz.driver"),
        "diff_textconv": cfg("diff.ithz.textconv"),
    }
