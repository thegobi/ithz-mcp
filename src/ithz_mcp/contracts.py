"""MCP tool contracts and delivery accounting. The stored document is always data."""
from __future__ import annotations

import hashlib
import re

from . import history, observability, protocol
from .protocol import RpcError, encoded

CONTEXT_LIMIT = 12_000

# Families use the same receipt. Domain fields retain the names and types of the
# direct result. Some statuses (missing archive, blocked claim, queued job) are unions.
PAGED = {"ithz_archive_search_context": "rows", "ithz_search_context": "value",
         "ithz_get_decision_log": "rows", "ithz_get_gate_history": "rows",
         "ithz_list_allowed_claims": "rows", "ithz_list_blocked_claims": "rows",
         "ithz_rag_search": "rows", "ccg_list_cases": "value"}
STATUSES = ("complete", "empty", "partial", "truncated", "error", "invalid_source", "stale")
REQUIRED = {
    "checkpoint_status": "job_id status finalized complete",
    "authority_status": "schema protected state frozen action_authorized global_stop_enforced",
    "task_transition": "task_id state revision scope owner receipt_sha256 action_authorized replayed",
    "task_status": "task_id state revision scope owner receipt_sha256 action_authorized latest_revision",
    "context_status": "tools", "why_file": "known reasons", "archive_status": "exists archive",
    "archive_zone_status": "active_memory_zone", "archive_memory_index_status": "event_count",
    "workflow_profile_status": "exists", "durable_instruction_status": "exists",
    "can_i_claim": "can_claim", "rag_status": "index_exists", "memory_integrity_status": "schema",
    "archive_verify_content": "schema valid errors generation local_commitment external_anchor",
    "archive_get_evidence": "found generation entry_base64 entry_sha256 source",
    "archive_correct_event": "appended operation_id replayed event update",
    "archive_append_event": "appended operation_id replayed event update",
    "archive_append_memory_record": "appended accepted active event update",
    "archive_finalize_task": "finalized", "archive_auto_checkpoint": "finalized",
    "archive_ingest_project_memory": "ingested", "archive_adopt_project_workflow": "adopted",
    "workflow_ingest_prompt": "updated", "add_claim": "added claim_id",
    "block_claim": "blocked claim_id", "add_reviewer_note": "added note_id",
    "create_replication_pack_record": "created pack_id", "workflow_plan": "steps",
    "workflow_memory_summary": "workflow_id memory_written", "stream_begin": "session",
    "ccg_initialize_project": "constitution_hash", "ccg_status": "constitution_hash",
    "get_claim_evidence": "allowed_match blocked_match supporting_gates blocking_gates",
    "get_project_ledger_summary": "claim_count blocked_claim_count",
    "archive_record_prompt_response": "recorded",
    "stream_add": "schema session", "stream_end": "schema session",
    "ccg_get_case": "manifest evidence", "ccg_verify_case": "valid case_id event_count errors",
    "ccg_execute_demo": "executed adapter", "ccg_memory_integrity_status": "schema projection_hash",
    "ccg_memory_integrity_selftest": "passed benchmark_hash",
    "ccg_prepare_code_review": "schema evidence_hash", "ccg_run_code_review": "schema ready_for_pr",
    "ccg_check_pr_review": "schema ready_for_pr",
    **{key: "recorded records new_record_count deduplicated_count" for key in
       ("record_workflow_rule", "record_project_decision", "record_gate_rule", "record_risk_rule", "ingest_user_instruction")},
    **{"workflow_" + key: "workflow_id state blockers" for key in
       ("status", "prepare", "begin_step", "record_result", "run_check", "record_review", "resume", "cancel")},
    **{"ccg_mcp36_canary_" + key: "configured active reason" for key in ("enable", "pause", "status")},
    **{"ccg_run_" + key: "case_id final_verdict ledger_verification" for key in ("case", "final_case", "mcp36_canary_case")},
}


def domain_keys(name):
    if name in PAGED:
        return [PAGED[name]]
    if name.endswith("context_pack"):
        return ["text", "bytes"]
    return REQUIRED[name.removeprefix("ithz_")].split()


def describe(tool, read_only):
    name = tool["name"]
    inputs = tool["inputSchema"]
    fields = dict(inputs["properties"])
    for setting in ("target_bytes", "max_bytes"):
        if setting in fields:
            fields[setting] = {**fields[setting], "maximum": 1_048_576,
                               "description": "Budget request in bytes. Effective ceiling 12000, reported in delivery."}
    if name in PAGED:
        fields["page_cursor"] = {"type": "string", "pattern": "^[0-9a-f]{64}:[0-9]{1,9}$",
                                 "description": "Continuation of this read in the identical generation."}
    if name in {"ithz_archive_auto_checkpoint", "ithz_archive_finalize_task"}:
        fields.update(operation_id={"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"},
                      expected_archive_sha256={"type": "string", "pattern": "^[a-f0-9]{64}$"})
    if name == "ithz_archive_append_event":
        fields.update(operation_id={"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"},
                      expected_archive_sha256={"type": "string", "pattern": "^[a-f0-9]{64}$"},
                      supersedes={"type": "array", "items": {"type": "string", "pattern": "^evt_[0-9]{6,}$"}})
    tool["inputSchema"] = {**inputs, "properties": fields}
    tool["annotations"] = {"readOnlyHint": read_only, "openWorldHint": name.startswith("ccg_") and not read_only}
    receipt = {
        "status": {"type": "string", "enum": list(STATUSES)},
        "complete": {"type": "boolean"}, "count": {"type": ["integer", "null"]},
        "total": {"type": ["integer", "null"]}, "offset": {"type": "integer"},
        "next_cursor": {"type": ["string", "null"]}, "truncated": {"type": "boolean"},
        "generation": {"type": ["string", "null"]}, "source": {"type": "string"},
        "validity": {"type": "string"}, "request_id": {"type": "string"},
        "operation_id_hash": {"type": ["string", "null"]}, "tool": {"const": name},
    }
    out = {"type": "object", "required": ["_ithz"],
           "properties": {"_ithz": {"type": "object", "properties": receipt, "required": list(receipt)}}}
    keys = domain_keys(name)
    if keys:
        out["if"] = {"properties": {"_ithz": {"properties": {"complete": {"const": True}}}}}
        out["then"] = {"required": keys}
        types = {"rows": "array", "value": "array", "text": "string", "bytes": "integer",
                 "found": "boolean", "entry_base64": "string", "entry_sha256": "string", "source": "object",
                 "generation": "string", "operation_id": "string", "case_id": "string", "final_verdict": "string",
                 "configured": "boolean", "passed": "boolean", "ready_for_pr": "boolean",
                 "records": "array", "errors": "array", "ledger_verification": "object",
                 "manifest": "object", "evidence": "object", "recorded": "boolean",
                 "claim_count": "integer", "blocked_claim_count": "integer",
                 "new_record_count": "integer", "deduplicated_count": "integer",
                 "supporting_gates": "array", "blocking_gates": "array",
                 "reasons": "array", "tools": "array", "event_count": "integer", "steps": "array",
                 "event": "object", "update": "object", "valid": "boolean", "can_claim": "boolean",
                 "appended": "boolean", "replayed": "boolean", "accepted": "boolean", "active": "boolean"}
        for key in keys:
            out["properties"][key] = {"type": types[key]} if key in types else {}
    tool["outputSchema"] = out
    return tool


def envelope(req_id, value, budget: int):
    result = {"jsonrpc": "2.0", "id": req_id, "result": value}
    size = len(encoded(result))
    if size <= budget:
        return result
    # Legacy direct method. Never replace a tools/call envelope with this object.
    if isinstance(value, dict) and "structuredContent" in value:
        raise RpcError(-32603, "response_exceeds_contract")
    return {"jsonrpc": "2.0", "id": req_id, "result": {
        **keep_receipts(value), "complete": False, "truncated": True,
        "truncation_reason": "max_response_bytes", "max_response_bytes": budget,
        "original_response_bytes": size}}


def keep_receipts(obj, depth=0):
    if not isinstance(obj, dict) or depth > 3:
        return {}
    result = {}
    keep = ("status state appended appended_count accepted active finalized queued replayed task_id job_id "
            "operation_id operation_hash commit_id event_id event_count semantic_event_hash checkpoint_hash "
            "snapshot_id snapshot_created snapshot_deferred request_hash memory_synthesis_hash archive_sha256_before archive_sha256_after workflow_id "
            "case_id verdict can_claim safe_verify_ok append_only_valid blocked complete profile_id "
            "fallback_required index_valid revision session ok final_verdict semantic_verdict valid "
            "memory_synthesis_valid project_ledger_valid approved advisory_only cross_lab_quorum "
            "integrity_valid evidence_hash generation precondition_checked exists archive_exists "
            "reason error_code error_status commit_state ready_for_pr source_status recorded admission "
            "memory_written released recorded_utc workflow_id state authority action_permitted")
    for key in keep.split():
        val = obj.get(key)
        if isinstance(val, (bool, int)) or (isinstance(val, str) and len(encoded(val)) <= 256):
            result[key] = val
    for key in ("formal_reasons", "errors", "limitations", "missing_evidence", "constraints"):
        values = obj.get(key)
        if isinstance(values, list):
            result[key] = [v for v in values[:8] if isinstance(v, str) and len(encoded(v)) <= 192]
            result[key + "_count"] = len(values)
    for key in ("append", "update", "event", "snapshot", "prompt_update", "manifest", "final", "ledger_verification"):
        if isinstance(obj.get(key), dict):
            result[key] = keep_receipts(obj[key], depth + 1)
    return result


def view(value):
    """Keep the original domain result. Do not copy raw write payloads into a checkpoint."""
    history.strict_value(value)
    data = dict(value) if isinstance(value, dict) else {"value": value}
    if "checkpoint_hash" in data or "ingested" in data:
        if isinstance(data.get("append"), dict) and "events" in data["append"]:
            appendix = dict(data["append"])
            appendix["event_receipts"] = [keep_receipts(e) for e in appendix.pop("events")]
            data["append"] = appendix
    return data


def describe_delivery(data, method, info, args, offset, more, count, next_cursor):
    invalid = any(data.get(k) is False for k in ("safe_verify_ok", "index_valid", "memory_synthesis_valid",
                  "append_only_valid", "project_ledger_valid", "integrity_valid", "valid")) or bool(data.get("archive_error"))
    absent = any(data.get(k) is False for k in ("exists", "archive_exists"))
    absent |= data.get("index_exists") is False and data.get("storage_profile") != "native-archive"
    shortened = bool(data.get("truncated") or data.get("budget_truncated") or data.get("not_delivered") or more)
    partial = any(data.get(k) for k in ("fallback_required", "missing_evidence", "preflight_only", "queued"))
    if data.get("found") is False and method == "ithz_archive_get_evidence":
        partial = True
    partial |= data.get("complete") is False
    if isinstance(data.get("ledger_verification"), dict) and data["ledger_verification"].get("valid") is False:
        invalid = True
    if data.get("error_code"):
        state = data.get("error_status", "error")
    elif method == "ithz_checkpoint_status" and data.get("status") == "failed":
        state = "error"
    elif invalid or absent:
        state = "invalid_source"
    elif data.get("stale") is True:
        state = "stale"
    elif shortened:
        state = "truncated"
    elif (count == 0 and data.get("complete") is True and not data.get("missing_evidence")
          and method in {"ithz_archive_search_context", "ithz_search_context"}):
        # Search completed with no rows. Fallback is advice, not a missing page.
        state = "empty"
    elif partial:
        state = "partial"
    elif count == 0 or data.get("no_answer") is True:
        state = "empty"
    else:
        state = "complete"
    total = data.get("total_matches", count)
    if more and "total_matches" not in data:
        total = None
    if type(total) is not int:
        total = None
    gen = data.get("generation") or info.get("generation_after")
    settings = {k: {"requested": args[k], "effective": min(args[k], CONTEXT_LIMIT)}
                for k in ("target_bytes", "max_bytes") if type(args.get(k)) is int}
    if method == "ithz_archive_get_context_pack" and "target_bytes" in settings and "max_bytes" in settings:
        settings["target_bytes"]["effective"] = settings["max_bytes"]["effective"]
        settings["target_bytes"]["overridden"] = True
    return {
        "schema": "ithz.delivery.v1", "budgets": settings, "tool": method, "status": state,
        "complete": state in {"complete", "empty"}, "count": count, "total": total,
        "offset": offset, "next_cursor": next_cursor, "truncated": shortened,
        "generation": gen, "source": data.get("generation_kind", "archive") if gen else "tool",
        "validity": ("invalid_or_unavailable" if state == "invalid_source" else
                     "stale" if state == "stale" else "data_only"),
        "request_id": info["request_id"], "operation_id_hash": info.get("operation_id_hash"),
        "operation": observability.receipt(info),
    }


def _output(data):
    meta = data["_ithz"]
    # Text-only clients receive the same domain decisions and delivery status.
    if meta["tool"] in ("ithz_archive_finalize_task", "ithz_archive_auto_checkpoint") and not data.get("error_code"):
        receipt = keep_receipts(data)
        if isinstance(data.get("result"), dict):
            receipt["result"] = keep_receipts(data["result"])
        receipt["_ithz"] = {k: meta[k] for k in ("status", "complete", "truncated", "generation", "request_id")}
        body = encoded(receipt).decode("utf-8")
    elif isinstance(data.get("text"), str) and any(k.endswith("pack_hash") for k in data):
        status = {k: meta[k] for k in ("status", "complete", "truncated", "generation")}
        status["budgets"] = meta["budgets"]
        status.update({k: data[k] for k in ("fallback_required", "missing_evidence", "not_delivered", "restricted_records", "excerpt_ids", "evidence_gaps")
                       if k in data})
        body = data["text"] + "\n\n[ITHZ delivery] " + encoded(status).decode("utf-8")
    else:
        body = encoded(data).decode("utf-8")
    return {"content": [{"type": "text", "text": body}], "structuredContent": data,
            "isError": meta["status"] in {"error", "stale"} or bool(data.get("error_code"))}


def tool_result(req_id, method, args, value, info, budget):
    data = view(value)
    field = PAGED.get(method)
    if field and isinstance(info.get("_search"), dict) and field in data:
        data.update(info["_search"])
    rows = data.get(field) if field else None
    n = len(rows) if isinstance(rows, list) else None
    if n is not None:
        info["candidate_sources_count"] = n
    offset = 0
    cursor = args.get("page_cursor")
    identity = None
    if n is not None:
        # Page tokens are not grants. Re-run the authorized read before comparing.
        stable = {k: v for k, v in data.items() if not k.endswith("_ms") and k != "cache_status"}
        identity = hashlib.sha256(encoded([method, {k: v for k, v in args.items() if k != "page_cursor"},
                                           info.get("generation_after"), stable])).hexdigest()
        if cursor:
            expected, suffix = cursor.split(":")
            offset = int(suffix)
            if identity != expected or not 0 < offset < n:
                raise RpcError(-32012, "stale_or_invalid_cursor")
    elif cursor:
        raise RpcError(-32012, "stale_or_invalid_cursor")
    more = bool(data.get("has_more"))
    if n is not None and "has_more" not in data and "total_matches" not in data:
        more = n >= args.get("limit", 20 if method == "ccg_list_cases" else 10) and (
            method.endswith("search_context") or method in ("ithz_rag_search", "ccg_list_cases"))

    def render(end):
        body = dict(data)
        next_cursor, count = None, None
        if n is not None:
            count = end - offset
            body[field] = rows[offset:end]
            if body.get("requested_ids"):
                from . import evidence
                body.update(evidence.delivery(data["requested_ids"], body[field], data.get("evidence_gaps", []),
                                              "byte_budget" if end < n or offset else "result_limit"))
            observability.sources(r.get("event_id") for r in body[field] if isinstance(r, dict))
            if end < n:
                next_cursor = f"{identity}:{end}"
            if more or end < n or offset:
                body.update(truncated=True, complete=False, fallback_required=True)
                if "row_count" in body:
                    body["row_count"] = count
        status = describe_delivery(body, method, info, args, offset, more, count, next_cursor)
        if n is not None and (not more or "total_matches" in data):
            status["total"] = data.get("total_matches", n)
        if status["complete"] and any(key not in body for key in domain_keys(method)):
            status.update(status="partial", complete=False, contract_warning="required_field_unavailable")
        body["_ithz"] = status
        result = _output(body)
        size = len(encoded({"jsonrpc": "2.0", "id": req_id, "result": result}))
        return result, size

    result, size = render(n)
    if size <= budget:
        return result
    if n:
        low, high, best = offset + 1, n - 1, None
        while low <= high:
            mid = (low + high) // 2
            candidate, length = render(mid)
            if length <= budget:
                best = candidate
                low = mid + 1
            else:
                high = mid - 1
        if best:
            return render(offset + best["structuredContent"]["_ithz"]["count"])[0]
    observability.sources(())
    summary = keep_receipts(data)
    if n and offset < n:
        row = rows[offset]
        key = (row.get("evidence_id") or row.get("event_id")) if isinstance(row, dict) else None
        summary[field] = []
        summary.update(row_count=0, skipped_offset=offset, skipped_reason="row_exceeds_transport")
        if data.get("requested_ids"):
            from . import evidence
            summary.update(evidence.delivery(data["requested_ids"], [], data.get("evidence_gaps", []), "byte_budget"))
        if key and info.get("generation_after"):
            summary["undelivered_row"] = {"id": key, "reason": "row_exceeds_transport",
                "tool": "ithz_archive_get_evidence", "arguments": {
                    "identifier": key, "expected_archive_sha256": info["generation_after"],
                    **{k: args[k] for k in ("project", "memory_zone", "memory_zone_path", "as_of_event", "as_of_utc") if k in args}}}
    elif data.get("requested_ids"):
        from . import evidence
        summary.update(evidence.delivery(data["requested_ids"], [], data.get("evidence_gaps", []), "byte_budget"))
    summary.update(truncated=True, fallback_required=True, complete=False, original_response_bytes=size,
                   truncation_reason="max_response_bytes", max_response_bytes=budget,
                   original_sha256=hashlib.sha256(encoded(data)).hexdigest())
    following = f"{identity}:{offset+1}" if n and offset + 1 < n else None
    meta = describe_delivery(summary, method, info, args, offset, bool(following), 0, following)
    meta.update(total=data.get("total_matches", n), source_status=result["structuredContent"]["_ithz"]["status"])
    packed = _output({**summary, "_ithz": meta})
    if len(encoded(packed)) + len(encoded(req_id)) + 48 > budget:
        # Even the summary cannot be delivered. Keep the decision and deny action.
        desc = data.get("final") if isinstance(data.get("final"), dict) else data
        essential = {k: v for k, v in keep_receipts(desc).items() if k in
                     {"case_id", "final_verdict", "valid", "commit_id", "appended", "operation_id",
                      "memory_synthesis_valid", "project_ledger_valid", "append_only_valid"}}
        if "undelivered_row" in summary:
            essential[field] = []
            key = summary["undelivered_row"]["id"]
            essential["undelivered_row"] = {"id": key, "tool": "ithz_archive_get_evidence",
                                           "reason": "row_exceeds_transport"}
            essential.update(not_delivered=[key], delivered_ids=[], missing_evidence=[key])
        essential.update(truncated=True, fallback_required=True, action_permitted=False,
                         reason="receipt_too_large", complete=False)
        return _output({**essential, "_ithz": meta})
    return packed


def classify(exc):
    from .publication import GenerationConflict, ArchiveWriteLockError
    if isinstance(exc, GenerationConflict):
        return "generation_conflict", "stale"
    if isinstance(exc, history.OperationConflict):
        return "operation_content_conflict", "error"
    from .control import Denied
    if isinstance(exc, Denied):
        return str(exc) if re.fullmatch("[a-z_]{3,72}", str(exc)) else "admission_denied", "error"
    if isinstance(exc, ArchiveWriteLockError):
        return "writer_busy", "error"
    if isinstance(exc, PermissionError):
        return "not_authorized", "error"
    if isinstance(exc, FileNotFoundError):
        return "source_unavailable", "invalid_source"
    if isinstance(exc, ValueError) and str(exc) in {
            "legacy_record_time_unavailable", "use_one_historical_cutoff", "event_cutoff_unavailable",
            "invalid_event_cutoff", "nonmonotonic_record_time", "explicit_time_offset_required",
            "cursor_requires_matching_generation", "record_bytes_or_offset_mismatch",
            "correction_target_unavailable", "correction_requires_new_clean_text",
            "invalid_or_too_large_event_range", "too_many_or_oversize_identifiers", "too_many_search_terms"}:
        return str(exc), "invalid_source"
    if isinstance(exc, ValueError):
        return "invalid_input_or_source", "invalid_source"
    if isinstance(exc, OSError):
        return "io_failure", "error"
    return "operation_failed", "error"


def execute(req_id, name, args, run, budget, *, direct=False, channel="mcp"):
    with observability.operation(name, "direct_rpc" if direct else channel, req_id) as info:
        try:
            value = run()
            if isinstance(value, dict):
                if value.get("replayed") is True:
                    info["outcome"] = "replayed"
                elif value.get("queued") is True:
                    info["outcome"] = "queued"
        except RpcError as exc:
            if exc.code in (-32601, -32602, -32001) or direct:
                raise
            value = {"error_code": exc.message, "error_status": "invalid_source"}
        except Exception as exc:
            code, state = classify(exc)
            if direct:
                raise RpcError(-32010, code) from exc
            value = {"error_code": code, "error_status": state,
                     "commit_state": "committed" if "commit_id" in info else "unconfirmed"}
            info["error_type"] = type(exc).__name__
        with observability.phase("serialize_response"):
            result = value if direct else tool_result(req_id, name, args, value, info, budget)
            response = envelope(req_id, result, budget)
            if not direct:
                meta = result["structuredContent"]["_ithz"]
                info["status"] = meta["status"]
            info["response_bytes"] = len(encoded(response))
        return response
