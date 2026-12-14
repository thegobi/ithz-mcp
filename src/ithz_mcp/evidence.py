"""Deterministic evidence resolution. An identifier is a source address, never a grant."""
from __future__ import annotations

import collections
import copy
import hashlib
import re
import threading
from datetime import datetime, timezone

from . import generations, history, observability
from .canonical_json import dumps
from .hashing import stable_json_hash
from .safety import redaction_block_reason

_NUMBERED = r"evt|ctx|dec|gate|wr|risk|snapshot|checkpoint|ckpt|pr|prompt|response"
_NUM = re.compile(rf"(?:{_NUMBERED})_[0-9]{{6,12}}", re.ASCII)
_FORM = re.compile(
    rf"(?<![\w])(?:(?:{_NUMBERED})_[0-9]\w*|(?:evt|dec|ctx)_\w+|(?:claim|note|pack|checkpoint):[\w][\w.-]{{0,127}}|STOP-[0-9]{{8}})(?!\w)",
    re.IGNORECASE,
)
_RUN = re.compile(r"(?<!\w)evt_([0-9]{6,12})\s*(?:-|–|—|\.\.)\s*(?:evt_)?([0-9]{6,12})(?!\w)", re.IGNORECASE)
_STOP = re.compile(r"STOP-[0-9]{8}", re.IGNORECASE)
_TEXT_MARKS = re.compile(r"[\u0000-\u0008\u000b-\u001f\u007f\u202a-\u202e\u2066-\u2069]")
_BINDINGS = {"claim_id": "claim", "note_id": "note", "pack_id": "pack", "checkpoint_id": "checkpoint"}
_MAX_REFS = 128
_CATALOGS = collections.OrderedDict()
_CATALOG_LOCK = threading.RLock()
_FLIGHTS = [threading.Lock() for _ in range(13)]


def clear_cache():
    with _CATALOG_LOCK:
        _CATALOGS.clear()


def requested(query):
    if not isinstance(query, str) or len(query.encode("utf-8")) > 65536:
        raise ValueError("query_too_large")
    expanded = {}
    for run in _RUN.finditer(query):
        start, end = map(int, run.groups())
        if start > end or end - start >= _MAX_REFS or any(f"{int(p):06d}" != p for p in run.groups()):
            raise ValueError("invalid_or_too_large_event_range")
        expanded[run.start()] = [f"evt_{n:06d}" for n in range(start, end+1)]
    found = list(dict.fromkeys(item for match in _FORM.finditer(query)
                               for item in expanded.get(match.start(), [match.group(0).rstrip(".").lower()])))
    if len(found) > _MAX_REFS or any(len(key) > 160 for key in found):
        raise ValueError("too_many_or_oversize_identifiers")
    return found


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})", value):
        raise ValueError("explicit_time_offset_required")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def safe_line(value):
    """Untrusted stored line breaks and bidi controls may not create citation rows."""
    return _TEXT_MARKS.sub(lambda m: f"\\u{ord(m.group(0)):04x}", " ".join(str(value).splitlines()))


def checked_sources(doc, manifest):
    expected = manifest.get("source_search_index_hash")
    if not expected and not doc.get("source_search_index_hash"):
        if doc.get("index_hash") != manifest.get("index_hash"):
            raise ValueError("legacy_index_mismatch")
        return
    body = {k: doc.get(k) for k in ("schema", "index_hash", "project_semantic_hash", "units")}
    if not (expected == doc.get("source_search_index_hash") and expected in (
            stable_json_hash(body), stable_json_hash({**body, "scan_hash": doc.get("scan_hash")}))):
        raise ValueError("source_index_mismatch")
    if doc.get("schema") != "ithz_mcp_source_search_index_v1" or not isinstance(doc.get("units"), list):
        raise ValueError("unsupported_source_index")
    for key in ("index_hash", "project_semantic_hash"):
        if key in manifest and doc.get(key) != manifest[key]:
            raise ValueError("source_index_manifest_mismatch")


def instruction_rows(project, exe, manifest, events, *, files=None):
    from . import native_archive_store as store
    from .instruction_memory import (INSTRUCTION_LOG_PATHS, INSTRUCTION_INDEX_PATH, ID_PREFIX_BY_TYPE,
                                     EVENT_KIND_BY_TYPE, _instruction_index)
    by_id, groups = {}, {}
    for kind, path in INSTRUCTION_LOG_PATHS.items():
        rows = history.rows(files.get(path, b"")) if files is not None else store._load_archive_jsonl_optional(project, path, str(exe))
        groups[kind] = rows
        for line, item in enumerate(rows, 1):
            key = item.get("instruction_id")
            payload = {k: item.get(k) for k in ("instruction_type", "profile", "scope", "source", "tags", "text", "metadata")}
            if (item.get("schema") != "ithz_mcp_durable_instruction_v1" or item.get("instruction_type") != kind or
                    key != f"{ID_PREFIX_BY_TYPE[kind]}_{line:06d}" or
                    item.get("semantic_instruction_hash") != stable_json_hash(payload)):
                raise ValueError("invalid_durable_instruction")
            by_id[key] = (item, path, line)
    if by_id or manifest.get("instruction_index_hash"):
        derived = _instruction_index(groups)
        actual = (history.loads(files[INSTRUCTION_INDEX_PATH]) if files is not None else
                  store._load_archive_json(project, INSTRUCTION_INDEX_PATH, str(exe)))
        if (actual != derived or
                derived["instruction_index_hash"] != manifest.get("instruction_index_hash") or
                manifest.get("durable_instruction_count", len(by_id)) != len(by_id)):
            raise ValueError("instruction_index_mismatch")
    seen = set()
    for event in events:
        meta = event.get("metadata") or {}
        key = meta.get("instruction_id")
        if not key:
            continue
        if key not in by_id or key in seen:
            raise ValueError("unbound_decision_reference")
        item = by_id[key][0]
        if (any(item[k] != meta.get(k) for k in ("semantic_instruction_hash", "instruction_type", "scope", "profile"))
                or any(item[k] != event.get(k) for k in ("text", "source"))
                or event["kind"] != EVENT_KIND_BY_TYPE[item["instruction_type"]]):
            raise ValueError("decision_source_mismatch")
        seen.add(key)
    if seen != set(by_id):
        raise ValueError("unbound_instruction")
    return by_id


class Catalog:
    """Private, read-only after construction. Never return an alias into cached data."""

    def __init__(self, project, exe, view):
        from . import native_archive_store as store
        with observability.phase("load_events"):
            self.manifest = history.loads(view.read("manifest.json"))
            raw = view.read(store.EVENT_LOG_PATH)
            self.events = history.rows(raw)
        with observability.phase("verify_history"):
            store._check_history(project, str(exe), self.events, self.manifest, raw)
            from .verification import SEAL, local_status
            if SEAL in self.manifest:
                local_status(view.inventory())
            self.receipts = self.manifest.get(history.CHAIN, [])
            self.generation = view.sha
            self.instructions = instruction_rows(project, exe, self.manifest, self.events)
            self.sources = store.load_archive_source_search_index(project, str(exe))
            checked_sources(self.sources, self.manifest)
            self.typed = any("memory_record" in (e.get("metadata") or {}) for e in self.events)
            current = store._load_archive_json_optional(project, store.CURRENT_INDEX_PATH, {}, str(exe))
            # Compare actual units, not only their self-reported digest. For typed
            # memory the current view must be rederived using live policy on each read.
            if not self.typed:
                self.index = store._derive_current_index(self.events)
                if (current and self.index != current) or (
                        self.manifest.get("current_index_hash") and
                        self.manifest["current_index_hash"] != current.get("current_index_hash")):
                    raise ValueError("current_index_content_mismatch")
            else:
                self.index = None
        self.aliases = collections.defaultdict(list)
        self.revisions = collections.defaultdict(list)
        self.corrections = collections.defaultdict(list)
        self.prompt_ids = {}
        self.times = {}
        self.max_time = None
        self.ordered_time = True
        prompts = store._load_archive_jsonl_optional(project, store.PROMPT_LOG_PATH, str(exe))
        history.prompt_high_water(prompts)
        if len(prompts) != self.manifest.get("prompt_record_count", 0):
            raise ValueError("prompt_count_mismatch")
        for line, row in enumerate(prompts, 1):
            for field in ("record_id", "prompt_id", "response_id"):
                self.prompt_ids[row[field]] = (line, row)
        for receipt in self.receipts:
            stamp = instant(receipt["recorded_utc"])
            if self.max_time is not None and stamp < self.max_time:
                self.ordered_time = False
            self.max_time = stamp
            for line in range(receipt["first"], receipt["last"]+1):
                self.times[line] = stamp
        for n, event in enumerate(self.events, 1):
            eid = event["event_id"]
            self.aliases[eid].append(n)
            self.aliases[f"ctx_{n:06d}"].append(n)
            meta = event.get("metadata") or {}
            if meta.get("instruction_id"):
                self.aliases[meta["instruction_id"]].append(n)
            for key, prefix in _BINDINGS.items():
                if isinstance(meta.get(key), str):
                    self.aliases[prefix + ":" + meta[key].lower()].append(n)
            if event["source"] == "end_task_checkpoint" and event["text"].startswith("Task checkpoint:"):
                self.aliases[f"checkpoint_{n:06d}"].append(n)
                self.aliases[f"ckpt_{n:06d}"].append(n)
                for label in set(_STOP.findall(event["text"].split(". Summary:", 1)[0].lower())):
                    self.aliases[label].append(n)
            edges = event.get("supersedes") or []
            for target in [edges] if isinstance(edges, str) else edges:
                self.revisions[target].append(n)
            corr = meta.get("correction_of")
            if corr is not None:
                if not isinstance(corr, str) or not re.fullmatch(r"evt_[0-9]{6,12}", corr):
                    raise ValueError("invalid_correction_link")
                target = int(corr[4:])
                if (not 0 < target < n or self.events[target-1]["event_id"] != corr or
                        meta.get("corrected_sha256") != stable_json_hash(self.events[target-1])):
                    raise ValueError("correction_target_mismatch")
                self.corrections[corr].append(n)
        self.synthesis = None if self.typed else store._derive_memory_synthesis(self.events)
        self.normalized = [store._searchable_text(unit) for unit in self.index["searchable_units"]] if self.index else None

    def cutoff(self, as_of_event, as_of_utc):
        if as_of_utc is not None and as_of_event is not None:
            raise ValueError("use_one_historical_cutoff")
        if as_of_event is not None:
            if not isinstance(as_of_event, str) or not re.fullmatch(r"evt_[0-9]{6,12}", as_of_event):
                raise ValueError("invalid_event_cutoff")
            matches = self.aliases.get(as_of_event)
            if not matches:
                raise ValueError("event_cutoff_unavailable")
            return matches[0]
        if as_of_utc is not None:
            at = instant(as_of_utc)
            if not self.ordered_time:
                raise ValueError("nonmonotonic_record_time")
            if self.events and (not self.receipts or (self.receipts[0]["first"] > 1 and
                    at < self.times[self.receipts[0]["first"]])):
                raise ValueError("legacy_record_time_unavailable")
            return max((n for n, stamp in self.times.items() if stamp <= at), default=0)
        return len(self.events)


def catalog(project, exe):
    from . import native_archive_store as store
    pinned = generations.view(store.project_archive_path(project), exe)
    # Pin the container even for a warm lookup. The key includes the codec binary.
    key = pinned.key
    with _FLIGHTS[hash(key) % len(_FLIGHTS)]:
        with _CATALOG_LOCK:
            if key in _CATALOGS:
                _CATALOGS.move_to_end(key)
                return _CATALOGS[key]
        with observability.phase("build_index"):
            doc = Catalog(project, exe, pinned)
        if len(doc.events) <= 100_000 and pinned.size <= 64 << 20:
            with _CATALOG_LOCK:
                _CATALOGS[key] = doc
                while len(_CATALOGS) > 3 or (len(_CATALOGS) > 1 and sum(
                        len(c.events) for c in _CATALOGS.values()) > 120_000):
                    _CATALOGS.popitem(last=False)
        return doc


def original_id(row):
    return row.get("event_id") or row.get("evidence_id")


def _logical_state(cat, eid, n, cutoff, active_ids, superseded):
    event = cat.events[n-1]
    meta = event.get("metadata") or {}
    record = meta.get("memory_record")
    links = [cat.events[i-1]["event_id"] for i in cat.revisions.get(eid, ()) if i <= cutoff]
    historical = eid in superseded
    active = bool(record) and eid in active_ids and not historical
    state = "superseded" if historical else ("active" if active else "unverified_history") if record else "observed"
    return {"temporal_status": state, "superseded_by": links if historical else [],
            "supersedes": copy.deepcopy(event.get("supersedes") or []),
            "corrections": [cat.events[i-1]["event_id"] for i in cat.corrections.get(eid, ()) if i <= cutoff],
            "recorded_utc": cat.times[n].isoformat() if n in cat.times else None,
            "verification_state": "active" if active else "unverified_history" if record else "legacy_unverified_abstraction",
            "valid_from": (record or {}).get("valid_from") or None,
            "valid_until": (record or {}).get("valid_until") or None,
            "authority": "evidence_only", "unicode_warning": "replacement_character" if "\ufffd" in event["text"] else None}


def states(cat, cutoff):
    from . import native_archive_store as store
    if cat.typed:
        active, superseded = store._active_events(cat.events[:cutoff])
        return {r["event_id"] for r in active}, superseded
    return set(), {eid for eid, positions in cat.revisions.items() if positions[0] <= cutoff}


def resolve(cat, project, exe, key, cutoff, current, *, historical=False):
    """Return one exact record and its display row. Never substitute a mention."""
    from . import native_archive_store as store

    def denied(reason, **details):
        return None, None, {"id": key, "reason": reason, **details}

    numbers = cat.aliases.get(key, [])
    line, eid, event, state = 1, None, None, {"authority": "evidence_only", "temporal_status": "observed"}
    if not (_NUM.fullmatch(key) or _STOP.fullmatch(key) or ":" in key):
        return denied("invalid_identifier")
    if _NUM.fullmatch(key):
        suffix = key.rsplit("_", 1)[-1]
        if int(suffix) < 1 or f"{int(suffix):06d}" != suffix:
            return denied("invalid_identifier")
    when = [p for p in numbers if p <= cutoff]
    if len(when) > 1:
        return denied("ambiguous_identifier", candidates=[cat.events[n-1]["event_id"] for n in when[:32]],
                      candidate_count=len(when))
    if when:
        n = when[0]
        record = event = cat.events[n-1]
        text, eid, kind = event["text"], event["event_id"], event["kind"]
        state = _logical_state(cat, eid, n, cutoff, *current)
        path, line = store.EVENT_LOG_PATH, n
        if key in cat.instructions:
            record, path, line = cat.instructions[key]
        elif key.startswith("ctx_"):
            path, line = "context-commits/" + key + ".json", 1
            record = store._load_archive_json(project, path, str(exe))
            parent = f"ctx_{n-1:06d}" if n > 1 else None
            if (record.get("context_commit_id") != key or record.get("event_id") != eid or
                    record.get("parent") != parent or record.get("parents") != ([parent] if parent else []) or
                    record.get("semantic_event_hash") != store._event_semantic_key(event) or
                    record.get("semantic_context_hash") != stable_json_hash(
                        {k: v for k, v in record.items() if k not in ("context_commit_id", "semantic_context_hash")}) or
                    record.get("text") != event["text"][:1000]):
                raise ValueError("context_commit_mismatch")
            text = record["text"]
    elif key in cat.prompt_ids:
        path = store.PROMPT_LOG_PATH
        line, record = cat.prompt_ids[key]
        if record.get("local_only") or not record.get("team_sync_allowed", False):
            return denied("restricted_source")
        if historical:
            return denied("record_time_unavailable")
        text, kind = " ".join(record.get(k, "") for k in ("prompt_summary", "response_summary")), "prompt_summary"
    elif key.startswith("snapshot_"):
        if historical:
            return denied("record_time_unavailable")
        snapshots = store._snapshot_index(project, str(exe))["snapshots"]
        found = [s for s in snapshots if s.get("snapshot_id") == key]
        if len(found) != 1:
            return denied("ambiguous_identifier" if found else "not_found")
        path = "snapshots/" + key + ".json"
        record = store._load_archive_json(project, path, str(exe))
        body = {k: record[k] for k in ("label", "event_count", "current_index_hash", "memory_synthesis_hash", "prompt_count") if k in record}
        if (any(record.get(k) != v for k, v in found[0].items()) or
                record.get("snapshot_hash") != stable_json_hash(body) or
                not 0 <= record["event_count"] <= len(cat.events)):
            raise ValueError("invalid_snapshot_link")
        text, kind = f"{record['label']} ({record['event_count']} events)", "snapshot"
        state["temporal_status"] = "snapshot"
    else:
        return denied("outside_cutoff" if numbers else "not_found")
    restricted = store._secret_like_payload_paths(record)
    if redaction_block_reason(text) or redaction_block_reason(kind) or (restricted and
            (record is not event or not all(p.startswith("$.metadata.") for p in restricted))):
        return denied("redaction_required")
    if restricted:
        # A non-display field can be sensitive. Never deliver its bytes, a
        # replacement record masquerading as original, or a full-record flag.
        state["record_access"] = "metadata_withheld"
        state["record_access_reason"] = "redaction_required"
    row = {"path": path, "line": line, "kind": "memory_" + kind, "text": text,
           "event_id": eid, "evidence_id": key, "matched_query_terms": [key],
           "record_sha256": stable_json_hash(record), "event_sha256": stable_json_hash(event) if event else None,
           "query_term_coverage": 1.0, "why_selected": "exact_identifier", "score": 1000000, **state}
    if historical:
        row["trust_at_cutoff"] = "not_attested"
    return row, record, None


def resolve_all(cat, project, exe, query, cutoff, current, historical):
    ids, rows, errors = requested(query), [], []
    for key in ids:
        row, _, error = resolve(cat, project, exe, key, cutoff, current, historical=historical)
        if error:
            errors.append(error)
        else:
            rows.append(row)
    return ids, rows, errors


def delivery(ids, rows, errors, reason="result_limit", partial=()):
    delivered = list(dict.fromkeys(r["evidence_id"] for r in rows if r.get("why_selected") == "exact_identifier"))
    missing = [k for k in ids if k not in delivered]
    known = {e["id"]: e for e in errors}
    gaps = [known.get(key, {"id": key, "reason": reason}) for key in missing]
    redacted = [r["evidence_id"] for r in rows if r.get("record_access") == "metadata_withheld"]
    return {"requested_ids": ids, "delivered_ids": delivered, "restricted_records": redacted,
            "missing_evidence": missing, "evidence_gaps": gaps,
            "not_delivered": [g["id"] for g in gaps if g["reason"] in ("result_limit", "byte_budget")],
            "excerpt_ids": list(partial), "fallback_required": bool(missing or partial or redacted),
            "complete": not missing and not partial and not redacted}



@generations.consistent
def get_evidence(project, identifier, native_exe=None, memory_zone="nearest", memory_zone_path=None, *,
                 as_of_event=None, as_of_utc=None, offset=0, expected_archive_sha256=None):
    """Get original logical record bytes, paged without truncating JSON or changing Unicode."""
    import base64
    from pathlib import Path
    from . import native_archive_store as store
    from .publication import GenerationConflict
    zone = store.resolve_memory_zone(project, memory_zone, memory_zone_path)
    root = Path(zone.active_root)
    exe = store.locate_native_ithz(native_exe)
    cat = catalog(root, exe)
    if expected_archive_sha256 is not None and expected_archive_sha256 != cat.generation:
        raise GenerationConflict("archive changed before evidence page")
    if type(offset) is not int or offset < 0 or (offset and not expected_archive_sha256):
        raise ValueError("cursor_requires_matching_generation")
    key = identifier.lower()
    if requested(key) != [key]:
        return {**delivery([key], [], [{"id": key, "reason": "invalid_identifier"}]), "found": False, "generation": cat.generation}
    cutoff = cat.cutoff(as_of_event, as_of_utc)
    row, record, error = resolve(cat, root, exe, key, cutoff, states(cat, cutoff),
                                 historical=as_of_event is not None or as_of_utc is not None)
    if error:
        return {**delivery([key], [], [error]), "found": False, "generation": cat.generation}
    if row.get("record_access") == "metadata_withheld":
        observability.sources([row["event_id"]])
        return {**delivery([key], [row], []), "generation": cat.generation, "found": True,
                "source": row, "record_delivered": False, "reason": "redaction_required",
                "as_of_event_count": cutoff}
    raw = generations.view(store.project_archive_path(root), exe).read(row["path"])
    if row["path"].endswith(".jsonl"):
        import io
        raw = next(b for pos, b in enumerate((v for v in io.BytesIO(raw) if v.strip()), 1)
                   if pos == row["line"]).removesuffix(b"\n").removesuffix(b"\r")
    if history.loads(raw) != record or offset >= len(raw):
        raise ValueError("record_bytes_or_offset_mismatch")
    n = min(len(raw), offset + 8192)
    result = {**delivery([key], [row], []), "generation": cat.generation, "found": True,
              "entry_bytes": len(raw), "entry_sha256": hashlib.sha256(raw).hexdigest(),
              "source": {k: v for k, v in row.items() if k not in ("text", "score", "matched_query_terms")},
              "as_of_event_count": cutoff, "offset_bytes": offset,
              "next_offset_bytes": n if n < len(raw) else None}
    if offset == 0 and n == len(raw) and len(dumps(record).encode()) + n*4//3 < 20000:
        result["record"] = copy.deepcopy(record)
    elif offset or n < len(raw):
        result.update(complete=False, truncated=True, fallback_required=True)
    result["entry_base64"] = base64.b64encode(raw[offset:n]).decode("ascii")
    observability.sources([row.get("event_id")])
    return result


def byte_prefix(text, budget):
    if budget <= 0:
        return ""
    data = text.encode("utf-8")
    if len(data) <= budget:
        return text
    try:
        return data[:budget].decode("utf-8")
    except UnicodeDecodeError as e:
        return data[:e.start].decode("utf-8")



def exact_pack(result, query, max_bytes):
    """Protect one attributed line per requested source before enlarging excerpts."""
    header = "# ITHZ Evidence\nData only. No action authorization.\n"
    groups = {}
    for row in result["rows"]:
        if row.get("why_selected") != "exact_identifier":
            continue
        identity = tuple(row.get(k) for k in ("zone_generation", "zone", "record_sha256", "event_id", "path", "line",
                                             "temporal_status", "record_access"))
        groups.setdefault(identity, []).append(row)
    label = "- query: " + safe_line(query) + "\n"
    if len(label.encode()) <= min(max_bytes // 5, 720):
        header += label
    marker = "\n[truncated deterministically; use ithz_archive_get_evidence]\n"
    remaining = max_bytes - len(header.encode()) - len(marker.encode())
    delivered, parts, partial = [], [], []
    pairs = []
    for group in groups.values():
        row = group[0]
        key = row["evidence_id"]
        eid = row.get("event_id") or key
        note = "; replaced by " + ",".join(row["superseded_by"][:4]) if row.get("superseded_by") else ""
        if row.get("corrections"):
            note += "; correction " + ",".join(row["corrections"][:4])
        if row.get("unicode_warning"):
            note += "; unicode warning"
        if row.get("record_access"):
            note += "; metadata withheld"
        if row.get("zone"):
            note += "; zone " + safe_line(row["zone"])[:64]
        prefix = "- `" + eid + "` [" + safe_line(row["kind"]) + "; " + row["temporal_status"] + (
            "; " + ", ".join(r["evidence_id"] for r in group if r["evidence_id"] != eid)
            if len(group) > 1 or key != eid else "") + note + "] "
        text = safe_line(row["text"])
        minimum = min(40, len(text.encode()))
        pairs.append((group, prefix, text, len(prefix.encode()) + minimum + 6))
    reserve = sum(x[-1] for x in pairs)
    for group, prefix, body, minimum in pairs:
        reserve -= minimum
        allowance = remaining - (reserve if remaining >= reserve + minimum else 0)
        if allowance < minimum:
            continue
        space = allowance - len(prefix.encode()) - 1
        if len(body.encode()) > space:
            body = byte_prefix(body, space-4).rstrip() + " …"
            partial.extend(r["evidence_id"] for r in group)
        line = prefix + body + "\n"
        parts.append(line)
        remaining -= len(line.encode())
        delivered.extend(group)
    delivered.sort(key=lambda r: result["requested_ids"].index(r["evidence_id"]))
    info = delivery(result["requested_ids"], delivered, result["evidence_gaps"], "byte_budget", partial)
    truncated = bool(info["not_delivered"] or partial)
    text = header + "".join(parts)
    if truncated:
        text += marker
    if info["missing_evidence"]:
        text += byte_prefix("\n## Evidence Gaps\n- Missing " + ", ".join(info["missing_evidence"]) + "\n",
                            max_bytes-len(text.encode()))
    text = byte_prefix(text, max_bytes)
    observability.sources([r.get("event_id") for r in delivered])
    return {**info, "text": text, "bytes": len(text.encode()), "truncated": truncated,
            "exact_evidence": True, "generation": result["generation"],
            "as_of_event_count": result["as_of_event_count"], "active_memory_zone": result["active_memory_zone"],
            "source_receipts": [{**{k: row[k] for k in ("event_id", "evidence_id", "record_sha256", "temporal_status",
                                                   "why_selected", "path", "line", "authority")},
                                 **{k: row[k] for k in ("corrections", "superseded_by", "supersedes", "zone",
                                                       "unicode_warning", "trust_at_cutoff", "record_access") if row.get(k)}} for row in delivered],
            "context_pack_hash": stable_json_hash({"generation": result["generation"], "query": query, "text": text})}




_CITATION = re.compile(r"(?m)^- \x60(?:evt_([0-9]{6,12})|events/events\.jsonl:([1-9][0-9]*))\x60 \[")


def cited_events(text):
    return [f"evt_{int(first or second):06d}" for first, second in _CITATION.findall(text)]


def bounded_lines(text, budget):
    if type(budget) is not int or budget < 1:
        raise ValueError("invalid_evidence_budget")
    if len(text.encode()) <= budget:
        return text, False
    marker = "\n[truncated deterministically]\n"
    if budget <= len(marker):
        return byte_prefix(marker, budget), True
    cut = byte_prefix(text, budget - len(marker))
    return (cut if cut.endswith("\n") else cut.rpartition("\n")[0]) + marker, True


@generations.consistent
def correct_event(project, event_id, text, expected_archive_sha256, operation_id, native_exe=None,
                  memory_zone="nearest", memory_zone_path=None):
    """Append an attributed correction. No supersession or retroactive acceptance."""
    from pathlib import Path
    from . import native_archive_store as store
    zone = store.resolve_memory_zone(project, memory_zone, memory_zone_path)
    root = Path(zone.active_root)
    doc = catalog(root, store.locate_native_ithz(native_exe))
    if (not re.fullmatch(r"evt_[0-9]{6,12}", event_id) or not re.fullmatch(r"[a-f0-9]{64}", expected_archive_sha256)
            or len(doc.aliases.get(event_id, [])) != 1):
        raise ValueError("correction_target_unavailable")
    row = doc.events[doc.aliases[event_id][0]-1]
    if row["text"] == text or "\ufffd" in text:
        raise ValueError("correction_requires_new_clean_text")
    return store.archive_append_event(root, "correction", text, "attributed_correction", ["correction"],
              native_exe, "current", metadata={"correction_of": event_id, "corrected_sha256": stable_json_hash(row)},
              operation_id=operation_id, expected_archive_sha256=expected_archive_sha256)

