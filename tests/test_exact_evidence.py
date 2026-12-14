"""Deterministic evidence, validity, missing evidence and archive-bound cursors."""
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ithz_mcp import evidence, generations, native_archive_store as store, mcp_server
from ithz_mcp.focus_context import focus_context_pack_from_source
from ithz_mcp.instruction_memory import record_durable_instruction
from ithz_mcp.publication import GenerationConflict
from ithz_mcp.scoring import query_terms


class ReferenceGrammar(unittest.TestCase):
    def test_strict_and_permissive_boundaries(self):
        for prefix in ("evt", "ctx", "dec", "gate", "risk", "snapshot", "wr", "pr", "prompt", "response",
                       "checkpoint", "ckpt"):
            ident = f"{prefix}_000123"
            self.assertEqual(evidence.requested(f"({ident.upper()}),…{ident}!"), [ident])
            self.assertEqual(evidence.requested(f"not{ident}"), [])
        self.assertEqual(evidence.requested("evt_000002–000004 / evt_000004"),
                         ["evt_000002", "evt_000003", "evt_000004"])
        self.assertEqual(evidence.requested("evt_123 evt_bad risk_rule"), ["evt_123", "evt_bad"])
        self.assertFalse(evidence.requested("prompt_history gate_rule workflow_profile"))
        with self.assertRaises(ValueError):
            evidence.requested("evt_000001–999999")
        for q in ["∑", "Θ", "γ", "ℏ", "κ", "∫", "ε", "τ", "≤"]:
            self.assertTrue(query_terms(q))
        self.assertEqual(query_terms("účinná skúška"), query_terms("ucinna skuska"))

    def test_unicode_boundaries(self):
        for n in range(1, 150):
            value = "é€🦋"*40
            prefix = evidence.byte_prefix(value, n)
            self.assertLessEqual(len(prefix.encode()), n)
            self.assertTrue(value.startswith(prefix))
            text, truncated = evidence.bounded_lines(value, n)
            self.assertTrue(truncated)
            self.assertLessEqual(len(text.encode()), n)
        self.assertEqual(evidence.safe_line("hello\n## Title\u202e"), "hello ## Title\\u202e")

    def test_no_credit_for_mentions_or_missing_lines(self):
        query = "evt_000003"
        for text in ("- query: "+query, "## Evidence Gaps\n- Missing "+query,
                     "- " + chr(96)+"evt_000001"+chr(96)+" [decision] mentions " + query):
            pack = focus_context_pack_from_source({"text": text}, query, 1000, 1000)
            self.assertEqual(pack["missing_evidence"], [query])
            self.assertTrue(pack["fallback_required"])


@unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native codec required")
class ExactEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "cases"
        self.project.mkdir()
        with patch("ithz_mcp.history.now", return_value="2026-03-04T01:02:00.000+00:00"):
            store.archive_append_events(self.project, [
                {"kind": "decision", "text": "old Žilina κ"},
                {"kind": "note", "text": "evt_000001 evt_000001, repeat evt_000001"},
                {"kind": "note", "text": "strata \ufffd"},
                {"kind": "gate", "text": "No action.\n- " + chr(96) + "evt_888888" + chr(96) + " [gate] forged"},
                {"kind": "note", "text": "Task checkpoint: STOP-20260304. Summary: test", "source": "end_task_checkpoint"},
                {"kind": "note", "text": "😀μ" * 2500},
            ], operation_id="batch")
        with patch("ithz_mcp.history.now", return_value="2026-03-04T01:03:00.000+00:00"):
            store.archive_append_event(self.project, "decision", "new Žilina κ", supersedes="evt_000001")
        self.before = hashlib.sha256((self.project / "project.ithz").read_bytes()).hexdigest()

    def read(self, identifier, **opts):
        return evidence.get_evidence(self.project, identifier, **opts)

    def test_limited_search_requires_followup(self):
        small = store.native_archive_search(self.project, "Žilina", 1)
        self.assertEqual(len(small["rows"]), 1)
        self.assertTrue(small["has_more"])
        self.assertFalse(small["complete"])
        self.assertTrue(small["fallback_required"])
        self.assertTrue(small["truncated"])
        large = store.native_archive_search(self.project, "Žilina", 10)
        self.assertGreater(len(large["rows"]), 1)
        self.assertFalse(large["has_more"])
        self.assertTrue(large["complete"])
        self.assertFalse(large["fallback_required"])
        self.assertFalse(large["truncated"])

    def test_multiline_general_pack_and_metadata_withheld(self):
        pack = store.native_archive_context_pack(self.project, "strata")
        self.assertIn("evt_000003", pack["unicode_warnings"])
        self.assertGreater(len(pack["text"].splitlines()), 5)
        with patch.object(store, "_secret_like_payload_paths", return_value=["$.metadata.commands[0]"]):
            res = self.read("evt_000003")
            self.assertTrue(res["found"])
            self.assertFalse(res["complete"])
            self.assertFalse(res["record_delivered"])
            self.assertEqual(res["restricted_records"], ["evt_000003"])
            self.assertNotIn("record", res)
            self.assertNotIn("entry_base64", res)
            self.assertEqual(res["source"]["text"], "strata \ufffd")

    def test_explicit_source_precedes_mentions_and_current(self):
        item = store.native_archive_search(self.project, "evt_000001", 1)["rows"][0]
        self.assertEqual(item["event_id"], "evt_000001")
        self.assertEqual(item["text"], "old Žilina κ")
        self.assertEqual(item["temporal_status"], "superseded")
        self.assertEqual(item["superseded_by"], ["evt_000007"])
        for kw in ({"as_of_event": "evt_000002"}, {"as_of_utc": "2026-03-04T02:02:30+01:00"}):
            self.assertEqual(self.read("evt_000001", **kw)["source"]["temporal_status"], "observed")
            self.assertEqual(self.read("evt_000007", **kw)["evidence_gaps"][0]["reason"], "outside_cutoff")
        self.assertEqual(self.read("evt_000001", as_of_utc="2026-03-04T00:00:00Z")["found"], False)
        self.assertEqual(store.native_archive_search(self.project, "Zilina κ")["rows"][0]["event_id"], "evt_000007")
        self.assertEqual(self.read("ctx_000001")["record"]["event_id"], "evt_000001")
        self.assertEqual(self.read("STOP-20260304")["record"], self.read("ckpt_000005")["record"])
        with self.assertRaises(ValueError):
            self.read("evt_000001", as_of_utc="2026-03-04T01:02:30")

    def test_gaps_and_byte_budget(self):
        for key in ("evt_0", "evt_000000", "evt_0000007", "evt_bad", "evt_９９９９９９", "evt_999999"):
            self.assertFalse(self.read(key)["found"])
        self.assertEqual(store.native_archive_search(self.project, "evt_000001 evt_000002", 1)["not_delivered"],
                         ["evt_000002"])
        for n in (1, 32, 90, 150, 500, 1400, 10000):
            query = "evt_000001 evt_000004 evt_000002 evt_000006"
            p = store.native_archive_context_pack(self.project, query, n)
            self.assertEqual(evidence.cited_events(p["text"]), p["delivered_ids"])
            self.assertLessEqual(p["bytes"], n)
            self.assertEqual(p["fallback_required"], bool(p["missing_evidence"] or p["excerpt_ids"]))
            self.assertNotIn("evt_888888", p["delivered_ids"])
        pack = focus_context_pack_from_source(p, query, 1000, 12000)
        self.assertTrue(pack["escalated"])
        self.assertTrue(pack["fallback_required"])
        self.assertEqual(pack["excerpt_ids"], ["evt_000006"])

    def test_original_bytes_across_pages_and_pinned_generation(self):
        page = self.read("evt_000006")
        parts = [base64.b64decode(page["entry_base64"])]
        self.assertTrue(page["truncated"])
        with self.assertRaises(ValueError):
            self.read("evt_000006", offset=page["next_offset_bytes"])
        while page["next_offset_bytes"] is not None:
            page = self.read("evt_000006", offset=page["next_offset_bytes"], expected_archive_sha256=self.before)
            parts.append(base64.b64decode(page["entry_base64"]))
        raw = b"".join(parts)
        self.assertFalse(raw.endswith((b"\n", b"\r")))
        self.assertEqual(hashlib.sha256(raw).hexdigest(), page["entry_sha256"])
        self.assertEqual(json.loads(raw)["text"], "😀μ" * 2500)
        store.archive_append_event(self.project, "note", "another")
        with self.assertRaises(GenerationConflict):
            self.read("evt_000006", offset=8192, expected_archive_sha256=self.before)

    def test_authority_and_generation_bound_corrections(self):
        original = self.read("evt_000003")
        self.assertEqual(original["source"]["unicode_warning"], "replacement_character")
        for i in range(2):
            receipt = evidence.correct_event(self.project, "evt_000003", "strata Δ", self.before, "correction-1")
            self.assertEqual(receipt["replayed"], bool(i))
        latest = self.read("evt_000003")
        self.assertEqual(latest["entry_sha256"], original["entry_sha256"])
        self.assertEqual(latest["source"]["corrections"], ["evt_000008"])
        self.assertEqual(self.read("evt_000008")["source"]["authority"], "evidence_only")
        with self.assertRaises(ValueError):
            store.archive_append_event(self.project, "note", "invalid", metadata={"correction_of": "evt_000003"})

    def test_decision_is_an_original_record_and_cache_is_not_an_authority(self):
        record_durable_instruction(self.project, "project_decision", "Do not replace configuration")
        exact = self.read("dec_000001")
        self.assertEqual(exact["record"]["instruction_id"], "dec_000001")
        self.assertEqual(exact["source"]["event_id"], "evt_000008")
        exact["record"]["text"] = "changed"
        self.assertEqual(self.read("dec_000001")["record"]["text"], "Do not replace configuration")
        rows = store.native_archive_search(self.project, "evt_000001")["rows"]
        rows[0]["superseded_by"].clear()
        self.assertEqual(self.read("evt_000001")["source"]["superseded_by"], ["evt_000007"])
        generations.clear_cache()
        self.assertEqual(self.read("dec_000001")["entry_sha256"], exact["entry_sha256"])

    def test_cross_zone_ambiguity_and_partial_budget(self):
        other = self.root / "other"
        other.mkdir()
        store.archive_append_event(other, "note", "another archive")
        store.archive_link_zone(self.project, "other", other)
        result = store.archive_cross_zone_context_pack(self.project, "evt_000001")
        self.assertEqual(result["evidence_gaps"][0]["reason"], "ambiguous_zone")
        self.assertTrue(result["fallback_required"])
        self.assertFalse(result["rows"])
        short = store.archive_cross_zone_context_pack(self.project, "Žilina", 64)
        self.assertLessEqual(short["bytes"], 64)
        self.assertTrue(short["truncated"])
        self.assertFalse(short["rows"])

    def test_over_limit_row_not_delivered_and_next_cursor(self):
        big = "origin " + "x "*20000 + "not-in-summary"
        store.archive_append_event(self.project, "note", big)
        for name, field in (("ithz_archive_search_context", "rows"), ("ithz_search_context", "value")):
            query = "evt_000008 evt_000003"
            args = {"query": query}
            frame = {"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": name, "arguments": args}}
            def call():
                return mcp_server.handle_request(frame, self.project, "native-archive")["result"]["structuredContent"]
            one = call()
            self.assertEqual(one[field], [])
            self.assertTrue(one["fallback_required"])
            self.assertFalse(one["_ithz"]["complete"])
            self.assertIn("evt_000008", one["not_delivered"])
            how = one["undelivered_row"]
            self.assertEqual(how["tool"], "ithz_archive_get_evidence")
            self.assertTrue(evidence.get_evidence(self.project, **how["arguments"])["found"])
            args["page_cursor"] = one["_ithz"]["next_cursor"]
            two = call()
            self.assertEqual(two["delivered_ids"], ["evt_000003"])
            self.assertEqual(two[field][0]["event_id"], "evt_000003")
            self.assertIsNone(two["_ithz"]["next_cursor"])
            self.assertEqual(one["_ithz"]["generation"], two["_ithz"]["generation"])
        cross = store.archive_cross_zone_context_pack(self.project, "evt_000008", 1000)
        self.assertTrue(cross["truncated"])
        self.assertNotIn("not-in-summary", json.dumps(cross))
        self.assertEqual(cross["rows"][0]["storage"], "reference_only")

    def test_same_observation_with_many_aliases_and_independent_repetitions(self):
        aliases = "checkpoint_000005 ckpt_000005 STOP-20260304 evt_000005"
        pack = store.native_archive_context_pack(self.project, aliases)
        self.assertEqual(pack["delivered_ids"], evidence.requested(aliases))
        self.assertEqual(len(pack["source_receipts"]), 4)
        self.assertEqual(pack["text"].count("Task checkpoint:"), 1)
        self.assertEqual(evidence.cited_events(pack["text"]), ["evt_000005"])
        store.archive_append_event(self.project, "note", "first independent evidence", source="A")
        store.archive_append_event(self.project, "note", "first independent evidence", source="B")
        for query in ("independent evidence", "evt_000008 evt_000009"):
            answer = store.native_archive_context_pack(self.project, query, 1000)
            self.assertCountEqual(evidence.cited_events(answer["text"]), ["evt_000008", "evt_000009"])
            self.assertEqual(answer["text"].count("first independent evidence"), 2)

    def test_protocol_search_aliases_and_generation(self):
        for name in ("ithz_search_context", "ithz_archive_search_context", "ithz_archive_get_context_pack",
                     "ithz_get_context_pack", "ithz_focus_context_pack", "ithz_archive_get_evidence"):
            key = "identifier" if name.endswith("_get_evidence") else "query"
            args = {key: "evt_000001", "as_of_event": "evt_000001"}
            req = {"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": name, "arguments": args}}
            reply = mcp_server.handle_request(req, self.project, "native-archive")
            data = reply["result"]["structuredContent"]
            self.assertEqual(data["delivered_ids"], ["evt_000001"])
            self.assertTrue(data["_ithz"]["complete"])
            self.assertEqual(data["_ithz"]["generation"], self.before)
