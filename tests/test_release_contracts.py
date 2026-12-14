"""Release invariants for compact evidence and scoped stream admission."""
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from ithz_mcp import control, focus_context, stream_archive, contracts


class ReleaseContracts(unittest.TestCase):
    def test_duplicates_removed_even_when_compact(self):
        quote = chr(96)
        line = f"- {quote}evt_000003{quote} [note] (score 8): Unique observation\n"
        raw = "## Selected Evidence\n" + line + line.replace("score 8", "score 7")
        data = focus_context.focus_context_pack_from_source({"text": raw}, "observation", 1000, 1000)
        self.assertEqual(data["text"].count("evt_000003"), 1)
        self.assertIn("Unique observation", data["text"])
        self.assertEqual(data["bytes"], len(data["text"].encode()))
        self.assertEqual(data["bytes_saved_vs_source"], len(raw.encode()) - data["bytes"])

    def test_complete_zero_rows_is_empty_but_missing_source_is_partial(self):
        for missing in ([], ["evt_000001"]):
            d = {"rows": [], "fallback_required": True, "complete": not missing, "missing_evidence": missing}
            meta = contracts.describe_delivery(d, "ithz_archive_search_context", {"request_id": "test"}, {}, 0, False, 0, None)
            self.assertEqual(meta["status"], "partial" if missing else "empty")

    @unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native provider required")
    def test_frozen_stream_and_two_serialized_adds(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td).resolve()
            call = stream_archive.dispatch
            with patch.dict(os.environ, {"ITHZ_FROZEN": "1"}):
                self.assertRaises(control.Denied, call, "ithz_stream_begin", p, {})
                self.assertFalse(any(p.iterdir()))
            session = call("ithz_stream_begin", p, {})["session"]
            def add(i):
                return call("ithz_stream_add", p, {"session": session, "name": f"unit{i}.txt", "data_base64": "YWJj"})
            with ThreadPoolExecutor(2) as pool:
                self.assertEqual([r["session"] for r in pool.map(add, (1, 2))], [session, session])
            self.assertEqual(call("ithz_stream_end", p, {"session": session})["session"], session)
            self.assertFalse((p / "project.ithz").exists())


class DiagnosticReferenceTests(__import__("unittest").TestCase):
    def test_only_canonical_references_appear_in_diagnostics(self):
        from ithz_mcp.native_archive_store import _validate_append_only_events
        for label in ("not-a-safe-label", "evt_999999", "evt_000001\\r\\nother"):
            errors = _validate_append_only_events([dict(event_id=label, text="api_key = should_not_store_in_memory")])
            self.assertEqual(errors, ["secret_like_event_text:position_1"])
