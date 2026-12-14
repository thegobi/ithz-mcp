import unittest
from pathlib import Path

from ithz_mcp.mcp_server import handle_request


class McpProfileInstructionsTests(unittest.TestCase):
    def instructions(self, mode):
        request = {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
        return handle_request(request, Path("."), "native-archive", mode)["result"]["instructions"]

    def test_both_profiles_point_to_the_focus_pack_before_full_fallback(self):
        for mode in ("read-only", "write-enabled"):
            with self.subTest(mode=mode):
                instructions = self.instructions(mode)
                self.assertIn("project.md", instructions)
                self.assertIn("ithz_workflow_plan", instructions)
                focus = instructions.index("ithz_focus_context_pack")
                for status in ("ithz_context_status", "ithz_workflow_profile_status"):
                    self.assertLess(instructions.index(status), focus)
                for pack in ("ithz_archive_get_context_pack", "ithz_get_context_pack"):
                    self.assertLess(focus, instructions.index(pack))
                self.assertIn("fallback_required", instructions)

    def test_both_profiles_keep_the_opt_out_visible_before_any_handoff(self):
        for mode in ("read-only", "write-enabled"):
            with self.subTest(mode=mode):
                instructions = self.instructions(mode)
                self.assertIn("ithz_archive_auto_checkpoint", instructions)
                self.assertRegex(instructions.lower(), r"opts?[- ]out|not to write")
        self.assertIn("separate write-enabled", self.instructions("read-only"))

    def test_writer_distinguishes_typed_memory_from_the_task_checkpoint(self):
        instructions = self.instructions("write-enabled")
        self.assertIn("no durable", instructions.lower())
        for term in ("typed", "ithz_archive_append_memory_record", "source-bound", "unverified", "redact", "summary_text"):
            self.assertIn(term, instructions)


if __name__ == "__main__":
    unittest.main()
