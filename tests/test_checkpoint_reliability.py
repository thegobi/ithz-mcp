"""Atomic checkpoint, interruption, replay and worker isolation on disposable data."""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ithz_mcp import checkpoint_queue as queue, task_checkpoint as tc, native_archive_store as store, history, control
from ithz_mcp.hashing import sha256_file


@unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native codec")
class Checkpoints(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.project = self.base / "úloha Θ"
        self.project.mkdir()
        self.archive = self.project / "project.ithz"
        self.env = patch.dict(os.environ, {"LOCALAPPDATA": str(self.base / "app")})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.prompt = self.base / "prompt.txt"
        self.response = self.base / "response.txt"
        self.prompt.write_text("Test otázky Θ", encoding="utf-8")
        self.response.write_text("Odpoveď ε", encoding="utf-8")
        self.args = dict(project=self.project, task="Úloha", summary="a" * 1220 + "last",
                         prompt_file=self.prompt, response_file=self.response, create_snapshot=True,
                         snapshot_mode="full", operation_id="bundle.1")
        self.payload = dict(project=str(self.project), task="Queued Θ", summary="Test ε",
                            operation_id="queued.1", snapshot_mode="full", create_snapshot=True)

    def test_bundle_replay_and_commit_failure(self):
        store.archive_append_event(self.project, "note", "before")
        old = sha256_file(self.archive)
        with patch.object(store, "update_archive_files_bytes", side_effect=OSError("interruption")) as update:
            with self.assertRaises(OSError):
                tc.archive_finalize_task(**self.args)
            self.assertEqual(update.call_count, 1)
        self.assertEqual(sha256_file(self.archive), old)
        with patch.object(store, "update_archive_files_bytes", wraps=store.update_archive_files_bytes) as update:
            result = tc.archive_finalize_task(**self.args, expected_archive_sha256=old)
            self.assertEqual(update.call_count, 1)
        self.assertTrue(result["snapshot"]["snapshot_created"])
        self.assertEqual(result["snapshot"]["snapshot_id"], "snapshot_000001")
        self.assertEqual(result["prompt_record"]["record"]["prompt_id"], "prompt_000001")
        self.assertEqual(result["append"]["update"]["archive_sha256_after"], sha256_file(self.archive))
        from ithz_mcp.verification import verify_archive
        self.assertTrue(verify_archive(self.project, deep=True)["valid"])
        store.archive_append_event(self.project, "gate", "later")
        after = sha256_file(self.archive)
        again = tc.archive_finalize_task(**self.args, expected_archive_sha256=old)
        self.assertTrue(again["replayed"])
        self.assertEqual(result["append"]["checkpoint"], again["append"]["checkpoint"])
        for change in ({"summary": self.args["summary"]+"a"}, {"create_snapshot": False}):
            self.assertRaises(history.OperationConflict, tc.archive_finalize_task, **{**self.args, **change})
        self.response.write_text("changed")
        self.assertRaises(history.OperationConflict, tc.archive_finalize_task, **self.args)
        self.assertEqual(sha256_file(self.archive), after)

    def test_real_background_worker_has_one_receipt(self):
        def submit():
            return queue.enqueue(self.payload, "async_requested", {})
        job = submit()
        self.assertTrue(job["queued"])
        self.assertFalse(job["finalized"])
        deadline = time.monotonic() + 60
        while True:
            status = queue.status(self.project, job["job_id"])
            if status["status"] in ("failed", "completed") or time.monotonic() >= deadline:
                break
            time.sleep(.08)
        self.assertEqual(status["status"], "completed", status)
        self.assertEqual(status["result"]["archive_sha256_after"], sha256_file(self.archive))
        self.assertTrue(status["result"]["memory_synthesis_hash"])
        self.assertNotIn(self.payload["task"], Path(job["job_log"]).read_text(encoding="utf-8"))
        self.assertTrue(submit()["replayed"])
        self.assertRaises(history.OperationConflict, queue.enqueue, {**self.payload, "summary": "different"}, "", {})
        self.assertRaises(ValueError, queue.status, self.base, job["job_id"])
        self.assertEqual(store.archive_memory_index_status(self.project)["event_count"], 3)

    def test_launch_failure_and_stop_between_enqueue_and_worker(self):
        with patch.object(queue.subprocess, "Popen", side_effect=OSError("launch")):
            self.assertRaises(OSError, queue.enqueue, self.payload, "", {})
        with patch.object(queue.subprocess, "Popen") as start:
            job = queue.enqueue(self.payload, "async", {})
            self.assertEqual(start.call_count, 1)
            self.assertTrue(queue.enqueue(self.payload, "async", {})["replayed"])
            self.assertEqual(start.call_count, 1)
        with patch.dict(os.environ, {"ITHZ_FROZEN": "1"}):
            self.assertRaises(control.Denied, queue.worker, Path(job["job_input"]), job["request_hash"])
        self.assertFalse(self.archive.exists())
        self.assertEqual(queue.status(self.project, job["job_id"])["status"], "failed")

    def test_invalid_prior_to_creation(self):
        self.assertRaises(ValueError, tc.archive_finalize_task, **{**self.args, "snapshot_mode": "unknown"})
        self.assertRaises(ValueError, tc.archive_finalize_task, **{**self.args, "response_file": None})
        self.assertRaises(ValueError, queue.enqueue, {**self.payload, "_job_log": "not-supported"}, "", {})
        self.assertFalse(self.archive.exists())
