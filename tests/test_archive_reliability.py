from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ithz_mcp import generations, history, publication
from ithz_mcp import native_archive_store as store
from ithz_mcp.hashing import sha256_file
from ithz_mcp.safety import validate_archive_path


class Publication(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.target = self.root / "project.ithz"
        self.target.write_bytes(b"old")
        self.before = sha256_file(self.target)

    def test_only_descriptor_owner_can_publish(self):
        with publication.stage(self.target) as d:
            candidate = d / "new"
            candidate.write_bytes(b"new")
            with self.assertRaises(publication.ArchiveWriteLockError):
                publication.publish(self.target, candidate, self.before, lambda _: None)
            self.assertEqual(self.target.read_bytes(), b"old")

    def test_third_process_cannot_enter_and_crash_releases(self):
        code = ("import sys,time;from pathlib import Path;from ithz_mcp.publication import writer\n"
                "with writer(Path(sys.argv[1]),.03):\n print('acquired',flush=True)\n sys.stdin.readline()")
        proc = subprocess.Popen([sys.executable, "-B", "-c", code, self.target], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self.assertEqual(proc.stdout.readline().strip(), b"acquired")
            with self.assertRaises(store.ArchiveWriteLockError):
                with store._archive_write_lock(self.target, wait_seconds=.15):
                    self.fail("waiter entered")
            third = subprocess.run([sys.executable, "-B", "-c", code, self.target], input=b"\n", capture_output=True, timeout=30)
            self.assertNotEqual(third.returncode, 0)
            self.assertIn(b"archive_write_lock_busy", third.stderr)
            self.assertIsNone(proc.poll())
        finally:
            proc.kill()
            proc.communicate(timeout=10)
        with store._archive_write_lock(self.target, wait_seconds=0):
            self.assertEqual(self.target.read_bytes(), b"old")

    def test_legacy_lock_never_deleted(self):
        lock = self.root / "project.ithz.lock"
        lock.write_text('{"pid":0,"created_utc":"2000-01-01T00:00:00Z"}')
        store.cleanup_native_plan_artifacts(self.root)
        with self.assertRaises(store.ArchiveWriteLockError):
            with store._archive_write_lock(self.target, wait_seconds=0):
                self.fail("old writer ignored")
        self.assertTrue(lock.exists())

    def test_critical_section_exception_never_mistaken_for_contention(self):
        with self.assertRaisesRegex(FileExistsError, "inner"):
            with store._archive_write_lock(self.target):
                raise FileExistsError("inner")

    def test_stale_writer_rechecked_after_verification(self):
        with publication.writer(self.target, .2), publication.stage(self.target) as d:
            candidate = d / "new"
            candidate.write_bytes(b"new")
            with self.assertRaises(publication.GenerationConflict):
                publication.publish(self.target, candidate, self.before, lambda _: self.target.write_bytes(b"newer"))
            self.assertEqual(self.target.read_bytes(), b"newer")

    def test_no_partial_success_on_io_failure(self):
        for fault, error in (("fsync", errno.ENOSPC), ("replace", errno.EACCES), ("replace", errno.EXDEV)):
            with self.subTest(fault=fault, error=error), publication.writer(self.target, .1), publication.stage(self.target) as d:
                candidate = d / "new"
                candidate.write_bytes(b"new")
                with patch.object(os, fault, side_effect=OSError(error, "injected")), self.assertRaises(OSError):
                    publication.publish(self.target, candidate, self.before, lambda _: None)
                self.assertEqual(self.target.read_bytes(), b"old")
        with publication.writer(self.target, .1), publication.stage(self.target) as d:
            candidate = d / "new"
            candidate.write_bytes(b"new")
            def reject(path):
                raise RuntimeError("codec")
            with self.assertRaisesRegex(RuntimeError, "codec"):
                publication.publish(self.target, candidate, self.before, reject)
            self.assertEqual(self.target.read_bytes(), b"old")
            with self.assertRaises(publication.GenerationConflict):
                publication.publish(self.target, candidate, self.before, lambda p: p.write_bytes(b"altered"))
            self.assertEqual(self.target.read_bytes(), b"old")

    def test_invalid_archive_paths(self):
        for name in ("", "a//b", "a/./b", "c:x", "foo:bar", "NUL.txt", "a/..", "test\\x", "test\tz", "/usr", "aa. "):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_archive_path(name)

    def test_hardlinked_lock_is_rejected(self):
        guard = self.root / "project.ithz.writer"
        os.link(self.target, guard)
        with self.assertRaises(ValueError):
            with publication.writer(self.target, 0):
                self.fail("unsafe lock")
        self.assertEqual(self.target.read_bytes(), b"old")


class Archive(unittest.TestCase):
    def setUp(self):
        try:
            self.exe = store.locate_native_ithz()
        except FileNotFoundError:
            self.skipTest("requires native codec")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.target = self.root / "project.ithz"
        store.build_native_archive(self.root)
        self.addCleanup(generations.clear_cache)

    def append(self, text="record", oid="release-1", **kwargs):
        return store.archive_append_event(self.root, "note", text, operation_id=oid, **kwargs)

    def test_operation_bound_to_content_and_generation(self):
        first = self.append()
        committed = sha256_file(self.target)
        before = first["update"]["archive_sha256_before"]
        self.assertEqual(first["update"]["archive_sha256_after"], committed)
        again = self.append(expected_archive_sha256=before)
        self.assertTrue(again["replayed"])
        self.assertFalse(again["appended"])
        self.assertEqual(again["event"], first["event"])
        self.assertEqual(again["update"]["operation_hash"], first["update"]["operation_hash"])
        with self.assertRaises(history.OperationConflict):
            self.append("different")
        with self.assertRaises(publication.GenerationConflict):
            self.append("stale", "release-2", expected_archive_sha256=before)
        self.assertEqual(sha256_file(self.target), committed)
        self.assertFalse(store.build_native_archive(self.root)["created"])
        self.assertEqual(sha256_file(self.target), committed)

    def test_invalid_unicode_before_mutation(self):
        before = sha256_file(self.target)
        for text in ("\ud800", "unpaired\udcff", "\ud800\ud800"):
            with self.assertRaises(ValueError):
                self.append(text)
        self.assertEqual(before, sha256_file(self.target))

    def test_timeout_repack_uses_pristine_generation(self):
        old = store._run_native_bytes
        calls = []
        def timeout(argv, exe, **kwargs):
            if argv[0] == "--update-files":
                path = Path(argv[1])
                self.assertNotEqual(path, self.target)
                path.write_bytes(b"dirty")
                calls.append("timeout")
                return subprocess.CompletedProcess(argv, 124, b"", b"")
            return old(argv, exe, **kwargs)
        with patch.object(store, "_run_native_bytes", side_effect=timeout):
            self.append()
        self.assertEqual(calls, ["timeout"])
        self.assertEqual(len(store._memory_events(self.root)), 1)
        self.assertTrue(store.archive_memory_index_status(self.root)["index_valid"])

    def test_preserve_raw_prefix_even_after_rebuild(self):
        self.append()
        original = store.extract_archive_file_bytes(self.root, store.EVENT_LOG_PATH)
        self.append("replacement", "release-2", supersedes="evt_000001")
        after = store.extract_archive_file_bytes(self.root, store.EVENT_LOG_PATH)
        self.assertTrue(after.startswith(original))
        store.archive_rebuild_derived_indexes(self.root)
        self.assertEqual(after, store.extract_archive_file_bytes(self.root, store.EVENT_LOG_PATH))
        self.assertTrue(store.archive_memory_index_status(self.root)["append_only_valid"])

    def test_snapshot_stays_consistent_during_replacement(self):
        self.append()
        first = self.target.read_bytes()
        self.append("another", "release-2")
        second = self.target.read_bytes()
        self.target.write_bytes(first)
        original = store._memory_events
        def switch(*a, **k):
            events = original(*a, **k)
            candidate = self.root / "outside.ithz"
            candidate.write_bytes(second)
            os.replace(candidate, self.target)
            return events
        with patch.object(store, "_memory_events", side_effect=switch):
            status = store.archive_memory_index_status(self.root)
        self.assertEqual(status["archive_sha256"], hashlib.sha256(first).hexdigest())
        self.assertTrue(status["index_valid"] and status["memory_synthesis_valid"])
        self.assertEqual(status["event_count"], 1)
        self.assertEqual(store.archive_memory_index_status(self.root)["event_count"], 2)

    def test_invalid_content_graph_and_derived_projection(self):
        self.append()
        self.append("more", "release-2")
        rows = store._memory_events(self.root)
        self.assertFalse(store._validate_append_only_events(rows))
        for bad in (rows[::-1], rows + rows, [dict(rows[0], text="changed"), rows[1]],
                    [dict(rows[0], supersedes=rows[1]["event_id"]), rows[1]]):
            self.assertTrue(store._validate_append_only_events(bad))
        data = store._load_archive_json(self.root, store.CURRENT_INDEX_PATH)
        data["searchable_units"][0]["text"] = "changed"
        store.update_archive_file_bytes(self.root, store.CURRENT_INDEX_PATH, json.dumps(data).encode())
        self.assertFalse(store.archive_memory_index_status(self.root)["index_valid"])

    def test_negative_control_no_stale_result_from_cache(self):
        store.archive_memory_index_status(self.root)
        self.target.write_bytes(self.target.read_bytes()[:-80])
        with self.assertRaises(RuntimeError):
            store.archive_memory_index_status(self.root)


if __name__ == "__main__":
    unittest.main()
