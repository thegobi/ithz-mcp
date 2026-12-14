"""Regressions for second-pass storage review. Only synthetic projects are used."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ithz_mcp import generations, git_merge_driver, history, publication
from ithz_mcp import native_archive_store as store
from ithz_mcp.hashing import sha256_file


class Boundaries(unittest.TestCase):
    def setUp(self):
        try:
            self.exe = store.locate_native_ithz()
        except FileNotFoundError:
            self.skipTest("local native codec required")
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name).resolve()
        self.f = self.root / "project.ithz"
        store.build_native_archive(self.root)
        self.initial = sha256_file(self.f)

    def test_precondition_missing_target_has_no_effect(self):
        other = self.root / "uninitialized"
        other.mkdir()
        with self.assertRaises(publication.GenerationConflict):
            store.archive_append_event(other, "note", "blocked", memory_zone="current",
                                       expected_archive_sha256=self.initial)
        self.assertEqual(list(other.iterdir()), [])

    def test_native_creation_respects_guard_legacy_and_existing(self):
        if not generations.bulk_supported(self.exe):
            self.skipTest("requires guarded native codec")
        data = self.root / "small"
        data.mkdir()
        (data / "file.txt").write_bytes(b"fixture")
        def pack(target):
            return subprocess.run([self.exe, "--pack-folder", data, "--archive", target, "--verify=safe"],
                                  cwd=self.root, timeout=30, capture_output=True)
        other = self.root / "new.ithz"
        with publication.writer(other, 1):
            self.assertNotEqual(pack(other).returncode, 0)
            self.assertFalse(other.exists())
        sentinel = self.root / "new.ithz.lock"
        sentinel.write_bytes(b"legacy")
        self.assertNotEqual(pack(other).returncode, 0)
        self.assertFalse(other.exists())
        sentinel.unlink()
        self.assertEqual(pack(other).returncode, 0)
        self.assertNotEqual(pack(self.f).returncode, 0)
        self.assertEqual(sha256_file(self.f), self.initial)

    def test_alias_across_distinct_updates_rejected(self):
        store.update_archive_file_bytes(self.root, "Zzz.txt", b"one")
        current = sha256_file(self.f)
        with self.assertRaisesRegex(ValueError, "colliding"):
            store.update_archive_file_bytes(self.root, "zzz.txt", b"two")
        self.assertEqual(current, sha256_file(self.f))
        self.assertEqual(store.extract_archive_file_bytes(self.root, "Zzz.txt"), b"one")
        for a, b in [("A", "A/file"), ("Foo/hello", "foo"), ("é.md", "e\u0301.md")]:
            with self.assertRaises(ValueError):
                generations.dataset_hash({a: b"one", b: b"two"})

    def test_candidate_with_valid_container_but_truncated_untouched_file(self):
        original = store._run_native_bytes
        calls = []
        def fault(args, exe, **kwargs):
            if args[0] == "--update-files":
                return subprocess.CompletedProcess(args, 124, b"", b"")
            if args[0] == "--pack-folder":
                target = Path(args[1]) / "project.md"
                self.assertGreater(target.stat().st_size, 0)
                target.write_bytes(b"")
                calls.append("changed")
            return original(args, exe, **kwargs)
        with patch.object(store, "_run_native_bytes", side_effect=fault):
            with self.assertRaisesRegex(ValueError, "inventory_mismatch"):
                store.archive_append_event(self.root, "note", "small", operation_id="fault")
        self.assertEqual(calls, ["changed"])
        self.assertEqual(sha256_file(self.f), self.initial)
        self.assertFalse(any(self.root.glob(".ithz-stage-*")))

    def test_interrupted_repack_stage_recovered(self):
        code = """
import os,sys,subprocess
from pathlib import Path
from ithz_mcp import native_archive_store as store
old = store._run_native_bytes
def intercept(args, exe, **kwargs):
    if args[0] == '--update-files':
        return subprocess.CompletedProcess(args, 124, b'', b'')
    if args[0] == '--pack-folder':
        os._exit(48)
    return old(args, exe, **kwargs)
store._run_native_bytes=intercept
store.archive_append_event(Path(sys.argv[1]),'note','resume',operation_id='resume')
"""
        result = subprocess.run([sys.executable, "-B", "-c", code, self.root], timeout=60, capture_output=True)
        self.assertEqual(result.returncode, 48, result.stderr)
        self.assertEqual(sha256_file(self.f), self.initial)
        self.assertEqual(len(list(self.root.glob(".ithz-stage-*"))), 1)
        self.assertTrue(store.archive_append_event(self.root, "note", "resume", operation_id="resume")["appended"])
        self.assertFalse(any(self.root.glob(".ithz-stage-*")))

    def branches(self, ids, texts):
        sides = []
        for n in range(2):
            project = self.root / str(n)
            project.mkdir()
            path = project / "project.ithz"
            shutil.copyfile(self.f, path)
            store.archive_append_event(project, "note", texts[n], operation_id=ids[n])
            sides.append(path)
        result = git_merge_driver.git_merge_ithz(self.f, *sides, sides[0])
        return result, sides[0].parent

    def test_merge_identical_rows_distinct_operations(self):
        r, project = self.branches(("one", "two"), ("same", "same"))
        self.assertFalse(r["merge_needed"], r["conflicts"])
        self.assertEqual(len(store._memory_events(project)), 2)
        keys = [x["id_hash"] for x in store.load_archive_manifest(project)[history.CHAIN]]
        self.assertEqual(keys, [history.digest_id("one"), history.digest_id("two")])
        self.assertTrue(store.archive_append_event(project, "note", "same", operation_id="two")["replayed"])
        self.assertEqual(len(store._memory_events(project)), 2)

    def test_merge_identical_request_does_not_duplicate(self):
        r, project = self.branches(("one", "one"), ("same", "same"))
        self.assertFalse(r["merge_needed"], r["conflicts"])
        self.assertEqual(len(store._memory_events(project)), 1)
        self.assertEqual(len(store.load_archive_manifest(project)[history.CHAIN]), 1)

    def test_merge_conflicting_request_refused(self):
        r, project = self.branches(("one", "one"), ("first", "second"))
        self.assertTrue(r["merge_needed"])
        self.assertEqual([e["text"] for e in store._memory_events(project)], ["first"])

    def test_legacy_marker_created_during_flush(self):
        mark = self.f.with_name(self.f.name + ".lock")
        with publication.writer(self.f, 1), publication.stage(self.f) as folder:
            candidate = folder / "new.ithz"
            candidate.write_bytes(b"changed")
            with patch.object(os, "fsync", side_effect=lambda fd: mark.write_bytes(b"busy")):
                with self.assertRaises(publication.ArchiveWriteLockError):
                    publication.publish(self.f, candidate, self.initial, lambda _: None)
        self.assertEqual(sha256_file(self.f), self.initial)

    def test_merge_prompt_occurrences_holes_and_ambiguous_references(self):
        def row(n, text, private=False):
            return dict(record_id=f"pr_{n:06d}", prompt_id=f"prompt_{n:06d}", response_id=f"response_{n:06d}",
                        local_only=private, task=text)
        pair = [row(1, "same"), row(2, "same")]
        self.assertEqual(git_merge_driver._merge_prompts([], pair, [])[0], pair)
        base = [row(1, "local", True), row(2, "two")]
        merged, conflicts, skipped = git_merge_driver._merge_prompts(base, base, [*base, row(3, "three")])
        self.assertEqual(([r["record_id"] for r in merged], conflicts, skipped), (["pr_000002", "pr_000003"], [], 1))
        self.assertEqual(history.prompt_high_water(merged), 3)
        self.assertTrue(git_merge_driver._merge_prompts([], [row(1, "first")], [row(1, "second")],
                                                         references=[{"link": "prompt_000001"}])[1])
        self.assertTrue(git_merge_driver._merge_prompts(base, base, base, references=["response_000001"])[1])

    def test_merge_retry_preserves_distinct_prompt_occurrences(self):
        for count in (0, 1):
            branches = []
            for side in range(2):
                directory = self.root / f"{count}-{side}"
                directory.mkdir()
                path = directory / "project.ithz"
                shutil.copyfile(self.f, path)
                if count or side:
                    prompt, response = directory / "p.txt", directory / "r.txt"
                    prompt.write_text(f"incoming {side}")
                    response.write_text("answer")
                    store.native_archive_record_prompt_response(directory, prompt, response, "task")
                branches.append(path)
            left, right = branches
            first = git_merge_driver.git_merge_ithz(self.f, left, right, left)
            self.assertFalse(first["merge_needed"], first)
            self.assertEqual(first["prompt_summary_count"], count+1)
            digest = sha256_file(left)
            self.assertIn(digest, Path(first["report"]).read_text())
            second = git_merge_driver.git_merge_ithz(self.f, left, right, left)
            self.assertTrue(second["replayed"])
            self.assertEqual(sha256_file(left), digest)
            self.assertEqual(second["prompt_summary_count"], count+1)
            alt = self.root / f"export{count}.ithz"
            third = git_merge_driver.git_merge_ithz(self.f, left, right, alt)
            self.assertTrue(third["replayed"])
            self.assertEqual(sha256_file(alt), digest)

    def test_merge_candidate_swapped_before_publication(self):
        old = git_merge_driver.shutil.copyfile
        def inject(source, destination, *args, **kwargs):
            if Path(destination).name == "new.ithz":
                return old(self.f, destination)
            return old(source, destination, *args, **kwargs)
        with patch.object(git_merge_driver.shutil, "copyfile", side_effect=inject):
            with self.assertRaises(publication.GenerationConflict):
                self.branches(("one", "two"), ("first", "second"))
        self.assertEqual(len(store._memory_events(self.root / "0")), 1)
        report = (self.root / "0/project.ithz.merge_report.md").read_text()
        self.assertIn("publication: pending", report)
        self.assertNotIn("publication: committed", report)
