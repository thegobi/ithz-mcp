"""Independent regressions for the envelope, source inventory and auxiliary histories."""
import base64
import os
from pathlib import Path
import tempfile
import unittest

from ithz_mcp import generations, history, verification, workflow_profiles, witness
from ithz_mcp import native_archive_store as store
from ithz_mcp.canonical_json import dump_pretty
from ithz_mcp.hashing import stable_json_hash, sha256_file

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


def encoded(obj):
    return dump_pretty(obj).encode()


@unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native codec required")
class Extensions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.p = self.root / "project"
        self.p.mkdir()
        (self.p / "prompt.md").write_text("The validator must preserve every reference.\n", encoding="utf-8")
        self.target = self.p / "project.ithz"

    def files(self):
        with generations.scope():
            return generations.view(self.target, store.locate_native_ithz()).inventory()

    def inspect(self, data, valid=False):
        data["manifest.json"] = verification.stamp(data, None)
        out = verification.inspect_files(data, deep=True)
        self.assertIs(out["valid"], valid, out)
        return out

    def test_receipt_removal_boolean_count_and_untrusted_errors(self):
        specs = [{"kind": "note", "text": "first"}]
        store.archive_append_events(self.p, specs, operation_id="same")
        before = sha256_file(self.target)
        files = self.files()
        doc = history.loads(files["manifest.json"])
        for name in (history.CHAIN, "history_sha256", "both"):
            changed = dict(doc)
            for key in (history.CHAIN, "history_sha256") if name == "both" else (name,):
                del changed[key]
            with self.assertRaisesRegex(ValueError, "historical_receipts"):
                store.update_archive_file_bytes(self.p, "manifest.json", encoded(changed))
        self.assertEqual(before, sha256_file(self.target))
        self.assertTrue(store.archive_append_events(self.p, specs, operation_id="same")["replayed"])
        self.assertEqual(len(store._memory_events(self.p)), 1)
        self.inspect({**files, "manifest.json": encoded({**doc, "memory_event_count": True})})
        row = history.rows(files[store.EVENT_LOG_PATH])[0]
        row["event_id"] = "private" * 1000
        out = self.inspect({**files, store.EVENT_LOG_PATH: store._jsonl_bytes([row])})
        self.assertNotIn("privateprivate", str(out))
        self.assertLess(len(str(out["errors"])), 512)

    def test_workflow_prefix_order_digest_and_binding(self):
        for i in range(3):
            workflow_profiles.archive_update_workflow_profile(self.p,
                prompt_file=Path("prompt.md") if i != 1 else None, note="check", set_default=True)
        f = self.files()
        self.inspect(dict(f), True)
        name = store.WORKFLOW_PROMPT_LOG_PATH
        raw = f[name]
        rows = history.rows(raw)
        self.assertEqual([row["revision"] for row in rows], [1, 3])
        for bad in [rows[::-1], rows[:1], rows + rows[:1]]:
            self.inspect({**f, name: store._jsonl_bytes(bad)})
        rows[0]["prompt_summary"] = "Changed summary"
        self.inspect({**f, name: store._jsonl_bytes(rows)})
        del rows[0]["workflow_prompt_hash"]
        rows[0]["workflow_prompt_hash"] = stable_json_hash(rows[0])
        self.inspect({**f, name: store._jsonl_bytes(rows)})
        with self.assertRaisesRegex(ValueError, "workflow_log_prefix_mismatch"):
            store.archive_append_events(self.p, [{"kind": "note", "text": "attempt"}],
                extra_updates={name: store._jsonl_bytes(rows)}, expected_archive_sha256=sha256_file(self.target))
        self.assertEqual(self.files()[name], raw)

    def test_full_and_compact_sources_and_index(self):
        for mode in ("full", "compact-v2"):
            for snapshot in (True, False):
                self.p = self.root / (mode + str(snapshot))
                self.p.mkdir()
                self.target = self.p / "project.ithz"
                (self.p / "main.py").write_text("def example():\n    return 'control'\n", encoding="utf-8")
                store.build_native_archive(self.p, index_mode=mode, include_source_snapshot=snapshot)
                files = self.files()
                self.inspect(dict(files), True)
                if snapshot:
                    self.assertIn("source/main.py", files)
                    self.assertNotIn("source/project.ithz.writer", files)
                    self.inspect({**files, "source/main.py": files["source/main.py"].replace(b"control", b"changed")})
                if mode == "full":
                    idx = history.loads(files["index.json"])
                    idx["units"][0]["weight"] += 1
                    self.inspect({**files, "index.json": encoded(idx), "context_units.jsonl": store._jsonl_bytes(idx["units"])})

    def test_wrong_synthesis_with_recalculated_hash(self):
        store.archive_append_event(self.p, "decision", "keep")
        store.archive_create_snapshot(self.p)
        files = self.files()
        self.assertEqual(self.inspect(dict(files), True)["snapshot_syntheses_verified"], 1)
        doc = history.loads(files["manifest.json"])
        for bad in (True, 1.0, "1"):
            self.inspect({**files, "manifest.json": encoded({**doc, "snapshot_count": bad})})
        name = "snapshots/snapshot_000001.json"
        snap = history.loads(files[name])
        idx = history.loads(files[store.SNAPSHOT_INDEX_PATH])
        snap["memory_synthesis_hash"] = "0"*64
        body = {k: snap[k] for k in ("event_count", "current_index_hash", "memory_synthesis_hash", "label", "prompt_count")}
        snap["snapshot_hash"] = stable_json_hash(body)
        idx["snapshots"][0].update(memory_synthesis_hash=snap["memory_synthesis_hash"], snapshot_hash=snap["snapshot_hash"])
        idx["snapshot_index_hash"] = stable_json_hash({"snapshots": idx["snapshots"]})
        self.inspect({**files, name: encoded(snap), store.SNAPSHOT_INDEX_PATH: encoded(idx)})

    @unittest.skipIf(Ed25519PrivateKey is None, "Ed25519 verifier required")
    def test_witness_versions_do_not_upgrade_legacy_coverage(self):
        workflow_profiles.archive_update_workflow_profile(self.p, prompt_file=Path("prompt.md"), set_default=True)
        f = self.files()
        k = Ed25519PrivateKey.generate()
        gen = sha256_file(self.target)
        chain = []
        def check(files):
            return witness.check(files, gen, project_id="fixture", public_key_hex=k.public_key().public_bytes_raw().hex(),
                pinned_head=stable_json_hash(chain[-1]), chain=chain)
        for version in [witness.LEGACY, witness.VERSION, witness.LEGACY]:
            body = witness._body(f, gen, "fixture", len(chain)+1, stable_json_hash(chain[-1]) if chain else witness.ZERO, version)
            chain.append({"body": body, "signature": base64.b64encode(k.sign(witness.signed_bytes(body))).decode()})
            if len(chain) == 3:
                with self.assertRaisesRegex(ValueError, "downgrade"):
                    check(f)
            else:
                self.assertEqual(check(f)["workflow_prefix_witnessed"], version == witness.VERSION)
                if version == witness.VERSION:
                    with self.assertRaisesRegex(ValueError, "rewritten"):
                        raw = f[store.WORKFLOW_PROMPT_LOG_PATH]
                        check({**f, store.WORKFLOW_PROMPT_LOG_PATH: b" " + raw[1:]})
