"""Synthetic keys exercise cryptography. They are not independent custody."""
import base64
import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ithz_mcp import generations, history, verification, witness
from ithz_mcp import native_archive_store as store
from ithz_mcp.canonical_json import dump_pretty
from ithz_mcp.hashing import stable_json_hash, sha256_file

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


@unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native codec required")
class Integrity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.p = self.root / "project"
        self.p.mkdir()
        store.archive_append_events(self.p, [{"kind": "note", "text": "source α"},
            {"kind": "decision", "text": "control β", "supersedes": "evt_000001"}], operation_id="first")
        self.target = self.p / "project.ithz"
        with generations.scope():
            self.files = generations.view(self.target, store.locate_native_ithz()).inventory()

    def test_inventory_and_derivation_independently(self):
        clean = verification.inspect_files(self.files)
        self.assertTrue(clean["valid"], clean)
        self.assertEqual(clean["external_anchor"], "unverified")
        self.assertEqual(clean["authorization"], "none")
        variants = []
        raw = self.files[store.EVENT_LOG_PATH]
        a, b = raw.splitlines(keepends=True)
        for changed in (raw.replace(b"control", b"modified"), b+a, a, a+a, b, raw+b, raw.replace(b"evt_000001", b"evt_000009")):
            variants.append({**self.files, store.EVENT_LOG_PATH: changed})
        for path in (store.CURRENT_INDEX_PATH, store.REF_MAIN_PATH, store.SEARCH_INDEX_PATH,
                     "context-commits/ctx_000001.json", store.SOURCE_SEARCH_INDEX_PATH):
            variants.append({**self.files, path: b"{}"})
            variants.append({k: v for k, v in self.files.items() if k != path})
        variants.append({**self.files, "context-commits/ctx_000003.json": b"{}"})
        for n, files in enumerate(variants):
            with self.subTest(case=n):
                self.assertFalse(verification.inspect_files(files)["valid"])
                files["manifest.json"] = verification.stamp(files, "a"*64)
                self.assertFalse(verification.inspect_files(files)["valid"])
        self.assertFalse(verification.inspect_files({**self.files, "manifest.json": b'{"a":1,"a":2}'})["valid"])

    def test_rebuild_keeps_raw_bytes_and_rejects_rewrites(self):
        raw = self.files[store.EVENT_LOG_PATH]
        before = sha256_file(self.target)
        for name, value in ((store.EVENT_LOG_PATH, raw[:-2]), ("context-commits/ctx_000001.json", b"{}")):
            with self.assertRaises(ValueError):
                store.update_archive_file_bytes(self.p, name, value)
            self.assertEqual(sha256_file(self.target), before)
        store.archive_rebuild_derived_indexes(self.p)
        self.assertEqual(store.extract_archive_file_bytes(self.p, store.EVENT_LOG_PATH), raw)
        self.assertTrue(verification.verify_archive(self.p, deep=True)["valid"])

    @unittest.skipUnless(Ed25519PrivateKey, "optional verifier missing")
    def test_detached_anchor_and_no_valid_rewrite_or_rollback(self):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        def receipt(body):
            signature = key.sign(witness.signed_bytes(body))
            return {"body": body, "signature": base64.b64encode(signature).decode()}
        one = receipt(witness.request(self.p, "demo"))
        pin = stable_json_hash(one)
        def verify(project=None, **changes):
            options = {"public_key_hex": public, "project_id": "demo", "pinned_head": pin, "chain": [one]}
            return witness.verify(project or self.p, **{**options, **changes})
        exact = verify()
        self.assertTrue(exact["valid"] and exact["entire_generation_witnessed"], exact)
        self.assertFalse(verify(chain=[])["valid"])
        self.assertFalse(verify(project_id="sibling")["valid"])
        self.assertFalse(verify(pinned_head="0"*64)["valid"])
        self.assertFalse(verify(public_key_hex="F"*64)["valid"])
        fake = copy.deepcopy(one)
        fake["body"]["events"] = 1
        self.assertFalse(verify(chain=[fake], pinned_head=stable_json_hash(fake))["valid"])
        with patch.dict("sys.modules", {"cryptography.hazmat.primitives.asymmetric.ed25519": None}):
            self.assertFalse(verify()["valid"])
        original = self.target.read_bytes()
        store.archive_append_event(self.p, "note", "tail")
        extended = verify()
        self.assertTrue(extended["valid"], extended)
        self.assertEqual(extended["external_anchor"], "consistent_extension_unwitnessed_tail")
        self.assertFalse(extended["entire_generation_witnessed"])
        two = receipt(witness.request(self.p, "demo", 2, pin))
        fresh = {"chain": [one, two], "pinned_head": stable_json_hash(two)}
        self.assertTrue(verify(**fresh)["entire_generation_witnessed"])
        self.assertFalse(verify(chain=[two], pinned_head=stable_json_hash(two))["valid"])
        self.target.write_bytes(original)
        self.assertFalse(verify(**fresh)["valid"])
        other = self.root / "replacement"
        other.mkdir()
        store.archive_append_events(other, [{"kind": "note", "text": "new source"},
            {"kind": "decision", "text": "control β", "supersedes": "evt_000001"}], operation_id="first")
        self.assertTrue(verification.verify_archive(other)["valid"])
        self.assertFalse(verify(other)["valid"])
        store.archive_append_event(other, "decision", "extra tail")
        self.assertFalse(verify(other)["valid"])

    @unittest.skipUnless(Ed25519PrivateKey, "optional verifier missing")
    def test_local_rehash_of_changed_history_is_not_an_anchor(self):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        body = witness.request(self.p, "demo")
        signed = {"body": body, "signature": base64.b64encode(key.sign(witness.signed_bytes(body))).decode()}
        files = self.files.copy()
        changed = history.rows(files[store.EVENT_LOG_PATH])
        changed[0]["text"] = "rewritten α"
        changed[0]["semantic_event_hash"] = history.content_hash(changed[0])
        layers = store._derive_layered_indexes(changed, [])
        files.update(store._layer_update_bytes(changed, [], layers=layers))
        doc = history.loads(files["manifest.json"])
        for field in (history.CHAIN, "history_sha256"):
            del doc[field]
        history.record(doc, "first", "a"*64, "b"*64, changed, files[store.EVENT_LOG_PATH], changed)
        for name, field in ((store.CURRENT_INDEX_PATH, "current_index_hash"),
                            (store.MEMORY_SYNTHESIS_PATH, "memory_synthesis_hash"),
                            (store.PROJECT_LEDGER_SUMMARY_PATH, "project_ledger_hash")):
            doc[field] = history.loads(files[name])[field]
        doc["archive_semantic_hash"] = stable_json_hash(changed)
        files["manifest.json"] = dump_pretty(doc).encode()
        files["manifest.json"] = verification.stamp(files, "c"*64)
        self.assertTrue(verification.inspect_files(files)["valid"], verification.inspect_files(files))
        with self.assertRaisesRegex(ValueError, "anchored_history_rewritten"):
            witness.check(files, hashlib.sha256(files["manifest.json"]).hexdigest(), project_id="demo",
                          public_key_hex=public, pinned_head=stable_json_hash(signed), chain=[signed])
