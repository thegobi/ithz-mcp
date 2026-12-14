"""Synthetic signatures exercise verification only. No private key leaves the test."""
import base64
import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from test_memory_trust import Ed25519PrivateKey, signed_candidate, candidate, dumps, stable_json_hash
from ithz_mcp import memory_trust as t, native_archive_store as store
from ithz_mcp.memory_integrity import evaluate_consolidation_candidate


@unittest.skipIf(Ed25519PrivateKey is None, "Ed25519 test fixture requires the optional verifier")
class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 14, tzinfo=timezone.utc)
        self.r, self.p, self.s = signed_candidate()

    def gate(self):
        return evaluate_consolidation_candidate(self.r, {"event-1"}, set(), source_contents=self.s,
                                                 trust_policy=self.p, now=self.now)

    def test_strict_scope_identity_rules_and_revocation(self):
        baseline = copy.deepcopy(self.p)
        for changes in (dict(scopes="tests-only"), dict(scopes=["other"]), dict(roles="unsupported"),
                        dict(policy_classes="unverified"), dict(roles=[]), dict(authority="other"),
                        dict(revoked=0), dict(revoked=True), dict(principal="Proposer"),
                        dict(principal="Activation-Reviewer"), dict(other=True),
                        dict(valid_from="2026-10-01T00:00:00Z"),
                        dict(valid_until="2026-12-14T00:00:00Z")):
            with self.subTest(field=next(iter(changes))):
                self.p = copy.deepcopy(baseline)
                self.p["keys"]["support"].update(changes)
                self.assertFalse(self.gate()["accepted"])
        self.p = {**baseline, "revoked_receipts": [stable_json_hash(self.r["activation_authorization"])]}
        self.assertFalse(self.gate()["accepted"])
        self.p = {**baseline, "rules_version": "new-version"}
        self.assertFalse(self.gate()["accepted"])

    def test_two_names_one_key(self):
        key = Ed25519PrivateKey.generate()
        for role, name in (("support", "support_receipt"), ("activation", "activation_authorization")):
            self.p["keys"][role]["public_key"] = base64.b64encode(key.public_key().public_bytes_raw()).decode()
            receipt = self.r[name]
            del receipt["signature"]
            if role == "activation":
                receipt["support_receipt_hash"] = stable_json_hash(self.r["support_receipt"])
            receipt["signature"] = base64.b64encode(key.sign(dumps(receipt).encode())).decode()
        self.assertFalse(self.gate()["accepted"])

    def test_separate_presence_support_acceptance_permission(self):
        g = self.gate()
        self.assertTrue(g["accepted"] and g["source_present"] and g["source_binding_valid"])
        self.assertEqual(g["support_verdict"], "supports")
        self.assertFalse(g["action_authorized"])
        self.assertEqual(g["scientific_acceptance"], "not_established")
        self.assertEqual(g["key_custody"], "outside_verification_scope")
        self.s["event:event-1"]["text"] = "changed"
        g = self.gate()
        self.assertTrue(g["source_present"])
        self.assertFalse(g["source_binding_valid"] or g["accepted"])
        self.r, self.p, self.s = signed_candidate(sources={"event:event-1": {"event_id": "unrelated"}})
        self.assertFalse(self.gate()["accepted"])

    def test_time_and_unavailable_verifier(self):
        with patch.dict(sys.modules, {"cryptography.hazmat.primitives.asymmetric.ed25519": None}):
            self.assertFalse(self.gate()["accepted"])
        self.now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        self.assertFalse(self.gate()["accepted"])
        self.now = datetime(2026, 12, 14, tzinfo=timezone.utc)
        self.r, self.p, self.s = signed_candidate(candidate(created_at="2026-10-01T00:00:00Z"))
        self.assertFalse(self.gate()["accepted"])

    def test_denies_ambiguous_policy_unpinned_drift_and_project_local_policy(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td).resolve() / "operator.json"
            raw = json.dumps(self.p).encode()
            f.write_bytes(raw)
            with patch.dict(os.environ, {"ITHZ_MEMORY_TRUST_POLICY": str(f),
                                         "ITHZ_MEMORY_TRUST_SHA256": hashlib.sha256(raw).hexdigest()}):
                self.assertIsNotNone(t.load_runtime_trust_policy())
                self.assertIsNone(t.load_runtime_trust_policy(f.parent))
                f.write_bytes(raw + b" ")
                self.assertIsNone(t.load_runtime_trust_policy())
                os.environ.pop("ITHZ_MEMORY_TRUST_SHA256")
                f.write_bytes(b'{"keys":{},' + raw[1:])
                self.assertIsNone(t.load_runtime_trust_policy())

    def test_revoke_after_review_before_swap_and_after_commit(self):
        try:
            exe = str(store.locate_native_ithz())
        except (FileNotFoundError, RuntimeError):
            self.skipTest("native archive codec unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "project"
            root.mkdir()
            (root / "project.md").write_text("Trust test", encoding="utf-8")
            policy = root.parent / "operator.json"
            source = store.archive_append_event(root, "note", "Evidence", native_exe=exe)["event"]
            record, p, _ = signed_candidate(candidate(source_event_ids=[source["event_id"]]),
                                             {"event:" + source["event_id"]: source})
            raw = json.dumps(p)
            policy.write_text(raw, encoding="utf-8")
            p["keys"]["activation"]["revoked"] = True
            revoked = json.dumps(p)
            orig = store.publish

            def revoke(*args, **kwargs):
                policy.write_text(revoked, encoding="utf-8")
                return orig(*args, **kwargs)

            archive = root / "project.ithz"
            before = archive.read_bytes()
            with patch.dict(os.environ, {"ITHZ_MEMORY_TRUST_POLICY": str(policy)}):
                with patch.object(store, "publish", side_effect=revoke):
                    with self.assertRaisesRegex(ValueError, "memory_policy_changed"):
                        store.archive_append_memory_record(root, record, exe)
                self.assertEqual(before, archive.read_bytes())
                policy.write_text(raw, encoding="utf-8")
                result = store.archive_append_memory_record(root, record, exe)
                self.assertTrue(result["accepted"])
                events = store._memory_events(root, exe)
                self.assertEqual(len(store._active_events(events)[0]), 2)
                policy.write_text(revoked, encoding="utf-8")
                self.assertEqual(len(store._active_events(events)[0]), 1)
                row = result["event"]
                with self.assertRaisesRegex(ValueError, "consolidation_gate"):
                    store.archive_append_event(root, row["kind"], row["text"], source=row["source"],
                                               metadata=row["metadata"], tags=row["tags"], native_exe=exe)
