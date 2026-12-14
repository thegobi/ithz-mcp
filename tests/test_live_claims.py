"""A signed abstraction is scoped evidence. It does not confer action authority."""
import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from host_fixture import Host, write_json
from test_memory_trust import signed_candidate, candidate, Ed25519PrivateKey
from ithz_mcp import native_archive_store as store, project_ledger as ledger
from ithz_mcp.memory_integrity import build_evidence_views, sealed_evidence_for_role, evaluate_consolidation_candidate
from ithz_mcp.hashing import stable_json_hash, sha256_file
from ithz_mcp.canonical_json import dumps


class RoleBoundaries(unittest.TestCase):
    def test_one_risk_is_not_three_independent_sources(self):
        risk = {"event_id": "evt_000001", "text": "must not treat as permission",
                "verification_state": "legacy_unverified_abstraction", "kind": "risk"}
        result = build_evidence_views({"sections": {"must_not_break": [risk], "current_risks": [risk]}})
        self.assertFalse(result["diversity_receipt"]["valid"])
        self.assertFalse(result["diversity_receipt"]["required_policy_coverage"])
        self.assertFalse(result["diversity_receipt"]["evidence_sufficient"])
        self.assertEqual(result["views"]["proposer"]["unverified_cautions"][0]["event_id"], risk["event_id"])
        self.assertTrue(all(not v["hard_policy"] for v in result["views"].values()))

    def test_deterministic_claim_requires_artifact_digest(self):
        keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        for digest, expected in (("invalid", False), ("a"*64, True)):
            run = dict(run_id="r", revision="123", suite="small", output_sha256=digest)
            source = {"event:event-1": {"event_id": "event-1", "metadata": {
                "test_run": {**run, "exit_code": 0, "failed": 0, "passed": 1}}}}
            item = candidate(statement="Test run r passed suite small at revision 123.",
                             claim={"type": "test_run_passed", "event_id": "event-1", **run})
            with patch("test_memory_trust.Ed25519PrivateKey") as fake:
                fake.generate.side_effect = keys
                record, policy, _ = signed_candidate(item, source)
            support, approval = record["support_receipt"], record["activation_authorization"]
            support["verification_method"] = "deterministic_test_run"
            for i, row in enumerate((support, approval)):
                del row["signature"]
                if i:
                    row["support_receipt_hash"] = stable_json_hash(support)
                row["signature"] = base64.b64encode(keys[i].sign(dumps(row).encode())).decode()
            result = evaluate_consolidation_candidate(record, {"event-1"}, set(), source_contents=source, trust_policy=policy)
            self.assertEqual(result["accepted"], expected, result)
            self.assertFalse(result["action_authorized"])


@unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native codec required")
class LiveClaims(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve() / "project"
        self.root.mkdir()
        self.host = Host(self.root.parent / "operator", self.root)
        env = self.host.actor("worker")
        env.start()
        self.addCleanup(env.stop)
        self.path = self.host.signed / "trust.json"
        self.keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.source = store.archive_append_event(self.root, "note", "Underlying material.")["event"]

    def pin(self):
        digest = write_json(self.path, self.policy)
        self.host.doc["trust_policy_sha256"] = digest
        os.environ.update(self.host.environment("worker"), ITHZ_MEMORY_TRUST_POLICY=str(self.path),
                          ITHZ_MEMORY_TRUST_SHA256=digest)

    def issue(self, mid, **updates):
        source = self.source
        options = dict(memory_id=mid, kind="claim", created_by="worker", statement="Scoped conclusion " + mid,
                       source_event_ids=[source["event_id"]])
        r = candidate(**{**options, **updates})
        with patch("test_memory_trust.Ed25519PrivateKey") as fake:
            fake.generate.side_effect = self.keys
            record, self.policy, _ = signed_candidate(r, {"event:" + source["event_id"]: source})
        self.policy["proposer_principal"] = "worker"
        self.pin()
        out = store.archive_append_memory_record(self.root, record)
        self.assertTrue(out["accepted"], out["consolidation_receipt"])
        return record, out["event"]


    def test_revoked_claim_absent_from_all_live_views_and_blind_roles(self):
        record, event = self.issue("case-one")
        value = ledger.can_i_claim(self.root, record["statement"])
        self.assertTrue(value["can_claim"])
        self.assertFalse(value["action_authorized"])
        self.assertFalse(ledger.can_i_claim(self.root, "Does this prove " + record["statement"])["can_claim"])
        projection = store.native_archive_current_projection(self.root)
        result = build_evidence_views(projection)
        self.assertFalse(result["diversity_receipt"]["valid"])
        for role in ("opponent_cross", "opponent_blind_first", "opponent_fallback"):
            packet = sealed_evidence_for_role({"evidence_views": result, "ithz_current_projection": projection}, role)
            self.assertNotIn(record["statement"], json.dumps(packet))
            self.assertIn(self.source["text"], json.dumps(packet))
        before = sha256_file(self.root / "project.ithz")
        self.policy["revoked_receipts"] = [stable_json_hash(record["support_receipt"])]
        self.pin()
        self.assertFalse(ledger.can_i_claim(self.root, record["statement"])["can_claim"])
        self.assertIsNone(ledger.get_claim_evidence(self.root, record["statement"])["allowed_match"])
        self.assertEqual(ledger.list_allowed_claims(self.root)["rows"], [])
        self.assertEqual(ledger.project_ledger_summary(self.root)["claim_count"], 0)
        self.assertEqual(sha256_file(self.root / "project.ithz"), before)

    def test_supersession_then_expiry_does_not_revive_history(self):
        old, event = self.issue("first")
        new, _ = self.issue("second", valid_from="2026-09-02T00:00:00Z",
                            supersedes=[event["event_id"]], supersession_reason="newer review")
        self.assertFalse(ledger.can_i_claim(self.root, old["statement"])["can_claim"])
        self.assertTrue(ledger.can_i_claim(self.root, new["statement"])["can_claim"])
        self.policy["revoked_receipts"] = [stable_json_hash(new["support_receipt"])]
        self.pin()
        self.assertEqual(ledger.list_allowed_claims(self.root)["rows"], [])

    def test_any_active_block_vetoes_text_and_both_aliases(self):
        record, event = self.issue("case-one")
        for i in range(2):
            self.issue(f"ban-{i}", kind="blocked_claim", policy_class="hard",
                       human_approval_ids=["approval-1"], statement=record["statement"])
            for q in (record["statement"], event["event_id"], record["memory_id"]):
                self.assertFalse(ledger.can_i_claim(self.root, q)["can_claim"])
                result = ledger.get_claim_evidence(self.root, q)
                self.assertEqual(len(result["exact_blocking_events"]), i + 1)
                self.assertEqual(result["blocked_match"]["status"], "active_scoped_block")

    def test_cited_claim_is_not_raw_or_hard_policy(self):
        record, parent = self.issue("first", policy_class="hard", human_approval_ids=["approval-1"])
        self.source = parent
        self.issue("second")
        before = sha256_file(self.root / "project.ithz")
        with self.assertRaisesRegex(ValueError, "invalidates_own_support"):
            self.issue("third", valid_from="2026-09-02T00:00:00Z",
                       supersedes=[parent["event_id"]], supersession_reason="newer review")
        self.assertEqual(before, sha256_file(self.root / "project.ithz"))
        result = build_evidence_views(store.native_archive_current_projection(self.root))
        self.assertFalse(result["diversity_receipt"]["valid"])
        self.assertFalse(result["diversity_receipt"]["required_policy_coverage"])
        for role in ("opponent_cross", "opponent_blind_first", "opponent_fallback"):
            packet = sealed_evidence_for_role({"evidence_views": result}, role)
            self.assertNotIn(record["statement"], json.dumps(packet))

    def test_unsigned_ledger_does_not_grant_acceptance(self):
        ledger.add_claim(self.root, "An observation", claim_id="sample")
        self.assertFalse(ledger.can_i_claim(self.root, "sample")["can_claim"])
        self.assertEqual(ledger.list_allowed_claims(self.root)["rows"], [])
