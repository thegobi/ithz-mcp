"""Local deterministic simulations. Synthetic keys do not prove independent custody."""
from contextlib import closing
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from host_fixture import Host, write_json
from ithz_mcp import control as c, task_lifecycle as t, native_archive_store as store
from ithz_mcp.hashing import sha256_file
from ithz_mcp.mcp_server import call_tool
from ithz_mcp.protocol import RpcError
from ithz_mcp.ccg.ledger import EvidenceLedger, new_case_id
from ithz_mcp.ccg.broker import CapabilityBroker

A = "1" * 64
B = "2" * 64


class Controls(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.root = self.base / "project"
        self.root.mkdir()
        self.host = Host(self.base / "operator", self.root)
        env = self.host.actor("worker")
        env.start()
        self.addCleanup(env.stop)

    def test_operator_publication_interruption_and_anchor(self):
        from ithz_mcp import epoch_operator as op
        previous = c.capture(self.root)
        stop = self.host.advance("STOP")
        expected = self.host.head
        self.host.chain.pop()
        self.host.flush()
        args = {"previous": previous, "expected": expected}
        replace = op._replace

        def interrupt(path, data):
            if path.name == "pin.json":
                raise OSError("injected crash")
            replace(path, data)

        with patch.object(op, "_replace", side_effect=interrupt):
            self.assertRaises(OSError, op.publish_signed_epoch, self.root, stop, **args)
        self.assertEqual(c.status(self.root)["state"], "UNAVAILABLE")
        self.assertRaises(c.Denied, c.capture, self.root)
        self.assertTrue(op.publish_signed_epoch(self.root, stop, **args)["service_confirmation_required"])
        self.assertTrue(op.publish_signed_epoch(self.root, stop, **args)["service_confirmation_required"])
        self.assertFalse(c.status(self.root)["anchored"])
        result = op.confirm_epoch(self.root, expected=expected, state="STOP")
        self.assertTrue(result["anchored"])
        self.assertTrue(c.status(self.root)["anchored"])
        self.assertFalse(result["global_stop_enforced"])
        self.assertRaises(c.Denied, op.confirm_epoch, self.root, expected=previous, state="ACTIVE")
        self.host.flush()
        self.assertEqual(c.status(self.root)["state"], "UNAVAILABLE")
        self.assertRaises(c.Denied, c.capture, self.root)

    def test_session_rechecks_uncoordinated_rotation(self):
        self.host.advance("STOP")
        item = self.host.chain.pop()
        self.host.flush()
        with c.locked(self.root) as session:
            session.authorize("archive", "project")
            self.host.chain.append(item)
            self.host.flush()
            self.assertRaises(c.Denied, session.authorize, "archive", "project")

    def test_strict_pin_role_and_floor(self):
        self.assertEqual(c.status(self.root)["state"], "ACTIVE")
        self.assertFalse(c.status(self.root)["custody_verified"])
        self.assertFalse(c.status(self.root)["global_stop_enforced"])
        with patch.dict(os.environ, {"ITHZ_AUTHORITY_SHA256": A}):
            self.assertRaises(c.Denied, c.capture, self.root)
        with patch.dict(sys.modules, {"cryptography.hazmat.primitives.asymmetric.ed25519": None}):
            self.assertRaises(c.Denied, c.capture, self.root)
        original = self.host.doc["controller"]
        self.host.doc["controller"] = self.host.doc["reviewer"]
        with self.host.actor("worker"):
            self.assertRaises(c.Denied, c.capture, self.root)
        self.host.doc["controller"] = original
        with self.host.actor("worker"):
            self.assertRaises(c.Denied, c.capture, self.base)
        self.host.chain[-1]["signatures"]["reviewer"] = "0"*88
        self.host.flush()
        self.assertEqual(c.status(self.root)["state"], "UNAVAILABLE")
        self.assertRaises(c.Denied, c.capture, self.root)

    def test_stop_release_rollback_epoch_expiry_and_scope(self):
        before = c.capture(self.root)
        self.host.advance("STOP")
        self.assertRaises(c.Denied, c.capture, self.root)
        self.assertEqual(c.status(self.root)["state"], "STOP")
        stop = self.host.chain.pop()
        self.host.flush()
        self.assertEqual(c.status(self.root)["state"], "UNAVAILABLE")
        self.host.chain.append(stop)
        self.host.advance("ACTIVE", actions=["task"])
        self.assertRaises(c.Denied, c.capture, self.root)
        self.assertRaises(c.Denied, c.capture, self.root, "task", expected=before)
        self.assertNotEqual(c.capture(self.root, "task"), before)
        self.host.advance("ACTIVE", expires=(datetime.now(timezone.utc)-timedelta(seconds=5)).isoformat())
        self.assertEqual(c.status(self.root)["state"], "EXPIRED")
        self.assertRaises(c.Denied, c.capture, self.root, "task")

    def test_active_mandate_cannot_reuse_old_id_and_empty_profile_fails(self):
        self.host.advance("STOP")
        self.host.advance("ACTIVE", mandate="mandate-2")
        self.assertRaises(c.Denied, c.capture, self.root)
        with patch.dict(os.environ, {"ITHZ_AUTHORITY_FILE": ""}):
            self.assertRaises(c.Denied, c.capture, self.root)

    def test_grant_binding_single_consumer_and_unknown_outcome(self):
        request = {"task": "A", "revision": 1, "digest": A}
        entered = []

        def start(subject):
            try:
                with c.admit(self.root, "dispatch", subject=subject):
                    entered.append(True)
                    return True
            except c.Denied:
                return False
        self.assertFalse(start(request))
        self.host.issue("dispatch", request, actor="someone-else")
        self.assertFalse(start(request))
        self.host.issue("dispatch", request)
        self.assertFalse(start({**request, "revision": 2}))
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(start, [request] * 8)), 1)
        self.assertEqual(len(entered), 1)
        self.host.issue("dispatch", request, nonce="changed")
        self.assertFalse(start(request))
        self.host.issue("restart", request)
        with self.assertRaises(InterruptedError), c.admit(self.root, "restart", subject=request):
            raise InterruptedError
        with self.assertRaisesRegex(c.Denied, "spent"), c.admit(self.root, "restart", subject=request):
            self.fail("uncertain start may never be retried automatically")
        self.host.advance("STOP")
        self.host.advance("ACTIVE")
        self.assertFalse(start(request))

    def test_stop_serializes_after_admission_not_after_process_exit(self):
        request = {"task": "bound", "version": 4}
        self.host.issue("intake", request)
        done = threading.Event()
        started = threading.Event()

        def stop():
            started.set()
            self.host.advance("STOP")
            done.set()

        with c.admit(self.root, "intake", subject=request):
            thread = threading.Thread(target=stop)
            thread.start()
            self.assertTrue(started.wait(5))
            self.assertFalse(done.wait(.075))
        thread.join(10)
        self.assertTrue(done.is_set())
        self.assertRaises(c.Denied, c.capture, self.root)

    def test_deleted_state_does_not_bootstrap_during_access(self):
        path = self.host.state / "admission.sqlite"
        path.rename(path.with_suffix(".offline"))
        self.assertRaises(c.Denied, c.capture, self.root)
        self.assertFalse(path.exists())

    def test_sandbox_revoked_token_and_frozen_child(self):
        broker = CapabilityBroker(self.root, EvidenceLedger(self.root))
        case = new_case_id()
        issued = broker.issue(case, A, {"capability": "file.write.sandboxed", "parameters": {
            "relative_path": "notice.txt", "content": "Scoped demo"}})
        self.host.advance("STOP")
        for _ in range(2):
            with self.assertRaises(ValueError):
                broker.execute_demo_write(case, issued["token"], "notice.txt", "Scoped demo")
            self.host.advance("ACTIVE")
        self.assertFalse((self.root / ".ccg-sandbox/notice.txt").exists())
        self.assertNotIn("ITHZ_AUTHORITY_FILE", c.child_environment())
        self.assertIn("ITHZ_FROZEN", c.child_environment())

    @unittest.skipUnless(os.environ.get("ITHZ_NATIVE_EXE"), "native codec required")
    def test_stop_between_compression_and_replace_never_commits(self):
        store.archive_append_event(self.root, "note", "first")
        archive = self.root / "project.ithz"
        before = sha256_file(archive)
        original = store.publish

        def stop_then_publish(*args, **kwargs):
            self.host.advance("STOP")
            self.host.advance("ACTIVE")
            return original(*args, **kwargs)

        with patch.object(store, "publish", side_effect=stop_then_publish):
            with self.assertRaisesRegex(c.Denied, "stale_mandate"):
                store.archive_append_event(self.root, "note", "stale")
        self.host.advance("STOP")
        self.assertRaises(c.Denied, store.archive_append_event, self.root, "note", "denied")
        self.assertEqual(sha256_file(archive), before)
        self.assertEqual(len(store._memory_events(self.root)), 1)

    def params(self, n, action, **extra):
        default = {"evidence_sha256": A} if action in t.EVIDENCE else {}
        return {"task_id": "job-1", "owner": "worker", "scope": "work", "action": action,
                "operation_id": f"op-{n}", "expected_revision": n, "expected_head": self.host.head,
                **default, **extra}

    def transition(self, args):
        return call_tool("ithz_task_transition", args, self.root, "native-archive", "write-enabled")

    def work(self):
        with self.host.actor("assigner"):
            for n, step in enumerate(("create", "deliver")):
                args = self.params(n, step)
                receipt = self.transition(args)
                self.assertEqual(receipt["revision"], n+1)
                self.assertFalse(receipt["replayed"])
                self.assertTrue(self.transition(args)["replayed"])
                self.assertRaises(c.Denied, self.transition, {**args, "owner": "other"})
        self.assertRaises(c.Denied, self.transition, self.params(2, "start"))
        for n, step in enumerate(("ack", "reserve", "start"), 2):
            self.assertFalse(self.transition(self.params(n, step))["dispatched"])

    def test_lifecycle_replay_race_and_independent_approval(self):
        self.work()
        completed = self.params(5, "complete")
        with ThreadPoolExecutor(max_workers=6) as pool:
            result = list(pool.map(self.transition, [completed] * 6))
        self.assertEqual(sum(not r["replayed"] for r in result), 1)
        self.assertEqual(len({r["receipt_sha256"] for r in result}), 1)
        args = self.params(6, "approve", acceptance="technical")
        self.assertRaises(c.Denied, self.transition, args)
        with self.host.actor("verifier"):
            self.assertRaises(c.Denied, self.transition, {**args, "evidence_sha256": B})
            self.assertRaises(c.Denied, self.transition, args)
            self.host.issue("review", args, "work")
            accepted = self.transition(args)
            self.assertEqual(accepted["state"], "approved")
            self.assertFalse(accepted["action_authorized"])
        self.assertRaises(c.Denied, self.transition, self.params(7, "resume"))
        state = call_tool("ithz_task_status", {"task_id": "job-1", "scope": "work", "revision": 2},
                          self.root, "native-archive", "read-only")
        self.assertEqual(state["state"], "delivered")
        self.assertTrue(state["historical"])
        with self.assertRaises(RpcError):
            call_tool("ithz_task_transition", args, self.root, "native-archive", "read-only")

    def test_checkpoint_stop_ack_and_fresh_mandate(self):
        self.work()
        delayed = self.params(5, "complete")
        self.transition(self.params(5, "block"))
        self.assertRaises(c.Denied, self.transition, self.params(6, "resume"))
        self.transition(self.params(6, "escalate"))
        self.host.advance("STOP")
        self.assertRaises(c.Denied, self.transition, delayed)
        for action in ("resume", "stop_ack", "create", "start", "complete"):
            self.assertRaises(c.Denied, self.transition, self.params(7, action))
        self.transition(self.params(7, "stop_checkpoint"))
        receipt = self.transition(self.params(8, "stop_ack"))
        self.assertEqual(receipt["state"], "paused")
        self.host.advance("ACTIVE")
        self.assertRaises(c.Denied, self.transition, delayed)
        self.assertRaises(c.Denied, self.transition, self.params(9, "start"))
        self.transition(self.params(9, "resume"))
        self.transition(self.params(10, "reserve"))
        self.transition(self.params(11, "start"))
        self.transition(self.params(12, "cancel"))
        self.assertRaises(c.Denied, self.transition, self.params(13, "start"))
        with closing(sqlite3.connect(self.host.state / "admission.sqlite")) as db, db:
            db.execute("DELETE FROM transitions WHERE rev=4")
        self.assertRaises(c.Denied, t.status, self.root, "job-1", "work")


    def test_stop_does_not_invent_delivery_or_ack(self):
        with self.host.actor("assigner"):
            self.transition(self.params(0, "create"))
            self.host.advance("STOP")
            self.transition(self.params(1, "stop_checkpoint"))
            self.host.advance("STOP")
            self.transition(self.params(2, "stop_ack"))
            self.host.advance("ACTIVE")
            self.assertEqual(self.transition(self.params(3, "resume"))["state"], "created")
        self.assertRaises(c.Denied, self.transition, self.params(4, "reserve"))
        self.assertRaises(c.Denied, self.transition, self.params(4, "start"))
        with self.host.actor("assigner"):
            self.transition(self.params(4, "deliver"))
        self.transition(self.params(5, "escalate"))
        self.host.advance("ACTIVE")
        self.assertEqual(self.transition(self.params(6, "resume"))["state"], "delivered")
        self.assertRaises(c.Denied, self.transition, self.params(7, "reserve"))

    def test_completed_work_resumes_only_for_review(self):
        self.work()
        self.transition(self.params(5, "complete", evidence_sha256=B))
        self.host.advance("STOP")
        self.transition(self.params(6, "stop_checkpoint"))
        self.transition(self.params(7, "stop_ack"))
        self.host.advance("ACTIVE")
        receipt = self.transition(self.params(8, "resume"))
        self.assertEqual((receipt["state"], receipt["result_sha256"]), ("completed", B))
        self.assertRaises(c.Denied, self.transition, self.params(9, "reserve"))
        with self.host.actor("verifier"):
            req = self.params(9, "approve", acceptance="technical", evidence_sha256=B)
            self.host.issue("review", req, "work")
            self.assertEqual(self.transition(req)["state"], "approved")
