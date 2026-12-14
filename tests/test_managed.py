"""Transport loss, payload, admission, and STOP tests. No model calls."""
import hashlib
import tempfile
import unittest
from unittest.mock import patch

from ithz_mcp import basic, control, managed, host_adapters
from ithz_mcp.codex_channel import confirmed_transition, Unconfirmed
from test_basic import Fixture


class Managed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = f = Fixture(tmp.name)
        env = f.h.actor("worker")
        env.start()
        self.addCleanup(env.stop)
        self.p = f.p

    def test_denied_ambient_authority(self):
        with self.assertRaises(control.Denied):
            control._redact(managed.custody, self.p)

    def test_all_stale_entrances_denied(self):
        f = self.f
        f.running()
        payload = b"unit"
        tickets = [f.ticket(route, payload_sha256=hashlib.sha256(payload).hexdigest())
                   for route in sorted(basic.ROUTES)]
        f.h.advance("STOP")
        with patch.object(managed, "custody", control.profile):
            for adapter in host_adapters.ADAPTERS.values():
                for ticket in tickets:
                    with self.assertRaisesRegex(control.Denied, "stale_mandate"):
                        adapter.consume(self.p, ticket, payload, {ticket["route"]: self.fail})

    def test_payload_commit_and_replay(self):
        f = self.f
        f.running()
        payload = b"one"
        ticket = f.ticket("timer", payload_sha256=hashlib.sha256(payload).hexdigest())
        f.h.issue("restart", {"local_completion_v1": ticket}, "work")
        effects = []

        def accept(q, data):
            effects.append((q, data))
            return "EXECUTED", "f"*64

        def deliver(value):
            return managed.admit_local(self.p, ticket, value, {"timer": accept})
        with self.assertRaisesRegex(control.Denied, "payload_mismatch"):
            deliver(b"two")
        with patch.object(managed, "custody", control.profile), patch.object(managed, "_operator_path"):
            self.assertFalse(deliver(payload)["replayed"])
            self.assertTrue(deliver(payload)["replayed"])
            self.assertEqual(effects, [(ticket, payload)])
            f.h.advance("STOP")
            with self.assertRaises(control.Denied):
                deliver(payload)

    def test_missing_ack_does_not_repeat(self):
        f = self.f
        req = f.req("create", 0)
        f.grant(req)
        calls = []

        def transport(op, args):
            calls.append(op)
            if op == "transition":
                basic.transition(self.p, **args)
                raise Unconfirmed("wire_lost")
            return dict(ok=True, data=basic.checkpoint(self.p, **args))

        result = confirmed_transition(transport, "worker", req, f.ctx)
        self.assertEqual(result["data"]["revision"], 1)
        self.assertEqual(calls, ["transition", "checkpoint"])

    def test_unrelated_receipt_or_unavailable(self):
        f = self.f
        f.record("create", 0)
        for missing in (True, False):
            calls = []
            def transport(op, args):
                calls.append(op)
                if op == "transition":
                    raise Unconfirmed("wire_lost")
                return dict(ok=not missing, data=basic.checkpoint(self.p, **args))
            with self.assertRaises(Unconfirmed):
                confirmed_transition(transport, "worker", f.req("create", 0, operation_id="other"), f.ctx)
            self.assertEqual(calls, ["transition", "checkpoint"])

    def test_receipt_domains(self):
        f = self.f
        f.running()
        ticket = f.ticket(payload_sha256=hashlib.sha256(b"one").hexdigest())
        f.h.issue("dispatch", ticket, "work")
        adapter = host_adapters.Codex()
        adapter.launch(self.p, ticket, lambda _: ("EXECUTED", "f"*64))
        with patch.object(managed, "custody", control.profile):
            with self.assertRaisesRegex(control.Denied, "effect_identity_conflict"):
                adapter.consume(self.p, ticket, b"one", {"start": self.fail})

    def test_grant_custody_checked_on_transition(self):
        f = self.f
        req = f.req("create", 0)
        f.grant(req)
        token = control._managed_grants.set(True)
        try:
            with patch.object(managed, "_operator_path", side_effect=control.Denied("bad_grant")):
                with self.assertRaisesRegex(control.Denied, "bad_grant"):
                    basic.transition(self.p, req, f.ctx)
        finally:
            control._managed_grants.reset(token)
        self.assertEqual(basic.transition(self.p, req, f.ctx)["revision"], 1)

    def test_timeout_even_when_transport_stalls(self):
        import sys
        import threading
        import time
        from ithz_mcp import codex_channel
        release = threading.Event()
        self.addCleanup(release.set)
        with patch.object(codex_channel, "_exchange", side_effect=lambda *a: release.wait(8)):
            start = time.monotonic()
            with self.assertRaisesRegex(Unconfirmed, "deadline"):
                codex_channel.one_call(sys.executable, self.p, {"CODEX_HOME": str(self.p)}, "status", {}, 1)
            self.assertLess(time.monotonic()-start, 4)
