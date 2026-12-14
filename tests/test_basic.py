"""Synthetic fixtures only. No real providers, shell actions or operator credentials."""
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ithz_mcp import basic as b, control as c, task_lifecycle as t, host_adapters as adapters
from ithz_mcp import basic_stdio, protocol, epoch_operator
from ithz_mcp.hashing import stable_json_hash as digest
from host_fixture import Host


class Fixture:
    def __init__(self, base):
        self.p = Path(base) / "project"
        self.p.mkdir()
        self.h = Host(Path(base) / "external", self.p, start=False)
        with self.h.actor("worker"):
            b.initialize(self.p)
        self.h.advance("ACTIVE")
        self.ctx = dict(generation="a"*64, decision="dec_000001", evidence=["evt_000001"],
                        checkpoint_sha256=digest("checkpoint"))

    def req(self, step, rev, task="example-task", owner="worker", **changes):
        request = dict(task_id=task, owner=owner, action=step, operation_id=f"{task}-{rev}-{step}",
                       expected_head=self.h.head, expected_revision=rev, scope="work")
        if step in t.EVIDENCE | {"checkpoint", "recover"}:
            request["evidence_sha256"] = self.ctx["checkpoint_sha256"]
        request.update(changes)
        return request

    def grant(self, request):
        if request["action"] in b.SPECIAL:
            self.h.issue(b.SPECIAL[request["action"]], b.transition_subject(request, self.ctx), "work")

    def record(self, step, rev, **kw):
        req = self.req(step, rev, **kw)
        self.grant(req)
        return b.transition(self.p, req, self.ctx if step == "create" else None)

    def running(self):
        for i, step in enumerate(["create", "deliver", "ack", "reserve", "start"]):
            self.record(step, i)

    def ticket(self, route="start", rev=5, **changes):
        a = dict(task_id="example-task", scope="work", revision=rev, expected_head=self.h.head,
                 checkpoint_sha256=self.ctx["checkpoint_sha256"], effect_id="effect1",
                 route=route, payload_sha256=digest("one"))
        a.update(changes)
        return a


class TestBasic(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = f = Fixture(tmp.name)
        env = f.h.actor("worker")
        env.start()
        self.addCleanup(env.stop)
        self.p = f.p

    def test_incident_technical_block(self):
        f = self.f
        f.running()
        self.assertEqual(f.record("block", 5)["state"], "blocked")
        req = f.req("recover", 6)
        with self.assertRaises(c.Denied):
            b.transition(self.p, req)
        self.assertEqual(f.record("recover", 6)["state"], "acknowledged")
        f.record("reserve", 7)
        f.record("start", 8)
        ticket = f.ticket("timer", 9)
        f.h.issue("restart", ticket, "work")
        called = []
        def accept(x):
            called.append(x)
            return "EXECUTED", digest("accepted")
        for host in ("codex", "claude"):
            out = adapters.ADAPTERS[host].launch(self.p, ticket, accept)
            self.assertEqual(out["outcome"], "EXECUTED")
        self.assertEqual(len(called), 1)
        self.assertEqual(f.record("complete", 9)["state"], "completed")
        with self.assertRaises(c.Denied):
            f.record("recover", 10)

    def test_incident_explicit_stop(self):
        f = self.f
        f.running()
        original = f.h.head
        f.record("block", 5)
        req = f.req("recover", 6)
        f.grant(req)
        f.h.advance("STOP")
        with self.assertRaises(c.Denied):
            b.transition(self.p, req)
        with self.assertRaises(c.Denied):
            b.transition(self.p, f.req("recover", 6))
        self.assertFalse(b.status(self.p)["ledger_drained"])
        f.record("stop_checkpoint", 6)
        with self.assertRaises(c.Denied):
            b.transition(self.p, f.req("stop_ack", 7))
        with self.assertRaises(c.Denied):
            b.acknowledge_stop(self.p, f.req("stop_ack", 7), lambda _: False)
        b.acknowledge_stop(self.p, f.req("stop_ack", 7), lambda _: True)
        self.assertTrue(b.status(self.p)["ledger_drained"])
        for route in b.ROUTES:
            with self.assertRaises(c.Denied):
                b.dispatch_once(self.p, f.ticket(route, 8, expected_head=original), self.fail)
        with self.assertRaises(c.Denied):
            b.transition(self.p, f.req("resume", 8))
        f.h.advance("ACTIVE")
        self.assertEqual(b.checkpoint(self.p,"example-task","work")["state"], "paused")
        self.assertEqual(f.record("resume", 8)["state"], "acknowledged")
        with self.assertRaises(c.Denied):
            b.transition(self.p, req)

    def test_stop_persists_after_older_files_restored(self):
        h = self.f.h
        h.advance("STOP")
        self.assertEqual(b.status(self.p)["state"], "STOP")
        h.chain.pop()
        h.flush()
        with self.assertRaises(c.Denied):
            b.status(self.p)

    def test_no_authority_no_resume(self):
        h = self.f.h
        self.f.running()
        h.advance("STOP")
        b.status(self.p)
        self.assertNotIn("ithz_basic_resume", [x["name"] for x in basic_stdio.tools(True)])
        prev = h.head
        item = h.advance("ACTIVE")
        item["signatures"].pop("reviewer")
        h.flush()
        with self.assertRaises(c.Denied):
            epoch_operator.confirm_epoch(self.p, expected=h.head, state="ACTIVE")
        with self.assertRaises(c.Denied):
            adapters.precheck(self.p, "example-task", "work", 5, prev)

    def test_stale_context_and_duplicate_ack(self):
        f = self.f
        f.running()
        with self.assertRaises(c.Denied):
            t.transition(self.p, **f.req("complete", 5))
        with self.assertRaises(c.Denied):
            f.record("block", 5, evidence_sha256="b"*64)
        first = f.record("checkpoint", 5)
        retry = b.transition(self.p, f.req("checkpoint", 5))
        self.assertTrue(retry["replayed"])
        self.assertEqual(first["receipt_sha256"], retry["receipt_sha256"])
        with self.assertRaises(c.Denied):
            f.record("complete", 5)
        with f.h.actor("verifier"), self.assertRaises(c.Denied):
            b.transition(self.p, f.req("complete", 6))
        with self.assertRaises(c.Denied):
            b.dispatch_once(self.p, f.ticket("restart", 5), self.fail)
        with self.assertRaises(c.Denied):
            b.checkpoint(self.p, "example-task", "elsewhere")

    def test_external_unknown_requires_review(self):
        f = self.f
        f.running()
        req = f.ticket()
        f.h.issue("dispatch", req, "work")
        count = []
        def lost(item):
            count.append(item)
            raise TimeoutError
        for _ in range(2):
            self.assertEqual(b.dispatch_once(self.p, req, lost)["outcome"], "UNKNOWN")
        self.assertEqual(len(count), 1)
        with self.assertRaises(c.Denied):
            f.record("complete", 5)
        decision = dict(effect_id=req["effect_id"], scope="work", expected_head=f.h.head,
                        outcome="EXECUTED", proof=digest("external-receipt"))
        with self.assertRaises(c.Denied):
            b.reconcile(self.p, decision)
        with f.h.actor("verifier"):
            f.h.issue("review", decision, "work")
            b.reconcile(self.p, decision)
        self.assertEqual(b.dispatch_once(self.p, req, lost)["outcome"], "EXECUTED")
        self.assertEqual(len(count), 1)
        self.assertEqual(f.record("complete", 5)["state"], "completed")

    def test_external_not_executed(self):
        f = self.f
        f.running()
        q = f.ticket()
        f.h.issue("dispatch", q, "work")
        self.assertEqual(b.dispatch_once(self.p,q,lambda _: ("NOT_EXECUTED", digest("queue-rejected")))["outcome"],
                         "NOT_EXECUTED")
        with self.assertRaises(c.Denied):
            b.dispatch_once(self.p, f.ticket(effect_id="other"),self.fail)

    def test_stop_concurrent_with_delegation(self):
        f = self.f
        f.running()
        q = f.ticket("delegate")
        f.h.issue("dispatch", q, "work")
        entered,release,stopped = threading.Event(),threading.Event(),threading.Event()
        def issue(_):
            entered.set()
            release.wait(5)
            return "EXECUTED", digest("queued")
        def stop():
            f.h.advance("STOP")
            stopped.set()
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(2) as pool:
            sent = pool.submit(b.dispatch_once,self.p,q,issue)
            self.assertTrue(entered.wait(5))
            end = pool.submit(stop)
            self.assertFalse(stopped.wait(0.1))
            release.set()
            self.assertEqual(sent.result()["outcome"], "EXECUTED")
            end.result()
        self.assertTrue(stopped.is_set())
        with self.assertRaises(c.Denied):
            b.dispatch_once(self.p, q, self.fail)

    def test_notifications_and_adapters(self):
        f = self.f
        f.running()
        for client in adapters.ADAPTERS.values():
            self.assertIn("ithz_basic", client.render("python",self.p))
            self.assertIn("deny", str(client.deny()))
        self.assertTrue(adapters.precheck(self.p,"example-task","work",5,f.h.head))
        request = {"jsonrpc":"2.0","method":"tools/call","params":{
            "name":"ithz_basic_transition","arguments":{"request":f.req("complete",5)}}}
        self.assertIsNone(protocol.handle(request,basic_stdio.handle,self.p,True))
        self.assertEqual(b.checkpoint(self.p,"example-task","work")["revision"],5)
        with patch.dict(os.environ, {"ITHZ_FROZEN":"1"}):
            self.assertEqual(b.status(self.p)["state"], "FROZEN")
            with self.assertRaises(c.Denied):
                adapters.precheck(self.p, "example-task","work",5,f.h.head)

    def test_canonical_bytes(self):
        import hashlib
        from ithz_mcp.canonical_json import dumps, sanitize_text
        for s in ("ab", "ε", "ℏ", "e\u0301", "\ud800", "\udffe", "Žltá 🐘\n") :
            obj = {s: [1,None,s,True,{}, (s,)]}
            expected = hashlib.sha256(sanitize_text(dumps(obj)).encode("utf-8")).hexdigest()
            self.assertEqual(expected, digest(obj))

    def test_interrupted_stop_then_new_stop(self):
        f = self.f
        f.running()
        ticket = f.ticket()
        f.h.issue("dispatch", ticket, "work")
        self.assertEqual(b.dispatch_once(self.p, ticket, lambda _: 1/0)["outcome"], "UNKNOWN")
        f.h.advance("STOP")
        f.record("stop_checkpoint", 5)
        old = f.req("stop_ack", 6)
        f.h.advance("STOP")
        with self.assertRaises(c.Denied):
            b.acknowledge_stop(self.p, old, lambda _: True)
        with self.assertRaises(c.Denied):
            b.acknowledge_stop(self.p, f.req("stop_ack", 6), lambda _: True)
        with f.h.actor("verifier"):
            doc = dict(schema=c.GRANT, **f.h.ident, actor="verifier", purpose="ithz.resolve-stopped.v1",
                       head=f.h.head, effect_id=ticket["effect_id"], scope="work",
                       binding=digest({"actor":"worker","subject":ticket}), outcome="NOT_EXECUTED", proof=digest("no"))
            item = f.h.signed_item(doc)
            item["signatures"].pop("reviewer")
            with self.assertRaises(c.Denied):
                b.resolve_at_stop(self.p,item)
            b.resolve_at_stop(self.p, f.h.signed_item(doc))
            with self.assertRaises(c.Denied):
                b.resolve_at_stop(self.p, f.h.signed_item(doc))
        b.acknowledge_stop(self.p,f.req("stop_ack",6),lambda _:True)
        self.assertTrue(b.status(self.p)["ledger_drained"])
        f.h.advance("ACTIVE")
        self.assertEqual(f.record("resume",7)["state"],"acknowledged")

    def test_private_snapshot(self):
        f = self.f
        original = c._spend
        req = f.req("create",0)
        f.grant(req)
        ctx = {**f.ctx, "evidence": ["evt_000001"]}
        def change(*args):
            original(*args)
            ctx["evidence"].append("evt_other")
        with patch.object(c, "_spend", side_effect=change):
            stored = b.transition(self.p, req, ctx)
        self.assertEqual(stored["context"], f.ctx)
        for i,s in enumerate(("deliver","ack","reserve","start"),1):
            f.record(s,i)
        ticket = f.ticket()
        f.h.issue("dispatch",ticket,"work")
        b.dispatch_once(self.p, ticket, lambda _: 1/0)
        review = dict(effect_id="effect1", scope="work", expected_head=f.h.head,
                      outcome="EXECUTED",proof=digest("original"))
        def mutate(*args):
            original(*args)
            review.update(outcome="NOT_EXECUTED",proof=digest("changed"))
        with f.h.actor("verifier"):
            f.h.issue("review",review,"work")
            with patch.object(c,"_spend",side_effect=mutate):
                b.reconcile(self.p,review)
        result = b.dispatch_once(self.p,ticket,self.fail)
        self.assertEqual((result["outcome"],result["proof"]),("EXECUTED",digest("original")))

    def test_boundaries(self):
        for step, revision in [("checkpoint",4092),("start",4093),("recover",4095),("stop_checkpoint",4094)]:
            with self.assertRaises(c.Denied):
                b._capacity(step,revision)
        for step, revision in [("stop_checkpoint",4092),("stop_ack",4093),("cancel",4094),("approve",4094)]:
            b._capacity(step,revision)

    def test_revision_limit_with_stop(self):
        # Seed the repetitive prefix as a complete hash chain, then exercise
        # the last four real writes with full history validation.
        import json
        f = self.f
        f.running()
        with c.locked(self.p) as h:
            db=h.db
            row=t._history(db,"example-task")[-1]
            prev=row.pop("receipt_sha256")
            db.execute("BEGIN IMMEDIATE")
            for n in range(6,4093):
                req=f.req("checkpoint",n-1)
                row.update(previous=prev,revision=n,action="checkpoint",
                           evidence_sha256=f.ctx["checkpoint_sha256"],operation_hash=digest({"id":req["operation_id"]}),
                           request_sha256=digest({"actor":h.actor,"request":req,"context":f.ctx,"profile":b.SCHEMA}))
                prev=digest(row)
                db.execute("INSERT INTO transitions VALUES(?,?,?,?,?)",
                           (row["operation_hash"],row["task_id"],n,json.dumps(row),prev))
            db.execute("UPDATE task_heads SET rev=4092,digest=? WHERE task=?",(prev,row["task_id"]))
            db.commit()
        with self.assertRaises(c.Denied):
            f.record("checkpoint",4092)
        f.record("complete",4092)
        f.h.advance("STOP")
        f.record("stop_checkpoint",4093)
        b.acknowledge_stop(self.p, f.req("stop_ack",4094), lambda _:True)
        terminal=f.record("cancel",4095)
        self.assertEqual((terminal["revision"],terminal["state"]),(4096,"cancelled"))
        self.assertEqual(b.checkpoint(self.p,"example-task","work")["revision"],4096)
