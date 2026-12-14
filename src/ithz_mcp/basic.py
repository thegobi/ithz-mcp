"""Host-independent task admission for the optional BASIC service.

The MCP process cannot issue mandates or run commands. Only an authenticated
host may submit a specific, short local enqueue through dispatch_once().
"""
from __future__ import annotations

import copy

from . import control as c, history, policies, task_lifecycle as tasks
from .hashing import stable_json_hash as digest

SCHEMA = "ithz.basic.v1"
ROUTES = {"start", "delegate", "continue", "restart", "timer", "message", "handoff"}
OUTCOMES = {"EXECUTED", "NOT_EXECUTED", "UNKNOWN"}
SPECIAL = {"recover": "restart", "resume": "restart", "start": "dispatch",
           "create": "dispatch", "deliver": "dispatch"}
STATES = {"processing": "RUNNING", "blocked": "BLOCKED", "paused": "PAUSED",
          "completed": "COMPLETED", "approved": "COMPLETED", "cancelled": "CANCELLED"}


def require(condition, reason):
    if not condition:
        raise c.Denied(reason)


def initialize(project):
    """Bootstrap once, in a new protected STOP ledger only. Never called by MCP."""
    with c.locked(project) as h:
        require(h.epoch["state"] == "STOP" and h.epoch["epoch"] == 1, "initial_stop_required")
        db = h.db
        require(not db.execute("SELECT 1 FROM transitions LIMIT 1").fetchone(), "empty_ledger_required")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE basic_meta (id INTEGER PRIMARY KEY CHECK(id=1), version TEXT, root TEXT)")
        db.execute("INSERT INTO basic_meta VALUES (1,?,?)", (SCHEMA, c._identity(h.profile)))
        db.execute("CREATE TABLE basic_effects (id TEXT PRIMARY KEY, task TEXT, rev INTEGER, actor TEXT, "
                   "scope TEXT, head TEXT, binding TEXT UNIQUE, outcome TEXT, proof TEXT, recorded TEXT, UNIQUE(task,rev))")
        db.execute("CREATE INDEX effect_task ON basic_effects(task,outcome)")
        db.execute("CREATE TABLE basic_audit (seq INTEGER PRIMARY KEY, effect TEXT, actor TEXT, "
                   "outcome TEXT, proof TEXT, epoch TEXT, recorded TEXT)")
        db.commit()


def ready(h):
    require(not c.frozen(), "frozen")
    require(h.db.execute("SELECT version,root FROM basic_meta WHERE id=1").fetchone() ==
            (SCHEMA, c._identity(h.profile)), "basic_service_not_initialized")


def status(project):
    if c.frozen() or not c.configured():
        return c.status(project)
    # This is an explicit service observation. Persist the high-water mark
    # before reporting STOP. Never infer quiescence from the epoch alone.
    with c.locked(project) as h:
        ready(h)
        pending = h.db.execute("SELECT count(*) FROM basic_effects WHERE outcome='UNKNOWN'").fetchone()[0]
        open_tasks = 0
        for (task,) in h.db.execute("SELECT task FROM task_heads"):
            row = tasks._history(h.db, task)[-1]
            if row["state"] not in {"paused", "approved", "completed", "cancelled"}:
                open_tasks += 1
        stop = h.epoch["state"] == "STOP"
        return dict(schema=SCHEMA, state="STOP" if stop else "RUNNING" if h.active else "EXPIRED",
                    mandate_id=h.epoch["mandate_id"], revision=h.epoch["epoch"], head=h.head,
                    actor=h.actor, expires_at=h.epoch["expires_at"], pending_effects=pending,
                    open_tasks=open_tasks, ledger_drained=stop and not open_tasks and not pending,
                    anchored=True, action_authorized=False, global_stop_enforced=False)


def _clear(db, task):
    require(not db.execute("SELECT 1 FROM basic_effects WHERE task=? AND outcome='UNKNOWN'",
                           (task,)).fetchone(), "reconciliation_required")


def transition_subject(req, context):
    return {"schema": SCHEMA, "transition": req, "context": context}


def admit_transition(h, rows, req, extension):
    """Executed inside the same transaction as the core lifecycle receipt."""
    step, scope = req["action"], req["scope"]
    context = extension["context"]
    if step not in {"stop_checkpoint", "block", "checkpoint"}:
        _clear(h.db, req["task_id"])
    if step == "recover":
        require(rows[-1]["epoch_head"] == h.head and
                any(r["action"] == "ack" for r in rows), "fresh_ack_required")
    if step == "resume":
        require(rows[-1]["state"] in {"paused", "blocked", "escalated"}, "not_resumable")
    if step in SPECIAL:
        action = SPECIAL[step]
        h.authorize(action, scope, req["expected_head"])
        c._redact(c._spend, h, action, scope, transition_subject(req, context))
    # The latest checkpoint remains inert across repeated STOP publications.
    # stop_ack always needs the current head and a fresh supervisor check.
    _capacity(step, req["expected_revision"])


def _capacity(step, revision):
    # Leave space for a drain pair and terminal cancellation/review.
    limit = {"stop_checkpoint": 4094, "stop_ack": 4095, "cancel": 4096,
             "complete": 4093, "approve": 4095}.get(step, 4092)
    require(revision < limit, "rollover_required")


def transition(project, request, context=None):
    return _transition(project, request, context, service_ack=False)


def _transition(project, request, context, *, service_ack):
    req, context = copy.deepcopy((request, context))
    req = history.strict_value(dict(req))
    step = req.get("action")
    if step in {"checkpoint", "recover"}:
        tasks._validate({**req, "action": "block"})
    else:
        tasks._validate(req)
    require(step != "stop_ack" or service_ack, "host_quiescence_required")
    require(c.configured() and not c.frozen(), "protected_service_required")
    with c.locked(project) as h:
        ready(h)
        rows = tasks._history(h.db, req["task_id"])
        if context is None:
            require(bool(rows), "context_required")
            # Bind retries to the original parent, not the current head.
            n = req["expected_revision"]
            require(1 <= n <= len(rows), "task_revision_conflict")
            context = rows[n-1]["context"]
        else:
            require(step in {"create", "checkpoint", "block", "complete", "stop_checkpoint"},
                    "context_change_not_allowed")
        policies.require_fields(context, {"generation", "evidence", "decision", "checkpoint_sha256"})
        policies.digest(context["generation"])
        policies.digest(context["checkpoint_sha256"])
        policies.identifier(context["decision"])
        ids = context["evidence"]
        require(isinstance(ids, list) and 1 <= len(ids) <= 64 and
                all(policies.identifier(i) for i in ids) and len(ids) == len(set(ids)), "invalid_evidence")
        if step in {"create", "checkpoint", "block", "stop_checkpoint"}:
            require(context["checkpoint_sha256"] == req["evidence_sha256"], "checkpoint_mismatch")
        if step in {"recover", "resume"}:
            require(context["checkpoint_sha256"] == req["evidence_sha256"], "checkpoint_mismatch")
        return tasks._locked_transition(h, req, step, {"context": context, "profile": SCHEMA})


def acknowledge_stop(project, request, is_quiescent):
    """Host only. The callback checks a supervisor's actual process registry."""
    request = copy.deepcopy(request)
    require(request["action"] == "stop_ack" and is_quiescent(request["task_id"]) is True,
            "work_still_running")
    return _transition(project, request, None, service_ack=True)


def checkpoint(project, task_id, scope):
    row = tasks.status(project, task_id, scope)
    require(row.get("profile") == SCHEMA, "not_a_basic_task")
    return {**row, "display_state": STATES.get(row["state"], row["state"].upper()),
            "resume_authorized": False}


def _audit(h, effect, outcome, proof):
    h.db.execute("INSERT INTO basic_audit(effect,actor,outcome,proof,epoch,recorded) VALUES(?,?,?,?,?,?)",
                 (effect, h.actor, outcome, proof, h.head, c.utc_now().isoformat()))


def _finish(h, effect, outcome, proof):
    require(outcome in {"EXECUTED", "NOT_EXECUTED"}, "invalid_result")
    policies.digest(proof)
    require(h.db.execute("UPDATE basic_effects SET outcome=?,proof=? WHERE id=? AND outcome='UNKNOWN'",
                         (outcome, proof, effect)).rowcount == 1, "effect_already_resolved")
    _audit(h, effect, outcome, proof)


def dispatch_once(project, subject, enqueue):
    """Service boundary. Durable UNKNOWN precedes the one bounded enqueue.
    enqueue receives only validated data. It must not wait for a remote result.
    A receipt proves acceptance by the queue, not completion of downstream work.
    """
    return _dispatch_once(project, subject, enqueue, None)


def _dispatch_once(project, subject, enqueue, guard):
    subject = copy.deepcopy(subject)
    policies.require_fields(subject, {"task_id", "scope", "revision", "expected_head", "route",
                                      "effect_id", "payload_sha256", "checkpoint_sha256"})
    subject = history.strict_value(dict(subject))
    task, scope, effect = [policies.identifier(subject[k]) for k in ("task_id", "scope", "effect_id")]
    for field in ("payload_sha256", "expected_head", "checkpoint_sha256"):
        policies.digest(subject[field])
    require(type(subject["revision"]) is int and subject["route"] in ROUTES, "invalid_route")
    action = "restart" if subject["route"] in {"restart", "continue", "timer"} else "dispatch"
    with c.locked(project) as h:
        ready(h)
        h.authorize(action, scope, subject["expected_head"])
        h.authorize("task", scope, subject["expected_head"])
        db = h.db
        binding = digest({"actor": h.actor, "subject": subject})
        if guard is not None:
            # A local completion and a queue admission cannot share a receipt.
            binding = digest({"local_completion_v1": binding})
        previous = db.execute("SELECT binding,outcome,proof FROM basic_effects WHERE id=?", (effect,)).fetchone()
        if previous:
            require(previous[0] == binding, "effect_identity_conflict")
            return dict(replayed=True, outcome=previous[1], proof=previous[2], action_authorized=False)
        rows = tasks._history(db, task)
        require(rows and rows[-1]["state"] == "processing" and rows[-1]["owner"] == h.actor
                and rows[-1]["scope"] == scope and rows[-1]["epoch_head"] == h.head
                and rows[-1]["revision"] == subject["revision"] and
                rows[-1]["context"]["checkpoint_sha256"] == subject["checkpoint_sha256"],
                "stale_or_unowned_work")
        _clear(db, task)
        require(not db.execute("SELECT id FROM basic_effects WHERE task=? AND rev=?", (task, len(rows))).fetchone(),
                "revision_already_dispatched")
        if guard is not None:
            guard(h)
        db.execute("BEGIN IMMEDIATE")
        grant_subject = subject if guard is None else {"local_completion_v1": subject}
        c._redact(c._spend, h, action, scope, grant_subject)
        db.execute("INSERT INTO basic_effects VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (effect, task, len(rows), h.actor, scope, h.head, binding, "UNKNOWN", None, c.utc_now().isoformat()))
        _audit(h, effect, "UNKNOWN", None)
        db.commit()
        try:
            h.authorize(action, scope, subject["expected_head"])
            outcome, proof = enqueue(dict(subject))
            db.execute("BEGIN IMMEDIATE")
            _finish(h, effect, outcome, proof)
            db.commit()
        except Exception:
            db.rollback()
            outcome, proof = "UNKNOWN", None
        return dict(replayed=False, outcome=outcome, proof=proof, action_authorized=False)


def reconcile(project, decision):
    """Review of an uncertain outcome requires independent evidence and a single-use grant."""
    decision = copy.deepcopy(decision)
    policies.require_fields(decision, {"effect_id", "scope", "expected_head", "outcome", "proof"})
    scope = policies.identifier(decision["scope"])
    effect = policies.identifier(decision["effect_id"])
    with c.locked(project) as h:
        ready(h)
        h.authorize("review", scope, policies.digest(decision["expected_head"]))
        row = h.db.execute("SELECT actor,scope FROM basic_effects WHERE id=?", (effect,)).fetchone()
        require(row and row[1] == scope and row[0].casefold() != h.actor.casefold(), "external_review_required")
        h.db.execute("BEGIN IMMEDIATE")
        c._redact(c._spend, h, "review", scope, decision)
        _finish(h, effect, decision["outcome"], decision["proof"])
        h.authorize("review", scope, decision["expected_head"])
        h.db.commit()


def resolve_at_stop(project, signed):
    """External operator receipt only. Never permits dispatch or a new mandate."""
    signed = copy.deepcopy(signed)
    with c.locked(project) as h:
        ready(h)
        body = c._redact(c._signed, h.profile, signed, c.GRANT)
        policies.require_fields(body, {"schema", "project_id", "root_sha256", "purpose", "head",
                                       "actor", "effect_id", "binding", "scope", "outcome", "proof"})
        require(body["purpose"] == "ithz.resolve-stopped.v1" and body["actor"] == h.actor,
                "invalid_reconciliation_purpose")
        effect = policies.identifier(body["effect_id"])
        head = policies.digest(body["head"])
        scope = policies.identifier(body["scope"])
        h.authorize("stop_ack", scope, head)
        row = h.db.execute("SELECT actor,scope,binding FROM basic_effects WHERE id=?", (effect,)).fetchone()
        require(row and row[1:] == (scope, policies.digest(body["binding"]))
                and row[0].casefold() != h.actor.casefold(), "external_review_required")
        h.db.execute("BEGIN IMMEDIATE")
        _finish(h, effect, body["outcome"], body["proof"])
        h.authorize("stop_ack", scope, head)
        h.db.commit()
