"""Revision-checked, idempotent task receipts in the protected service ledger.

A transition is a fact recorded by an admitted host identity. It is never a
capability, a provider request, a scientific proof or an instruction to resume.
"""
from __future__ import annotations

import sqlite3

from . import control, history, policies
from .canonical_json import dumps
from .hashing import stable_json_hash

VERSION = "ithz.task.v1"
NORMAL = {
    "create": ({None}, "created"),
    "deliver": ({"created"}, "delivered"),
    "ack": ({"delivered"}, "acknowledged"),
    "reserve": ({"acknowledged"}, "reserved"),
    "start": ({"reserved"}, "processing"),
    "block": ({"processing", "reserved"}, "blocked"),
    "complete": ({"processing"}, "completed"),
    "approve": ({"completed"}, "approved"),
    "escalate": ({"blocked", "delivered", "processing"}, "escalated"),
    "resume": ({"blocked", "escalated", "paused"}, "acknowledged"),
    "stop_checkpoint": ({"created", "delivered", "acknowledged", "reserved", "processing",
                          "blocked", "escalated", "completed"}, "checkpointed"),
    "stop_ack": ({"checkpointed"}, "paused"),
    "cancel": ({"created", "delivered", "acknowledged", "reserved", "processing", "blocked",
                "completed", "checkpointed", "paused", "escalated"}, "cancelled"),
}
EVIDENCE = {"create", "block", "complete", "approve", "escalate", "stop_checkpoint", "resume"}
FIELDS = {"task_id", "owner", "scope", "action", "expected_revision", "expected_head", "operation_id"}
OPTIONAL = {"evidence_sha256", "acceptance"}


def _history(db, task):
    prev = control.ZERO
    rows = []
    for rev, (op, seq, raw, digest) in enumerate(db.execute(
            "SELECT op,rev,body,digest FROM transitions WHERE task=? ORDER BY rev", (task,)), 1):
        row = history.loads(raw)
        if (stable_json_hash(row) != digest or row.get("previous") != prev or row.get("revision") != rev
                or seq != rev or row.get("task_id") != task or row.get("operation_hash") != op):
            raise control.Denied("task_chain_mismatch")
        prev = digest
        rows.append({**row, "receipt_sha256": digest})
        if len(rows) > 4096:
            raise control.Denied("task_history_limit")
    head = db.execute("SELECT rev,digest FROM task_heads WHERE task=?", (task,)).fetchone()
    if head != ((len(rows), prev) if rows else None):
        raise control.Denied("task_head_mismatch")
    return rows


def _expose(row, *, replay=False):
    return {**row, "replayed": replay, "action_authorized": False, "dispatched": False}


def status(project, task_id, scope, revision=None):
    task_id, scope = policies.identifier(task_id), policies.identifier(scope)
    with control.locked(project, readonly=True) as host:
        # A caller cannot list unrelated projects, tasks or scopes. Audit under
        # STOP requires one of the explicit drain scopes for this actor.
        if not any(r["actor"] == host.actor and scope in r["scopes"] and
                   set(r["actions"]) & ({"task", "review"} | control.DRAIN) for r in host.epoch["permissions"]):
            raise control.Denied("task_read_denied")
        host.db.execute("BEGIN")
        rows = _history(host.db, task_id)
        if not rows or rows[-1]["scope"] != scope:
            raise control.Denied("task_not_available")
        if revision is not None and (type(revision) is not int or not 1 <= revision <= len(rows)):
            raise ValueError("task_revision_missing")
        current = rows[-1]
        row = rows[revision-1] if revision else current
        return {**_expose(row), "latest_revision": len(rows), "historical": row != current,
                "current_epoch": host.head, "epoch_matches": row["epoch_head"] == host.head,
                "paused_by_authority": not host.active or control.frozen() or row["epoch_head"] != host.head}


def _validate(req):
    policies.require_fields(req, FIELDS, OPTIONAL)
    for k in ("task_id", "owner", "scope", "operation_id"):
        policies.identifier(req[k])
    policies.digest(req["expected_head"])
    if type(req["expected_revision"]) is not int or not 0 <= req["expected_revision"] < 4096:
        raise ValueError("invalid_task_revision")
    step = req["action"]
    if not isinstance(step, str) or step not in NORMAL:
        raise ValueError("invalid_task_transition")
    if step in EVIDENCE:
        policies.digest(req.get("evidence_sha256"))
    elif "evidence_sha256" in req:
        raise ValueError("unexpected_task_evidence")
    if step == "approve":
        if req.get("acceptance") not in ("technical", "scientific"):
            raise ValueError("acceptance_kind_required")
    elif "acceptance" in req:
        raise ValueError("acceptance_only_at_review")
    return step


def transition(project, **request):
    req = history.strict_value(request)
    step = _validate(req)
    if control.frozen() or not control.configured():
        raise control.Denied("signed_host_authority_required")
    with control.locked(project) as host:
        return _locked_transition(host, req, step, {})


def _locked_transition(host, req, step, extension):
    """Caller owns the admission lock. Basic metadata is validated by the service."""
    task, scope, owner = req["task_id"], req["scope"], req["owner"]
    op = stable_json_hash({"id": req["operation_id"]})
    stopped = host.epoch["state"] == "STOP"
    action = ("review" if step == "approve" else step if step in control.DRAIN and stopped else "task")
    host.authorize(action, scope, req["expected_head"])
    db = host.db
    if not extension and db.execute("SELECT 1 FROM sqlite_master WHERE name='basic_effects'").fetchone():
        raise control.Denied("basic_profile_required")
    fingerprint = stable_json_hash({"actor": host.actor, "request": req, **extension})
    rows = _history(db, task)
    collision = db.execute("SELECT task,rev FROM transitions WHERE op=?", (op,)).fetchone()
    if collision:
        if collision[0] != task or rows[collision[1]-1]["request_sha256"] != fingerprint:
            raise control.Denied("task_operation_conflict")
        return _expose(rows[collision[1]-1], replay=True)
    if len(rows) != req["expected_revision"]:
        raise control.Denied("task_revision_conflict")
    previous = rows[-1] if rows else None
    current = previous["state"] if previous else None
    rule = NORMAL.get(step)
    if extension and step == "recover":
        rule = ({"blocked"}, "acknowledged")
    if extension and step == "checkpoint":
        rule = ({"processing"}, "processing")
    if not rule or current not in rule[0]:
        raise control.Denied("task_transition_forbidden")
    if previous and (previous["scope"] != scope or previous["owner"] != owner):
        raise control.Denied("task_assignment_conflict")
    creator = rows[0]["actor"] if rows else host.actor
    if step in ("deliver", "create"):
        if host.actor != creator or not any(r["actor"] == owner and "task" in r["actions"] and
                                           scope in r["scopes"] for r in host.epoch["permissions"]):
            raise control.Denied("task_delivery_denied")
    elif step == "approve":
        if host.actor.casefold() in {owner.casefold(), creator.casefold()}:
            raise control.Denied("task_self_approval")
        if req["evidence_sha256"] != previous["result_sha256"]:
            raise control.Denied("task_result_mismatch")
    elif host.actor != owner and not (host.actor == creator and (
            step in ("cancel", "escalate") or (step in ("stop_checkpoint", "stop_ack", "resume")
            and (previous.get("suspended_from") or current) in ("created", "delivered")))):
        raise control.Denied("task_owner_required")
    if step in {"stop_checkpoint", "stop_ack"} and not stopped:
        raise control.Denied("stop_epoch_required")
    state = rule[1]
    suspended_from = (current if step == "stop_checkpoint" else
                      previous["suspended_from"] if step == "stop_ack" else None)
    if step == "resume":
        if host.epoch["epoch"] <= previous["epoch"]:
            raise control.Denied("fresh_mandate_required")
        prior = previous.get("suspended_from") or current
        if prior in ("created", "delivered", "completed"):
            state = prior
        elif prior not in ("acknowledged", "reserved", "processing", "blocked", "escalated"):
            raise control.Denied("unknown_suspended_phase")
        if state == "acknowledged" and not any(r["action"] == "ack" for r in rows):
            state = "delivered"
    elif previous and step not in ("stop_checkpoint", "stop_ack", "cancel") and previous["epoch_head"] != host.head:
        raise control.Denied("task_stale_mandate")
    result = (req.get("evidence_sha256") if step == "complete" else
              previous.get("result_sha256") if previous else None)
    body = {"schema": VERSION, "task_id": task, "revision": len(rows)+1, "scope": scope, "owner": owner,
            "actor": host.actor, "action": step, "state": state,
            "suspended_from": suspended_from, "result_sha256": result,
            "epoch": host.epoch["epoch"], "epoch_head": host.head, "mandate_id": host.epoch["mandate_id"],
            "operation_hash": op, "request_sha256": fingerprint, "recorded_at": control.utc_now().isoformat(),
            "evidence_sha256": req.get("evidence_sha256"), "acceptance": req.get("acceptance"),
            "previous": previous["receipt_sha256"] if previous else control.ZERO}
    if extension:
        body.update(extension)
    digest = stable_json_hash(body)
    db.execute("BEGIN IMMEDIATE")
    try:
        if extension:
            from .basic import admit_transition
            admit_transition(host, rows, req, extension)
        if action == "review":
            control._redact(control._spend, host, action, scope, req)
        host.authorize(action, scope, req["expected_head"])
        db.execute("INSERT INTO transitions VALUES (?,?,?,?,?)", (op, task, len(rows)+1, dumps(body), digest))
        db.execute("INSERT OR REPLACE INTO task_heads VALUES (?,?,?)", (task, len(rows)+1, digest))
        db.commit()
    except sqlite3.Error as exc:
        db.rollback()
        raise control.Denied("task_commit_uncertain_reconcile_by_operation") from exc
    return _expose({**body, "receipt_sha256": digest})
