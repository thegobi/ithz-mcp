"""Offline operator utilities. No signing keys, MCP tools or process launch.

Run under separately managed publisher and state service identities. The only
shared writable object is the permanent admission lock. See the operator guide.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from . import control, history, policies, publication
from .canonical_json import dumps
from .hashing import stable_json_hash


def _replace(path, raw):
    fd, filename = tempfile.mkstemp(prefix=".epoch-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name == "posix":
                os.fchmod(fd, 0o640)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(filename, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(filename).unlink(missing_ok=True)


def publish_signed_epoch(project, signed, *, previous, expected):
    """Publisher side. Compare and extend, or complete the same interrupted pair."""
    doc = control.profile(project)
    folder = Path(doc["authority_dir"])
    signed = history.strict_value(signed)
    previous = policies.digest(previous)
    expected = policies.digest(expected)
    if stable_json_hash(signed) != expected or signed["body"]["previous"] != previous:
        raise control.Denied("operator_identity_mismatch")
    target = Path(doc["state_dir"]) / "admission.sqlite"
    publication.regular_file(target.with_name(target.name + ".writer"))
    with publication.writer(target, 5):
        if control.profile(project) != doc:
            raise control.Denied("authority_profile_changed")
        chain = policies.read_file(folder / "epochs.json", limit=8 << 20)
        pin = policies.read_file(folder / "pin.json")
        if not isinstance(chain, list) or not chain:
            raise control.Denied("invalid_epoch_base")
        already = stable_json_hash(chain[-1]) == expected
        if already and pin.get("head") == expected:
            control.verify_chain(doc, chain, pin)
        else:
            base = chain[:-1] if already else chain
            if control.verify_chain(doc, base, pin)[1] != previous:
                raise control.Denied("operator_epoch_conflict")
            chain = [*base, signed]
            pin = {"schema": control.PIN, "project_id": doc["project_id"], "epoch": len(chain), "head": expected}
            control.verify_chain(doc, chain, pin)
            raw = dumps(chain).encode()
            if len(raw) > 8 << 20:
                raise control.Denied("operator_chain_too_large")
            if not already:
                _replace(folder / "epochs.json", raw)
            # Mismatched documents are never accepted, including after a crash.
            _replace(folder / "pin.json", dumps(pin).encode())
        row, head, _ = control.read_epoch(doc)
        if head != expected:
            raise control.Denied("operator_epoch_conflict")
        return {"epoch": row["epoch"], "head": head, "state": row["state"],
                "service_confirmation_required": True}


def confirm_epoch(project, *, expected, state):
    """State service side only. Advance the durable floor before acknowledging."""
    policies.digest(expected)
    with control.locked(project) as session:
        if session.head != expected or state != session.epoch["state"]:
            raise control.Denied("unconfirmed_epoch")
        if state == "ACTIVE" and (not session.active or control.frozen()):
            raise control.Denied("active_epoch_unavailable")
        row, head, chain = control.read_epoch(session.profile)
        if (head != expected or session.profile != control.profile(project)
                or control._check_anchor(session.db, session.profile, chain) != row["epoch"]):
            raise control.Denied("control_floor_not_confirmed")
        return {"epoch": row["epoch"], "head": head, "state": state, "anchored": True,
                "global_stop_enforced": False, "custody_verified": False}
