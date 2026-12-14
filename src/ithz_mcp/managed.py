"""Host-only final admission for bounded, synchronous local work.

The operator owns the launcher, verified runtime, environment and fixed action
table. There is no shell, process launcher or route for changing policy over MCP.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys

from . import basic, control as c, policies
from .hashing import stable_json_hash


def _operator_path(path, directory=False):
    """Require Linux root ownership through the whole chain. Reject ACL write masks."""
    basic.require(path.is_absolute() and path.resolve(strict=True) == path, "custody_path")
    for p in (path, *path.parents):
        st = p.lstat()
        expected = stat.S_ISDIR(st.st_mode) if directory or p != path else (
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
        basic.require(expected and st.st_uid == 0 and not st.st_mode & 0o022
                      and not os.access(p, os.W_OK, effective_ids=True), "operator_custody_required")


def custody(project):
    """Check observable OS prerequisites. This is not a signer independence attestation."""
    basic.require(sys.platform == "linux" and os.getuid() == os.geteuid() != 0
                  and os.getgid() == os.getegid() != 0 and 0 not in os.getgroups(),
                  "dedicated_linux_service_required")
    status = dict(v.split(":", 1) for v in Path("/proc/self/status").read_text().splitlines() if ":" in v)
    basic.require(all(int(status[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapAmb", "CapInh"))
                  and int(status["NoNewPrivs"]) == 1 and len(set(status["Uid"].split())) == 1,
                  "unprivileged_service_required")
    profile = Path(os.environ["ITHZ_AUTHORITY_FILE"])
    _operator_path(profile)
    doc = c.profile(project)
    a = Path(doc["authority_dir"])
    for f in (a/"epochs.json", a/"pin.json"):
        _operator_path(f)
    _operator_path(a/"grants", True)
    state = Path(doc["state_dir"])
    _operator_path(state.parent, True)
    st = state.lstat()
    basic.require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
                  "private_service_state_required")
    return doc


def admit_local(project, ticket, payload, handlers):
    """Call at actual consumption, including after a timer, crash or handoff.

    handlers is a trusted host table. Its callbacks must complete a short local
    action before returning. Remote actions and future jobs need separate admission.
    """
    basic.require(type(payload) is bytes and len(payload) <= 1024*1024,
                  "bounded_payload_required")
    ticket = dict(ticket)
    basic.require(hashlib.sha256(payload).hexdigest() == ticket.get("payload_sha256"),
                  "payload_mismatch")
    route = policies.identifier(ticket.get("route"))
    basic.require(route in basic.ROUTES and route in handlers, "unmanaged_route")
    perform = handlers[route]
    doc = c._redact(custody, project)
    action = "restart" if route in {"restart", "timer", "continue"} else "dispatch"

    def guard(host):
        basic.require(host.profile == doc, "authority_profile_changed")
        required = c.challenge(host, action, ticket["scope"], {"local_completion_v1": ticket})
        grant = Path(doc["authority_dir"])/"grants"/(stable_json_hash(required)+".json")
        c._redact(_operator_path, grant)

    def commit(request):
        return perform(request, payload)

    return basic._dispatch_once(project, ticket, commit, guard)
