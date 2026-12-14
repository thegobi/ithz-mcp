"""Synthetic signing for tests ONLY. No deployment, custody or actor separation claim."""
import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from ithz_mcp import control
from ithz_mcp.hashing import stable_json_hash
from ithz_mcp.publication import writer

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


def write_json(path, obj):
    data = json.dumps(obj, sort_keys=True).encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class Host:
    def __init__(self, base, project, *, start=True):
        self.base = Path(base).resolve()
        self.root = Path(project).resolve()
        self.state = self.base / "state"
        self.signed = self.base / "signed"
        self.state.mkdir(parents=True)
        (self.signed / "grants").mkdir(parents=True)
        self.keys = {role: Ed25519PrivateKey.generate() for role in ("controller", "reviewer")}
        self.ident = {"project_id": "example", "root_sha256": control.root_digest(project)}
        self.chain = []
        self.advance("STOP")
        self.doc = {"schema": control.PROFILE, **self.ident, "authority_dir": str(self.signed),
                    "state_dir": str(self.state), "minimum_epoch": 1, "minimum_head": self.head}
        for role, k in self.keys.items():
            raw = k.public_key().public_bytes_raw()
            self.doc[role] = {"principal": "external-" + role, "public_key": base64.b64encode(raw).decode()}
        with self.actor("worker"):
            control.initialize_state(self.root)
        if start:
            self.advance("ACTIVE")

    @property
    def head(self):
        return stable_json_hash(self.chain[-1])

    def environment(self, actor):
        file = self.base / (actor + ".json")
        pin = write_json(file, {**self.doc, "actor": actor})
        return {"ITHZ_AUTHORITY_FILE": str(file), "ITHZ_AUTHORITY_SHA256": pin}

    def actor(self, actor):
        return patch.dict(os.environ, self.environment(actor))

    def signed_item(self, body):
        roles = ["controller"] if body.get("state") == "STOP" else ["controller", "reviewer"]
        return {"body": body, "signatures": {r: base64.b64encode(self.keys[r].sign(
            control.signing_bytes(body, r))).decode() for r in roles}}

    def advance(self, state, *, actions=None, expires=None, mandate=None):
        n = len(self.chain) + 1
        now = datetime.now(timezone.utc)
        perms = [{"actor": name, "scopes": ["project", "work"],
                  "actions": sorted(actions if actions is not None else
                                    control.ACTIONS if state == "ACTIVE" else control.DRAIN)}
                 for name in ("worker", "assigner", "verifier")]
        item = self.signed_item({"schema": control.EPOCH, **self.ident, "epoch": n,
            "mandate_id": mandate or f"mandate-{n}", "state": state,
            "previous": self.head if self.chain else control.ZERO, "issued_at": (now - timedelta(minutes=5)).isoformat(),
            "expires_at": (expires or (now + timedelta(hours=1)).isoformat()) if state == "ACTIVE" else None,
            "permissions": perms})
        with writer(self.state / "admission.sqlite", 5):
            self.chain.append(item)
            self.flush()
        return item

    def flush(self):
        write_json(self.signed / "epochs.json", self.chain)
        write_json(self.signed / "pin.json", {"project_id": "example", "schema": control.PIN,
                                             "epoch": len(self.chain), "head": self.head})

    def grant(self, required, **updates):
        body = {**required, "nonce": "single-" + stable_json_hash(required),
                "issued_at": (datetime.now(timezone.utc)-timedelta(seconds=30)).isoformat(),
                "expires_at": (datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat(), **updates}
        item = self.signed_item(body)
        path = self.signed / "grants" / (stable_json_hash(required) + ".json")
        write_json(path, item)
        return path

    def issue(self, action, subject, scope="project", **updates):
        with control.locked(self.root, readonly=True) as host:
            required = control.challenge(host, action, scope, subject)
        return self.grant(required, **updates)


def permit_existing_workflow_tests(case):
    """Supply the new external prerequisite. All original assertions still execute."""
    host = Host(Path(case.temp.name) / "external-test-host", case.root)
    case.test_host = host
    actor = host.actor("worker")
    actor.start()
    case.addCleanup(actor.stop)
    original = control._grant

    def provide(session, request):
        if request["action"] != "local_check" or session.profile["root_sha256"] != host.ident["root_sha256"]:
            raise AssertionError("unexpected external action")
        host.grant(request)
        return original(session, request)

    policy = patch.object(control, "_grant", side_effect=provide)
    policy.start()
    case.addCleanup(policy.stop)
