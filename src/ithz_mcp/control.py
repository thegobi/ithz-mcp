"""Admission at protected host boundaries. No signing or policy-writing MCP method.

The operator controls the profile, pin and signed epoch chain. The service alone
writes its state directory. A process with arbitrary access to either authority
is outside this cooperative boundary. Status never resumes work.
"""
from __future__ import annotations

import contextlib
import contextvars
import hashlib
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import history, policies, publication, witness
from .canonical_json import dumps
from .hashing import stable_json_hash
from .memory_integrity import timestamp_instant

PROFILE = "ithz.authority.v1"
EPOCH = "ithz.epoch.v1"
GRANT = "ithz.single-use-grant.v1"
PIN = "ithz.epoch-pin.v1"
ZERO = "0"*64
ACTIONS = frozenset({"archive", "workflow", "ccg", "sandbox", "checkpoint", "task", "review",
                     "local_check", "provider", "intake", "dispatch", "restart"})
SENSITIVE = frozenset({"review", "local_check", "provider", "intake", "dispatch", "restart"})
DRAIN = frozenset({"stop_checkpoint", "stop_ack", "cancel"})
_pinned = contextvars.ContextVar("ithz_bound_epoch", default=None)


class Denied(ValueError):
    """Bounded reason only. Never return operator paths, keys or grants."""


def utc_now():
    return datetime.now(timezone.utc)


def root_digest(project):
    return hashlib.sha256(os.path.normcase(str(Path(project).resolve())).encode("utf-8")).hexdigest()


def configured():
    return any(k in os.environ for k in ("ITHZ_AUTHORITY_FILE", "ITHZ_AUTHORITY_SHA256"))


def frozen():
    return "ITHZ_FROZEN" in os.environ  # presence is intentionally fail closed


def _directory(value, project):
    path = Path(value)
    if (not path.is_absolute() or path != path.resolve(strict=True) or not path.is_dir()
            or path.is_relative_to(project) or project.is_relative_to(path)):
        raise Denied("invalid_operator_directory")
    publication.require_local_volume(path)
    return path


def profile(project):
    """Use a separate pinned host profile per authenticated actor and project."""
    root = Path(project).resolve(strict=True)
    file = Path(os.environ["ITHZ_AUTHORITY_FILE"])
    doc = policies.read_file(file, exclude=[root], pin=os.environ["ITHZ_AUTHORITY_SHA256"])
    policies.require_fields(doc, {"schema", "project_id", "root_sha256", "actor", "authority_dir",
                                   "state_dir", "controller", "reviewer", "minimum_epoch", "minimum_head"},
                            {"trust_policy_sha256"})
    if doc["schema"] != PROFILE or doc["root_sha256"] != root_digest(root):
        raise Denied("authority_project_mismatch")
    policies.identifier(doc["project_id"])
    names, keys = {policies.identifier(doc["actor"]).casefold()}, set()
    for role in ("controller", "reviewer"):
        entry = doc[role]
        policies.require_fields(entry, {"principal", "public_key"})
        name = policies.identifier(entry["principal"]).casefold()
        raw = policies.canonical_key(entry["public_key"])
        if name in names or raw in keys:
            raise Denied("authority_roles_overlap")
        names.add(name)
        keys.add(raw)
    if type(doc["minimum_epoch"]) is not int or doc["minimum_epoch"] < 1:
        raise Denied("invalid_epoch_floor")
    policies.digest(doc["minimum_head"])
    if "trust_policy_sha256" in doc:
        policies.digest(doc["trust_policy_sha256"])
    policy = _directory(doc["authority_dir"], root)
    state = _directory(doc["state_dir"], root)
    if policy.is_relative_to(state) or state.is_relative_to(policy) or file.is_relative_to(state):
        raise Denied("authority_storage_overlap")
    return doc


def check_memory_roles(policy, projects):
    matches = [p for p in projects if Path(p).exists()]
    if not matches:
        raise Denied("memory_project_required")
    target = policies.read_file(os.environ["ITHZ_AUTHORITY_FILE"], pin=os.environ["ITHZ_AUTHORITY_SHA256"])
    roots = {Path(p).resolve() for p in matches}
    if len(roots) != 1 or target["root_sha256"] != root_digest(next(iter(roots))):
        raise Denied("memory_project_mismatch")
    doc = profile(next(iter(roots)))
    if (doc["actor"] != policy["proposer_principal"] or not doc.get("trust_policy_sha256") or
            doc["trust_policy_sha256"] != os.environ.get("ITHZ_MEMORY_TRUST_SHA256")):
        raise Denied("memory_proposer_or_pin_mismatch")
    for role in ("controller", "reviewer"):
        key = doc[role]
        if any(key["public_key"] == row["public_key"] or key["principal"].casefold() == row["principal"].casefold()
               for row in policy["keys"].values()):
            raise Denied("authority_roles_overlap")


def signing_bytes(body, role):
    """Version and role separated. Private signing material is never accepted."""
    if body.get("schema") not in (EPOCH, GRANT) or role not in ("controller", "reviewer"):
        raise Denied("invalid_signature_domain")
    return b"ithz:admission:v1\0" + role.encode("ascii") + b"\0" + dumps(history.strict_value(body)).encode("utf-8")


def _signed(doc, item, schema):
    policies.require_fields(item, {"body", "signatures"})
    body = item["body"]
    if body.get("schema") != schema or body.get("project_id") != doc["project_id"] or body.get("root_sha256") != doc["root_sha256"]:
        raise Denied("authority_subject_mismatch")
    roles = {"controller"} if schema == EPOCH and body.get("state") == "STOP" else {"controller", "reviewer"}
    policies.require_fields(item["signatures"], roles)
    for role in roles:
        witness.verify_ed25519(policies.canonical_key(doc[role]["public_key"]),
                               signing_bytes(body, role), item["signatures"][role])
    return body


def verify_chain(doc, chain, pin, now=None):
    """A signed STOP is durable until an explicit, fresh, dual-signed release."""
    now = now or utc_now()
    if not isinstance(chain, list) or not doc["minimum_epoch"] <= len(chain) <= 1024:
        raise Denied("authority_chain_length")
    parent, previous, issued, seen = ZERO, None, None, set()
    for pos, item in enumerate(chain, 1):
        row = _signed(doc, item, EPOCH)
        policies.require_fields(row, {"schema", "project_id", "root_sha256", "epoch", "previous",
                                      "state", "mandate_id", "issued_at", "expires_at", "permissions"})
        stamp = timestamp_instant(row["issued_at"])
        mid = policies.identifier(row["mandate_id"])
        if (type(row["epoch"]) is not int or row["epoch"] != pos or row["previous"] != parent
                or mid.casefold() in seen or stamp > now or (issued and issued > stamp)):
            raise Denied("invalid_epoch_sequence")
        seen.add(mid.casefold())
        if row["state"] not in ("ACTIVE", "STOP") or (pos == 1 and row["state"] != "STOP"):
            raise Denied("invalid_epoch_state")
        allowed = row["permissions"]
        if not isinstance(allowed, list) or len(allowed) > 512 or (row["state"] == "ACTIVE" and not allowed):
            raise Denied("invalid_epoch_subjects")
        names = {doc[k]["principal"].casefold() for k in ("controller", "reviewer")}
        for entry in allowed:
            policies.require_fields(entry, {"actor", "actions", "scopes"})
            actor = policies.identifier(entry["actor"]).casefold()
            if actor in names:
                raise Denied("authority_roles_overlap")
            names.add(actor)
            policies.strings(entry["actions"], ACTIONS if row["state"] == "ACTIVE" else DRAIN)
            for scope in policies.strings(entry["scopes"]):
                policies.identifier(scope)
        if row["state"] == "STOP":
            if row["expires_at"] is not None:
                raise Denied("stop_may_not_expire")
        elif timestamp_instant(row["expires_at"]) <= stamp:
            raise Denied("invalid_mandate_validity")
        parent, previous, issued = stable_json_hash(item), row, stamp
        if pos == doc["minimum_epoch"] and parent != doc["minimum_head"]:
            raise Denied("authority_floor_mismatch")
    expected = {"schema": PIN, "project_id": doc["project_id"], "epoch": len(chain), "head": parent}
    if not isinstance(pin, dict) or type(pin.get("epoch")) is not int or pin != expected:
        raise Denied("authority_head_mismatch")
    return previous, parent


def read_epoch(doc):
    folder = Path(doc["authority_dir"])
    chain = policies.read_file(folder / "epochs.json", limit=8 << 20)
    pin = policies.read_file(folder / "pin.json")
    return (*verify_chain(doc, chain, pin), chain)


@dataclass
class Session:
    profile: dict
    epoch: dict
    head: str
    db: sqlite3.Connection | None = None
    project: Path | None = None
    anchored: bool = False

    @property
    def actor(self):
        return self.profile["actor"]

    @property
    def active(self):
        return self.epoch["state"] == "ACTIVE" and utc_now() < timestamp_instant(self.epoch["expires_at"])

    def authorize(self, action, scope, expected=None):
        if frozen():
            raise Denied("host_frozen")
        if self.project is None or _redact(profile, self.project) != self.profile:
            raise Denied("authority_profile_changed")
        # A cooperating publisher shares the admission lock. Also reject
        # changes visible between capture and the last use of a session.
        _, current, _ = _redact(read_epoch, self.profile)
        if current != self.head:
            raise Denied("stale_mandate")
        if expected is not None and expected != self.head:
            raise Denied("stale_mandate")
        if action in DRAIN:
            if self.epoch["state"] != "STOP":
                raise Denied("stop_epoch_required")
        elif not self.active:
            raise Denied("stopped_or_expired")
        if not any(row["actor"] == self.actor and action in row["actions"] and scope in row["scopes"]
                   for row in self.epoch["permissions"]):
            raise Denied("action_or_scope_denied")


def challenge(session, action, scope, subject):
    if action not in SENSITIVE or not isinstance(subject, dict) or not subject:
        raise Denied("exact_grant_subject_required")
    return {"schema": GRANT, "project_id": session.profile["project_id"],
            "root_sha256": session.profile["root_sha256"], "epoch_head": session.head,
            "actor": session.actor, "action": action, "scope": scope,
            "request_sha256": stable_json_hash(history.strict_value(subject))}


_managed_grants = contextvars.ContextVar("managed_grants", default=False)


def _grant(session, required):
    filename = stable_json_hash(required) + ".json"
    path = Path(session.profile["authority_dir"]) / "grants" / filename
    if _managed_grants.get():
        from .managed import _operator_path
        _operator_path(path)
    return policies.read_file(path)


def _spend(session, action, scope, subject):
    required = challenge(session, action, scope, subject)
    grant = _signed(session.profile, _grant(session, required), GRANT)
    policies.require_fields(grant, set(required) | {"nonce", "issued_at", "expires_at"})
    if any(grant[k] != v for k, v in required.items()):
        raise Denied("grant_subject_mismatch")
    start, end = map(timestamp_instant, (grant["issued_at"], grant["expires_at"]))
    if not timestamp_instant(session.epoch["issued_at"]) <= start <= utc_now() < end <= timestamp_instant(session.epoch["expires_at"]):
        raise Denied("grant_not_current")
    try:
        # A committed reservation survives a crash or negative/unknown outcome.
        # Neither the nonce nor identical work can start twice in the same epoch.
        session.db.execute("INSERT INTO spends VALUES (?,?,?)", (
            policies.identifier(grant["nonce"]), stable_json_hash(required), stable_json_hash(grant)))
    except sqlite3.IntegrityError as exc:
        raise Denied("grant_already_spent") from exc


def _identity(doc):
    return stable_json_hash({k: doc[k] for k in ("project_id", "root_sha256", "authority_dir",
                                                  "state_dir", "reviewer", "controller")})


def _db_path(doc):
    path = Path(doc["state_dir"]) / "admission.sqlite"
    for extra in ("", "-journal", "-wal", "-shm"):
        entry = path.with_name(path.name + extra)
        if os.path.lexists(entry):
            publication.regular_file(entry)
    return path


def initialize_state(project):
    """Operator-only, explicit bootstrap in an empty service directory at STOP."""
    doc = profile(project)
    path = _db_path(doc)
    with publication.writer(path, 5):
        row, head, _ = read_epoch(doc)
        if row["state"] != "STOP" or row["epoch"] != 1 or path.exists():
            raise Denied("initial_stop_and_empty_state_required")
        with path.open("xb"):
            pass
        path.chmod(0o600)
        with contextlib.closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE anchor (id INTEGER PRIMARY KEY CHECK(id=1), project TEXT, epoch INTEGER, head TEXT)")
            db.execute("INSERT INTO anchor VALUES(1,?,?,?)", (_identity(doc), 1, head))
            db.execute("CREATE TABLE spends (nonce TEXT PRIMARY KEY, binding TEXT UNIQUE, digest TEXT)")
            db.execute("CREATE TABLE transitions (op TEXT PRIMARY KEY, task TEXT, rev INTEGER, body TEXT, digest TEXT UNIQUE,"
                       " UNIQUE(task, rev))")
            db.execute("CREATE TABLE task_heads (task TEXT PRIMARY KEY, rev INTEGER, digest TEXT)")
            db.execute("PRAGMA user_version=1")


def _check_anchor(db, doc, chain):
    row = db.execute("SELECT project,epoch,head FROM anchor WHERE id=1").fetchone()
    if (not row or row[0] != _identity(doc) or type(row[1]) is not int or not 1 <= row[1] <= len(chain)
            or row[2] != stable_json_hash(chain[row[1] - 1]) or db.execute("PRAGMA user_version").fetchone()[0] != 1):
        raise Denied("control_state_rollback_or_mismatch")
    return row[1]


def _begin(stack, project, readonly=False):
    doc = profile(project)
    path = _db_path(doc)
    publication.regular_file(path)
    if not readonly:
        stack.enter_context(publication.writer(path, 5))
    mode = "ro" if readonly else "rw"
    db = stack.enter_context(contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True,
                                                                 timeout=3, isolation_level=None)))
    db.execute("PRAGMA trusted_schema=OFF")
    if not readonly:
        db.execute("PRAGMA synchronous=FULL")
    row, head, chain = read_epoch(doc)
    last = _check_anchor(db, doc, chain)
    if not readonly and row["epoch"] != last:
        db.execute("UPDATE anchor SET epoch=?,head=? WHERE id=1", (row["epoch"], head))
    return Session(doc, row, head, db, Path(project), not readonly or last == row["epoch"])


def _redact(fn, *args):
    try:
        return fn(*args)
    except Denied:
        raise
    except (OSError, sqlite3.Error, TypeError, KeyError, AttributeError, IndexError, ValueError,
            RuntimeError, OverflowError, StopIteration) as exc:
        raise Denied("authority_invalid_or_unavailable") from exc


@contextlib.contextmanager
def locked(project, *, readonly=False):
    with contextlib.ExitStack() as stack:
        yield _redact(_begin, stack, project, readonly)


def status(project):
    result = {"schema": "ithz.authority-status.v1", "protected": configured(), "frozen": frozen(),
              "anchored": False, "global_stop_enforced": False, "custody_verified": False, "action_authorized": False}
    if not configured():
        return {**result, "state": "FROZEN" if frozen() else "UNCONFIGURED"}
    try:
        with locked(project, readonly=True) as session:
            state = session.epoch["state"]
            return {**result, "epoch": session.epoch["epoch"], "head": session.head, "anchored": session.anchored,
                    "state": ("FROZEN" if frozen() else "EXPIRED" if state == "ACTIVE" and not session.active else state),
                    "expires_at": session.epoch["expires_at"]}
    except Denied:
        return {**result, "state": "UNAVAILABLE"}


@contextlib.contextmanager
def admit(project, action, scope="project", *, expected=None, subject=None, required=False):
    """Hold only through irreversible admission. Long-running work must release first."""
    if frozen():
        raise Denied("host_frozen")
    expected = expected if expected is not None else _pinned.get()
    if action not in ACTIONS | DRAIN:
        raise Denied("unknown_action")
    if not configured():
        if required or action in SENSITIVE | DRAIN or expected not in (None, "standalone"):
            raise Denied("signed_host_authority_required")
        yield None
        return
    with locked(project) as session:
        session.authorize(action, scope, expected)
        if action in SENSITIVE:
            _redact(_spend, session, action, scope, subject)
            session.authorize(action, scope, expected)
        yield session


def capture(project, action="archive", *, expected=None):
    if action in SENSITIVE:
        raise Denied("exact_grant_subject_required")
    with admit(project, action, expected=expected) as session:
        return session.head if session else "standalone"


@contextlib.contextmanager
def bound(project, action, *, expected=None):
    prior = _pinned.get()
    if prior and expected and prior != expected:
        raise Denied("stale_mandate")
    epoch = capture(project, action, expected=expected or prior)
    token = _pinned.set(epoch)
    try:
        yield epoch
    finally:
        _pinned.reset(token)


def protect(action):
    """Bind all nested admissions to the epoch at ingress."""
    import functools

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(project, *args, **kwargs):
            with bound(project, action):
                return fn(project, *args, **kwargs)
        return wrapper
    return decorator



def child_environment():
    """Never forward the parent service's authorities or provider credentials."""
    allow = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE",
             "TMP", "TEMP", "TMPDIR", "LANG", "LC_ALL", "TZ"}
    env = {k: v for k, v in os.environ.items() if k.upper() in allow}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1", ITHZ_FROZEN="1", GIT_TERMINAL_PROMPT="0")
    return env



def court_action(fn):
    import functools

    @functools.wraps(fn)
    def protected(self, *args, **kwargs):
        if self.read_only:
            raise Denied("court_read_only")
        with bound(self.project, "ccg"):
            return fn(self, *args, **kwargs)
    return protected

