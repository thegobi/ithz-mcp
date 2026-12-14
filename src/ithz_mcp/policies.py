"""Small, strict primitives for operator-supplied policy, never MCP arguments."""
from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

from . import history
from .publication import regular_file

SHA = re.compile("[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_@.:\-+/]{0,159}")


def identifier(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError("invalid_policy_identifier")
    return value


def digest(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("invalid_policy_digest")
    return value


def strings(value, allowed=None):
    if not isinstance(value, list) or not value or len(value) > 1024:
        raise ValueError("explicit_policy_list_required")
    if any(not isinstance(x, str) or not x.isprintable() or not x or x.strip() != x or len(x) > 256 for x in value):
        raise ValueError("invalid_policy_list")
    if len(set(value)) != len(value) or (allowed is not None and not set(value) <= set(allowed)):
        raise ValueError("ambiguous_policy_list")
    return value


def canonical_key(value):
    if not isinstance(value, str) or len(value) != 44:
        raise ValueError("invalid_operator_key")
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 32 or base64.b64encode(raw).decode() != value:
        raise ValueError("invalid_operator_key")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y <= 1 or y >= (1 << 255) - 20:
        raise ValueError("invalid_operator_key")
    return raw.hex()


def read_file(path, *, exclude=(), pin=None, limit=1 << 20):
    """The host ACL is the boundary. Reject redirects, ambiguous JSON and drift."""
    path = Path(path)
    if not path.is_absolute() or path.absolute() != path.resolve(strict=True):
        raise ValueError("absolute_operator_path_required")
    if any(path.is_relative_to(Path(p).resolve()) for p in exclude):
        raise ValueError("operator_file_inside_project")
    if regular_file(path).st_size > limit:
        raise ValueError("operator_file_too_large")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or (pin is not None and digest(pin) != hashlib.sha256(raw).hexdigest()):
        raise ValueError("operator_file_pin_mismatch")
    return history.loads(raw)


def require_fields(obj, required, optional=()):
    if not isinstance(obj, dict) or set(obj) - set(required) - set(optional) or set(required) - set(obj):
        raise ValueError("invalid_policy_fields")
