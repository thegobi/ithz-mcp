"""Local, content-free measurements. Never persist arguments, paths or failure text."""
from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import os
import re
import time
from pathlib import Path
import uuid
from datetime import datetime, timezone
from typing import Any

_current = contextvars.ContextVar("ithz_operation", default=None)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def current() -> dict[str, Any] | None:
    return _current.get()


@contextlib.contextmanager
def operation(tool: str, transport: str = "library", request_id: str | int | None = None):
    existing = current()
    if existing is not None:
        yield existing
        return
    from . import VERSION, BUILD_ID
    agent = os.environ.get("ITHZ_AGENT_ID")
    client = json.dumps(request_id).encode() if request_id is not None else None
    info = {"schema": "ithz.operation.v1", "request_id": uuid.uuid4().hex,
            "rpc_id_hash": hashlib.sha256(client).hexdigest() if client else None,
            "agent_hash": hashlib.sha256(agent.encode()).hexdigest() if agent else None,
            "agent_source": "host_label" if agent else "unavailable",
            "usage": None,
            "tool": tool, "transport": transport, "start_utc": now(),
            "version": VERSION, "build": BUILD_ID, "phases_ms": {}, "attempt": 1}
    session = os.environ.get("ITHZ_SESSION_ID")
    if session:
        info["session_hash"] = hashlib.sha256(session.encode()).hexdigest()
    token = _current.set(info)
    start = time.perf_counter()
    try:
        yield info
    except Exception as exc:
        info.update(error_type=type(exc).__name__, status="error")
        raise
    finally:
        info.update(end_utc=now(), elapsed_ms=round((time.perf_counter()-start)*1000, 3))
        info.setdefault("status", "complete")
        info["retry_count"] = max(info["attempt"]-1, 0)
        _current.reset(token)
        export(info)


@contextlib.contextmanager
def phase(name: str):
    info = current()
    if info is None:
        yield
        return
    start = time.perf_counter()
    try:
        yield
    finally:
        durations = info["phases_ms"]
        durations[name] = round(durations.get(name, 0) + (time.perf_counter() - start)*1000, 3)


def measure(name: str):
    """Measure inclusive spans. Nested spans must not be added together."""
    return phase(name)

_FIELDS = frozenset((
    "schema request_id rpc_id_hash operation_id_hash agent_hash agent_source tool transport "
    "start_utc end_utc elapsed_ms version build attempt generation_before generation_after "
    "cache commit_id status error_type response_bytes usage source_ids source_ids_count "
    "stream_session_hash session_hash outcome retry_count initialization_id candidate_sources_count"
).split())


def receipt(info: dict[str, Any]) -> dict[str, Any]:
    """The embedded receipt ends before framing. Final wire accounting is exported separately."""
    public = {k: v for k, v in info.items() if k in _FIELDS}
    if not re.fullmatch(r"(ithz_|ccg_)[a-z0-9_]{1,90}", public.get("tool", "")):
        public["tool"] = "unrecognized"
    public["phases_ms"] = dict(info.get("phases_ms", {}))
    return public


def sources(ids):
    info = current()
    if info is not None:
        ids = sorted({v for v in ids if isinstance(v, str) and re.fullmatch(r"[a-z]{2,8}_[0-9]{6,12}", v)})
        info.update(source_ids=ids[:64], source_ids_count=len(ids))


def protect(*paths):
    info = current()
    if info is not None:
        info.setdefault("_protected", set()).update(Path(p).resolve() for p in paths)


def export(info):
    # Host-supplied, pre-created, outside data roots. One exclusive file per
    # request. Logging failure may not change the result of a confirmed write.
    folder = os.environ.get("ITHZ_METRICS_DIR")
    if not folder or not Path(folder).is_absolute():
        return
    try:
        base = Path(folder)
        if base.resolve(strict=True) != base or any(base.is_relative_to(p) for p in info.get("_protected", ())):
            return
        path = base / (info["request_id"] + ".json")
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write((json.dumps(receipt(info), sort_keys=True) + "\n").encode())
    except (OSError, ValueError, UnicodeError):
        return
