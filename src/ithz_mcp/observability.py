"""Local, content-free measurements. Never persist arguments, paths or failure text."""
from __future__ import annotations

import contextlib
import contextvars
import time
import uuid
from datetime import datetime, timezone
from typing import Any

_current = contextvars.ContextVar("ithz_operation", default=None)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def current() -> dict[str, Any] | None:
    return _current.get()


@contextlib.contextmanager
def operation(tool: str, transport: str = "library", request_id: str | None = None):
    existing = current()
    if existing is not None:
        yield existing
        return
    from . import VERSION, BUILD_ID
    info = {"schema": "ithz.operation.v1", "request_id": request_id or uuid.uuid4().hex,
            "tool": tool, "transport": transport, "start_utc": now(),
            "version": VERSION, "build": BUILD_ID, "phases_ms": {}, "attempt": 1}
    token = _current.set(info)
    start = time.perf_counter()
    try:
        yield info
    except Exception as exc:
        info.update(error_type=type(exc).__name__, status="error")
        raise
    finally:
        info.update(end_utc=now(), elapsed_ms=round((time.perf_counter()-start)*1000, 3))
        _current.reset(token)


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
