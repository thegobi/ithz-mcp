"""Shared UTF-8 framing and JSON-RPC admission for the memory and court servers."""
from __future__ import annotations

import io
import json
import re
from collections.abc import Iterator
from typing import Any

from . import history

# Bounded including LF. Streaming large inputs uses the local content-addressed inbox.
MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_LIST_BYTES = 2 * 1024 * 1024
VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any | None = None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


def failure(req_id, code, message, data=None):
    error = {"code": code, "message": message}
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def frames(stdin: Any) -> Iterator[bytes | str | None]:
    raw = getattr(stdin, "buffer", stdin)
    if not hasattr(raw, "readline"):  # in-process string iterators
        yield from raw
        return
    while True:
        line = raw.readline(MAX_FRAME_BYTES + 1)
        if not line:
            return
        lf = b"\n" if isinstance(line, bytes) else "\n"
        if len(line) > MAX_FRAME_BYTES or (isinstance(line, bytes) and not line.endswith(lf)):
            # One response per bad frame. Never dispatch a partial final write.
            while line and not line.endswith(lf):
                line = raw.readline(65536)
            yield None
        else:
            yield line


def parse(line: bytes | str | None):
    try:
        if isinstance(line, bytes):
            line = line.decode("utf-8", "strict")
        if not isinstance(line, str) or len(line.encode("utf-8")) > MAX_FRAME_BYTES:
            raise ValueError()
        return history.loads(line)
    except (ValueError, RecursionError, OverflowError) as exc:
        raise RpcError(-32700, "parse_error") from exc


def encoded(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("utf-8", "strict")


def write(stdout: Any, value) -> None:
    data = encoded(value) + b"\n"
    target = getattr(stdout, "buffer", stdout)
    if target is stdout and not isinstance(target, (io.BufferedIOBase, io.RawIOBase)):
        target.write(data.decode("utf-8"))
    else:
        target.write(data)
    target.flush()


def valid_id(value) -> bool:
    return ((type(value) is int and -(2**53-1) <= value <= 2**53-1) or
            (isinstance(value, str) and len(value) <= 256 and len(encoded(value)) <= 1024))


def check(req) -> bool:
    """False means a notification. Notifications never execute tools."""
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
        raise RpcError(-32600, "invalid_request")
    try:
        history.strict_value(req)
    except (ValueError, RecursionError) as exc:
        raise RpcError(-32600, "invalid_request") from exc
    if not isinstance(req.get("method"), str) or not 1 <= len(req["method"]) <= 192:
        raise RpcError(-32600, "invalid_method")
    if "id" not in req:
        return False
    if not valid_id(req["id"]) or set(req) - {"id", "jsonrpc", "method", "params"}:
        raise RpcError(-32600, "invalid_request")
    if not isinstance(req.get("params", {}), dict):
        raise RpcError(-32602, "invalid_params")
    return True


def negotiate(params):
    version = params.get("protocolVersion", "2024-11-05")
    return version if version in VERSIONS else VERSIONS[0]


def validate(schema: dict, value) -> None:
    """Supported JSON Schema subset. Keep in sync with all generated tool schemas."""
    def invalid():
        raise RpcError(-32602, "invalid_params")

    kind = schema.get("type")
    types = {"object": (dict,), "array": (list,), "number": (int, float),
             "integer": (int,), "string": (str,), "boolean": (bool,), "null": (type(None),)}
    if kind is not None and type(value) not in types[kind]:
        invalid()
    if "enum" in schema and value not in schema["enum"]:
        invalid()
    if isinstance(value, dict):
        if not set(schema.get("required", ())).issubset(value):
            invalid()
        properties = schema.get("properties", {})
        for key, child in value.items():
            rule = properties.get(key, schema.get("additionalProperties", True))
            if rule is False:
                invalid()
            if isinstance(rule, dict):
                validate(rule, child)
    elif isinstance(value, list):
        if len(value) > schema.get("maxItems", 8192):
            invalid()
        for item in value:
            validate(schema.get("items", {}), item)
    elif isinstance(value, str):
        if len(value) > schema.get("maxLength", MAX_FRAME_BYTES) or len(value) < schema.get("minLength", 0):
            invalid()
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            invalid()
    elif type(value) in (float, int):
        if value > schema.get("maximum", value) or value < schema.get("minimum", value):
            invalid()


def checked_args(schemas: list[dict], method: str, params: dict) -> dict:
    item = next((row for row in schemas if row["name"] == method), None)
    if item is None:
        raise RpcError(-32601, "unknown_method")
    try:
        history.strict_value(params)
    except (ValueError, RecursionError) as exc:
        raise RpcError(-32602, "invalid_params") from exc
    validate(item["inputSchema"], params)
    return dict(params)


def handle(req, handler, *args):
    req_id = req.get("id") if isinstance(req, dict) else None
    try:
        return handler(req, *args)
    except RpcError as exc:
        # Never echo exception strings or arbitrary request fields.
        safe = {k: v for k, v in (exc.data or {}).items() if k in {"missing", "reason", "next"}
                and isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9_ .-]{1,160}", v)} if isinstance(exc.data, dict) else {}
        return failure(req_id if valid_id(req_id) else None, exc.code, exc.message, safe)
    except Exception:
        return failure(req_id if valid_id(req_id) else None, -32603, "internal_error")


def handle_line(line, handler, *args):
    try:
        return handle(parse(line), handler, *args)
    except RpcError as exc:
        return failure(None, exc.code, exc.message)
