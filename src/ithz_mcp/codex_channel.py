"""Short-lived Codex app-server channel for BASIC metadata only.

Supply an operator-controlled executable, project and isolated config environment.
One client per call. No model turn, action approval, shell, or retry of a write.
"""
from __future__ import annotations

import json
from pathlib import Path
import queue
import subprocess
import threading
import time

from . import BUILD_ID, basic, history
from .hashing import stable_json_hash


class Unconfirmed(RuntimeError):
    """The operation may have committed. Inspect the ledger before acting."""


def one_call(executable, project, env, tool, arguments, timeout=25):
    """Call a trusted, preconfigured ithz_basic server via an ephemeral thread."""
    if tool not in ("status", "checkpoint", "transition") or not 1 <= timeout <= 90:
        raise ValueError("invalid_call")
    if not Path(executable).is_absolute() or not Path(env.get("CODEX_HOME", "")).is_absolute():
        raise ValueError("dedicated_profile_required")
    # Keep potentially blocking pipe writes, process creation and cleanup
    # outside the caller. A transport deadline is never proof of non-execution.
    result = queue.Queue(maxsize=1)
    cancelled = threading.Event()
    spawned = []
    end = time.monotonic() + timeout
    snapshot = history.loads(json.dumps(arguments, allow_nan=False))
    environment = dict(env)

    def invoke():
        try:
            result.put(_exchange(executable, project, environment, tool, snapshot, end, cancelled, spawned))
        except Exception as exc:
            result.put(exc)

    threading.Thread(target=invoke, daemon=True).start()
    try:
        answer = result.get(timeout=max(0, end-time.monotonic()))
    except queue.Empty:
        cancelled.set()
        def terminate():
            if spawned:
                try:
                    spawned[0].kill()
                except OSError:
                    pass
        threading.Thread(target=terminate, daemon=True).start()
        raise Unconfirmed("deadline") from None
    if isinstance(answer, Exception):
        raise Unconfirmed("unconfirmed_response") from answer
    return answer


def _exchange(executable, project, env, tool, arguments, end, cancelled, spawned):
    root = str(Path(project).resolve(strict=True))
    wire = queue.Queue(maxsize=32)
    with subprocess.Popen([str(executable), "app-server", "--listen", "stdio://"],
                          cwd=root, env=dict(env), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        spawned.append(child)
        if cancelled.is_set():
            child.kill()
            raise Unconfirmed("deadline")

        def drain():
            try:
                while True:
                    line = child.stdout.readline(2**20+1)
                    if not line or len(line) > 2**20 or not line.endswith(b"\n"):
                        break
                    if line.strip():
                        wire.put_nowait(json.loads(line.decode("utf8")))
            except (OSError, ValueError, RecursionError, queue.Full):
                pass
            finally:
                try:
                    wire.put_nowait(None)
                except queue.Full:
                    pass

        def send(i, method, params):
            body = dict(jsonrpc="2.0", method=method, params=params)
            if i is not None:
                body["id"] = i
            if cancelled.is_set() or time.monotonic() >= end:
                raise Unconfirmed("deadline")
            child.stdin.write((json.dumps(body, allow_nan=False)+"\n").encode())
            child.stdin.flush()
            if i is None:
                return
            while time.monotonic() < end:
                item = wire.get(timeout=max(0, end-time.monotonic()))
                if not isinstance(item, dict) or ("method" in item and "id" in item):
                    raise Unconfirmed("unexpected_host_request_or_eof")
                if item.get("id") == i:
                    if "error" in item:
                        raise Unconfirmed("host_error")
                    return item["result"]
            raise Unconfirmed("deadline")

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            send(1, "initialize", dict(clientInfo=dict(name="ithz_basic", version="1.0"),
                                       capabilities=dict(experimentalApi=True)))
            send(None, "initialized", {})
            thread = send(2, "thread/start", dict(ephemeral=True, cwd=root, sandbox="read-only"))
            tid = thread["thread"]["id"]
            name = "ithz_basic_" + tool
            for i in range(3, 13):
                rows = send(i, "mcpServerStatus/list", dict(threadId=tid))["data"]
                if any(r["name"] == "ithz_basic" and name in r.get("tools", {}) for r in rows):
                    break
                time.sleep(.15)
            else:
                raise Unconfirmed("server_unavailable")
            reply = send(15, "mcpServer/tool/call", dict(threadId=tid, server="ithz_basic",
                                                       tool=name, arguments=arguments))
            envlp = reply.get("structuredContent") or reply.get("structured_content")
            if envlp is None:
                envlp = history.loads(reply["content"][0]["text"])
            if (envlp.get("build") != BUILD_ID or type(envlp.get("ok")) is not bool
                    or not isinstance(envlp.get("data"), dict)
                    or bool(reply.get("isError", reply.get("is_error",False))) == envlp["ok"]):
                raise Unconfirmed("invalid_receipt")
            return envlp
        except (queue.Empty, OSError, LookupError, TypeError, ValueError, AttributeError) as exc:
            raise Unconfirmed("unconfirmed_response") from exc
        finally:
            try:
                child.stdin.close()
                child.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                child.kill()
                child.wait(timeout=3)
            reader.join(1)


def confirmed_transition(call, actor, request, context):
    """Call once. On uncertain transport read back one exact receipt, never redispatch."""
    req, ctx = history.strict_value(json.loads(json.dumps([request, context], allow_nan=False)))
    args = {"request": req}
    if req["action"] in {"create", "checkpoint", "block", "complete", "stop_checkpoint"}:
        args["context"] = ctx
    try:
        answer = call("transition", json.loads(json.dumps(args)))
    except Unconfirmed:
        answer = call("checkpoint", {"task_id": req["task_id"], "scope": req["scope"]})
        if not answer["ok"]:
            raise Unconfirmed("manual_reconciliation_required")
    else:
        if not answer["ok"]:
            return answer
    row = answer["data"]
    expected = stable_json_hash(dict(actor=actor, request=req, context=ctx, profile=basic.SCHEMA))
    if (row.get("request_sha256") != expected or row.get("epoch_head") != req["expected_head"]
            or row.get("revision") != req["expected_revision"] + 1
            or row.get("task_id") != req["task_id"] or row.get("scope") != req["scope"]
            or row.get("owner") != req["owner"] or row.get("context") != ctx):
        raise Unconfirmed("manual_reconciliation_required")
    return answer
