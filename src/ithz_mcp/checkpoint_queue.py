"""Process-local launch, durable receipts. No scheduler or autonomous retry."""
from __future__ import annotations
import os
import re
import sys
import subprocess
import tempfile
import threading
from pathlib import Path
from . import control, history, publication, observability
from .canonical_json import dumps
from .hashing import stable_json_hash

_LIMIT = 1024 * 1024
_SLOTS = threading.BoundedSemaphore(4)


def _reap(process):
    try:
        process.wait()
    finally:
        _SLOTS.release()

_FIELDS = set(("project task summary decisions gates risks next_steps changed_files commands docs_impact "
               "memory_impact prompt_mode create_snapshot snapshot_mode memory_zone memory_zone_path "
               "include_git operation_id expected_archive_sha256").split())


def directory(create=False):
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "state")
    folder = base / "ITHZ" / "mcp-jobs-v2"
    if not base.is_absolute() or folder.resolve() != folder:
        raise ValueError("invalid_job_root")
    if create:
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and folder.exists():
        if folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
            raise ValueError("job_root_not_private")
    return folder


def _paths(job_id, create=False):
    if not re.fullmatch("[0-9a-f]{64}", job_id):
        raise ValueError("invalid_job_id")
    root = directory(create)
    return root / (job_id + ".json"), root / (job_id + ".log.json")


def _atomic(path, item):
    raw = dumps(item).encode()
    if len(raw) > _LIMIT:
        raise ValueError("job_too_large")
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".job-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        if os.name == "posix":
            fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        Path(name).unlink(missing_ok=True)


def _read(path):
    if publication.regular_file(path).st_size > _LIMIT:
        raise ValueError("job_too_large")
    return history.loads(path.read_bytes())


def identity(project, operation_id):
    return stable_json_hash([control.root_digest(project), history.digest_id(operation_id)])


def status(project, job_id):
    _, path = _paths(job_id)
    if not path.exists():
        return {"job_id": job_id, "status": "missing", "finalized": False, "complete": False}
    item = _read(path)
    if item["job_id"] != job_id or item["project_hash"] != control.root_digest(project):
        raise ValueError("checkpoint_job_unavailable")
    body = {k: item[k] for k in ("job_id", "state_time", "request_hash", "status", "operation_id")}
    return {**body, "finalized": item["status"] == "completed", "complete": item["status"] == "completed",
            "result": item.get("result"), "failure": item.get("failure")}


def _env():
    allow = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA",
             "LOCALAPPDATA", "TMP", "TEMP", "TMPDIR", "LANG", "LC_ALL", "GIT_CONFIG_GLOBAL",
             "GIT_CONFIG_NOSYSTEM", "ITHZ_AUTHORITY_FILE", "ITHZ_AUTHORITY_SHA256", "ITHZ_MCP_PROJECTS",
             "ITHZ_FROZEN", "ITHZ_NATIVE_EXE", "ITHZ_AGENT_ID", "ITHZ_SESSION_ID", "ITHZ_METRICS_DIR",
             "ITHZ_MEMORY_TRUST_POLICY", "ITHZ_MEMORY_TRUST_SHA256", "ITHZ_SNAPSHOT_AUTO_MAX_ARCHIVE_BYTES"}
    return {**{k: v for k, v in os.environ.items() if k in allow}, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}


def worker(input_path, expected=None):
    from .task_checkpoint import archive_finalize_task_from_payload, _compact_checkpoint_result
    path, log = _paths(input_path.stem)
    if path != input_path or input_path.resolve() != path or not expected:
        raise ValueError("unbound_checkpoint_request")
    with publication.writer(log, 30):
        state = _read(log)
        if state["status"] == "completed":
            return state["result"]
        try:
            job = _read(path)
            if (stable_json_hash(job) != expected or state["request_hash"] != expected
                    or state["status"] != "queued" or set(job["payload"]) - _FIELDS):
                raise ValueError("checkpoint_job_mismatch")
            payload = job["payload"]
            project = Path(payload["project"])
            if identity(project, payload["operation_id"]) != path.stem:
                raise ValueError("checkpoint_job_identity")
            _atomic(log, {**state, "status": "running", "state_time": observability.now()})
            with control.bound(project, "checkpoint", expected=job["head"]), observability.operation(
                    "ithz_archive_finalize_task", "checkpoint_worker"):
                result = _compact_checkpoint_result(archive_finalize_task_from_payload(payload))
            _atomic(log, {**state, "status": "completed", "state_time": observability.now(), "result": result})
            return result
        except Exception as exc:
            _atomic(log, {**state, "status": "failed", "state_time": observability.now(),
                          "failure": type(exc).__name__})
            raise
        finally:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

def enqueue(payload, reason, signal):
    from .task_checkpoint import _safe_text
    from .native_archive_store import resolve_memory_zone
    payload = dict(history.strict_value(payload))
    if set(payload) - _FIELDS:
        raise ValueError("unsupported_queue_fields")
    for key in ("task", "summary", "decisions", "gates", "risks", "next_steps", "commands", "changed_files"):
        values = payload.get(key, [])
        for text in values if isinstance(values, list) else [values]:
            clean = _safe_text(text)
            if clean["blocked_after_redaction"] or clean["text"] != text:
                raise ValueError("queue_requires_sanitized_input")
    project = Path(payload["project"]).resolve(strict=True)
    head = control.capture(project, "checkpoint")
    zone = resolve_memory_zone(project, payload.get("memory_zone", "nearest"), payload.get("memory_zone_path"))
    payload.update(project=str(project), memory_zone_path=str(zone.active_root))
    oid = history.operation_id(payload.pop("operation_id", None) or stable_json_hash([payload, head]))
    payload["operation_id"] = oid
    job_id = identity(project, oid)
    path, log = _paths(job_id, True)
    if path.is_relative_to(project):
        raise ValueError("job_inside_project")
    job = {"schema": "ithz.checkpoint-job.v1", "payload": payload, "head": head}
    digest = stable_json_hash(job)
    details = {"job_id": job_id, "project_hash": control.root_digest(project),
               "operation_id": oid, "request_hash": digest}
    with publication.writer(log, 30):
        attempts = 0
        if log.exists():
            prior = _read(log)
            if any(prior.get(k) != v for k, v in details.items()):
                raise history.OperationConflict("operation_id_content_conflict")
            if prior["status"] == "completed":
                return {**status(project, job_id), "replayed": True, "queued": False}
            attempts = prior["attempt"]
            if prior["status"] == "queued":
                from datetime import datetime, timezone
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(prior["state_time"])).total_seconds()
                if age < 60:
                    return {**details, "status": "queued", "queued": True, "replayed": True, "finalized": False,
                            "job_log": str(log)}
            if attempts >= 3:
                raise ValueError("checkpoint_attempt_limit_inspect_archive")
        state = {**details, "status": "queued", "state_time": observability.now(), "attempt": attempts + 1}
        code = ("import sys;from pathlib import Path;sys.path.insert(0,sys.argv.pop(1));"
                "from ithz_mcp.checkpoint_queue import worker;worker(Path(sys.argv[1]),sys.argv[2])")
        cmd = [sys.executable, "-I", "-B", "-X", "utf8", "-c", code,
               str(Path(__file__).resolve().parents[1]), str(path), digest]
        with control.admit(project, "checkpoint", expected=head):
            _atomic(path, job)
            try:
                _atomic(log, state)
                if not _SLOTS.acquire(blocking=False):
                    raise RuntimeError("local_checkpoint_workers_busy")
                try:
                    proc = subprocess.Popen(cmd, cwd=path.parent, env=_env(), stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), start_new_session=os.name != "nt")
                except BaseException:
                    _SLOTS.release()
                    raise
                threading.Thread(target=_reap, args=(proc,), daemon=True).start()
            except Exception:
                path.unlink(missing_ok=True)
                _atomic(log, {**state, "status": "failed", "failure": "launch_failed"})
                raise
        return {**details, "finalized": False, "queued": True, "queue_reason": reason, "job_log": str(log),
                "job_input": str(path), "pid": proc.pid, "archive_signal": signal, "status": "queued"}
