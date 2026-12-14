"""Local native v2 packing sessions for the write-enabled MCP profile."""
import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
import re
import stat
import subprocess
import uuid
from pathlib import Path

from . import observability, publication, control
from .boundaries import _check_state
from .native_archive_store import _native_subprocess_kwargs, _run_native_bytes, _run_native_stdin, locate_native_ithz

PREFIX = "ithz_stream_"
NAMES = {PREFIX + op for op in ("begin", "add", "end")}
SCHEMA = "ithz_native_stream_v2"
BLOCK = 256 * 1024


@contextmanager
def _open_inbox(inbox: Path, key: str):
    if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{64}", key):
        raise ValueError("invalid inbox_sha256")
    item = inbox / key
    if item.resolve(strict=True) != item or not stat.S_ISREG(item.lstat().st_mode):
        raise ValueError("expected an ordinary file in the session inbox")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(item, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or item.resolve(strict=True) != item
                or not os.path.samestat(info, item.lstat())):
            raise ValueError("inbox item must be a regular single-link file")
        yield source


def _add(args, params, folder, exe, root):
    name = params.get("name")
    if not isinstance(name, str) or ("data_base64" in params) == ("inbox_sha256" in params):
        raise ValueError("supply name and exactly one of data_base64 or inbox_sha256")
    encoded = params.get("data_base64")
    if "data_base64" in params:
        if not isinstance(encoded, str):
            raise ValueError("data_base64 must be a string")
        if len(encoded) <= BLOCK:
            return _run_native_stdin([*args, name, "-"], exe, base64.b64decode(encoded, validate=True), cwd=root, timeout=180)
    command = [str(exe), *args, name, "-"]
    if encoded is None:
        key = params["inbox_sha256"]
        # Inherit the open file, never reopen a name. The native reader checks
        # the actual bytes being archived before it commits the part.
        with _open_inbox(folder / "inbox", key) as source:
            return subprocess.run([*command, "--expect-sha256", key], stdin=source,
                                  cwd=root, capture_output=True, timeout=180, **_native_subprocess_kwargs())
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          cwd=root, **_native_subprocess_kwargs()) as proc:
        pipe, proc.stdin = proc.stdin, None

        def feed():
            try:
                for start in range(0, len(encoded), BLOCK):
                    part = encoded[start:start + BLOCK]
                    if start + BLOCK < len(encoded) and "=" in part:
                        raise ValueError("padding before end of base64 data")
                    pipe.write(base64.b64decode(part, validate=True))
            except BrokenPipeError:
                if proc.wait() == 0:
                    raise
            except BaseException:
                # EOS commits an ADD. Terminate before closing a malformed
                # transfer so a successfully decoded prefix cannot be accepted.
                proc.kill()
                proc.wait()
                raise
            finally:
                pipe.close()

        with ThreadPoolExecutor(max_workers=1) as pool:
            fed = pool.submit(feed)
            try:
                stdout, stderr = proc.communicate(timeout=180)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
            fed.result()
        return subprocess.CompletedProcess(command, proc.returncode, stdout, stderr)


def dispatch(method: str, project: Path, params: dict) -> dict:
    root = project.resolve(strict=True)
    if method not in NAMES:
        raise ValueError("unknown_stream_method")
    epoch = control.capture(root, "archive")
    parent = root / ".ithz-streams"
    if parent.resolve() != parent:
        raise ValueError("stream workspace cannot be redirected")
    exe = locate_native_ithz()
    op = method.removeprefix(PREFIX)
    if op == "begin":
        parent.mkdir(exist_ok=True)
        session = uuid.uuid4().hex
    else:
        session = params.get("session")
        if not isinstance(session, str) or not re.fullmatch("[0-9a-f]{32}", session):
            raise ValueError("invalid stream session")
    folder = parent / session
    if folder.resolve() != folder:
        raise ValueError("stream session cannot be redirected")
    if op != "begin" and not folder.is_dir():
        raise ValueError("unknown_stream_session")
    with publication.writer(folder, 10):
        control.capture(root, "archive", expected=epoch)
        _check_state(root, folder)
        return _locked_stream(op, session, folder, params, exe, root)


def _locked_stream(op, session, folder, params, exe, root):
    info = observability.current()
    if info is not None:
        info["stream_session_hash"] = hashlib.sha256(session.encode("ascii")).hexdigest()
    args = [f"--stream-{op}", str(folder)]
    if op == "add":
        result = _add(args, params, folder, exe, root)
    else:
        result = _run_native_bytes(args, exe, cwd=root, timeout=180)
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or "native stream operation failed")
    fields = dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)
    if op == "begin":
        inbox = folder / "inbox"
        inbox.mkdir()
        fields["inbox"] = str(inbox)
    return {"schema": SCHEMA, "session": session, **fields}
