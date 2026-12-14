"""Local single-writer transactions. The guard object is permanent, ownership is not."""
from __future__ import annotations

import errno
import math
import os
import stat
import re
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .hashing import sha256_file
from .observability import current, phase


class ArchiveWriteLockError(RuntimeError):
    pass


class GenerationConflict(RuntimeError):
    pass


def regular_file(path: Path) -> os.stat_result:
    entry = path.lstat()
    if (not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1
            or getattr(entry, "st_file_attributes", 0) & 0x400):
        raise ValueError("archive path must be a regular, single-link file")
    return entry


def generation(path: Path) -> str | None:
    try:
        regular_file(path)
    except FileNotFoundError:
        return None
    return sha256_file(path)


def check_generation(path: Path, expected: str | None):
    if generation(path) != expected:
        raise GenerationConflict("archive hash precondition failed")


def _try(fd: int) -> bool:
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            raise
        return False


# A fork must not prolong (or inherit authority over) the parent's open file
# description. Descriptors also have close-on-exec set by Python.
_fds: set[int] = set()
_gate = threading.Lock()
_held = threading.local()


def _after_fork():
    global _gate, _held
    _gate = threading.Lock()
    _held = threading.local()
    for fd in _fds:
        try:
            os.close(fd)
        except OSError:
            pass
    _fds.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(before=_gate.acquire, after_in_parent=_gate.release, after_in_child=_after_fork)


def _path(target: Path) -> Path:
    return target.parent.resolve() / target.name


def require_owner(target: Path):
    guard = _path(target).with_name(target.name + ".writer")
    entry = getattr(_held, "guards", {}).get(guard)
    if entry is None or entry[0] != os.getpid() or not os.path.samestat(regular_file(guard), os.fstat(entry[1])):
        raise ArchiveWriteLockError("archive_writer_ownership_lost")
    if os.path.lexists(str(_path(target)) + ".lock"):
        raise ArchiveWriteLockError("archive_write_lock_busy:legacy_writer")
    return entry[2]


@contextmanager
def writer(target: Path, timeout: float):
    target = _path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    guard = target.with_name(target.name + ".writer")
    old = target.with_name(target.name + ".lock")
    if not math.isfinite(timeout) or timeout < 0:
        raise ValueError("invalid archive lock timeout")
    deadline = time.monotonic() + min(timeout, 3600.0)
    if not hasattr(_held, "guards"):
        _held.guards = {}
    if guard in _held.guards:
        raise ArchiveWriteLockError("archive_write_lock_busy:recursive")
    if os.path.lexists(guard):
        regular_file(guard)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    pid = os.getpid()
    with _gate:
        fd = os.open(guard, flags, 0o600)
        _fds.add(fd)
    try:
        if not os.path.samestat(regular_file(guard), os.fstat(fd)):
            raise ArchiveWriteLockError("archive_lock_object_changed")
        with phase("lock_wait"):
            while os.path.lexists(old) or not _try(fd):
                rest = deadline - time.monotonic()
                if rest <= 0:
                    raise ArchiveWriteLockError("archive_write_lock_busy")
                time.sleep(min(rest, 0.025))
        owner = uuid.uuid4().hex
        _held.guards[guard] = (pid, fd, owner)
        require_owner(target)
        _recover_stage(target, fd)
        yield guard
    finally:
        if os.getpid() == pid:
            _held.guards.pop(guard, None)
            # Close only this descriptor. An unsuccessful waiter owns no lock.
            with _gate:
                _fds.discard(fd)
                os.close(fd)


def _recover_stage(target: Path, fd: int):
    """Clean an interrupted writer's named files only. No globs or recursive deletion."""
    try:
        os.lseek(fd, 1, os.SEEK_SET)
        mark = os.read(fd, 150)
        if not re.fullmatch(rb"[.]ithz-stage-[a-zA-Z0-9_-]{8,48} [a-f0-9]{32}", mark):
            return
        name, nonce = mark.decode("ascii").split()
        folder = target.parent / name
        marker = folder / ".owner"
        if folder.resolve(strict=True) != folder or folder.parent != target.parent:
            return
        if regular_file(marker).st_size != len(nonce) or marker.read_text("ascii") != nonce:
            return
        allowed = {".owner", "new.ithz", "project.ithz", "project.ithz.writer", "updates.json"}
        entries = list(folder.iterdir())
        if len(entries) > len(allowed) or any(p.name not in allowed or not regular_file(p) for p in entries):
            return
        for p in entries:
            if p != marker:
                p.unlink()
        marker.unlink()
        folder.rmdir()
    except (OSError, ValueError):
        # Never turn a recovered commit into a failure because cleanup failed.
        return


@contextmanager
def stage(target: Path):
    target = _path(target)
    with tempfile.TemporaryDirectory(prefix=".ithz-stage-", dir=target.parent, ignore_cleanup_errors=True) as tmp:
        folder = Path(tmp)
        item = getattr(_held, "guards", {}).get(target.with_name(target.name + ".writer"))
        if item is not None:
            nonce = require_owner(target)
            (folder / ".owner").write_text(nonce, encoding="ascii")
            fd = item[1]
            os.lseek(fd, 1, os.SEEK_SET)
            stamp = (folder.name + " " + nonce).encode("ascii")
            if os.write(fd, stamp) != len(stamp):
                raise OSError("stage marker incomplete")
            os.ftruncate(fd, 1 + len(stamp))
        yield folder


def publish(target: Path, candidate: Path, expected: str | None, verify) -> dict:
    """Verify, flush, compare-and-replace while the caller owns the writer guard."""
    owner = require_owner(target)
    if candidate.parent.parent.resolve() != target.parent.resolve() or not candidate.parent.name.startswith(".ithz-stage-"):
        raise ValueError("candidate outside archive staging directory")
    regular_file(candidate)
    if candidate.stat().st_dev != target.parent.stat().st_dev:
        raise ValueError("archive staging device differs")
    with phase("integrity"):
        digest = sha256_file(candidate)
        verify(candidate)
        if sha256_file(candidate) != digest:
            raise GenerationConflict("candidate changed during verification")
    size = candidate.stat().st_size
    with phase("flush"):
        if os.name == "posix":
            candidate.chmod(0o600)
        with candidate.open("r+b") as f:
            os.fsync(f.fileno())
    # No non-atomic copy/delete fallback. On Windows a reader may transiently
    # deny replacement. Retry only the sharing violation, rechecking each time.
    for attempt in range(6):
        if require_owner(target) != owner:
            raise ArchiveWriteLockError("archive_writer_ownership_lost")
        check_generation(target, expected)
        try:
            with phase("replace"):
                os.replace(candidate, target)
            break
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in (5, 32, 33) or attempt == 5:
                raise
            time.sleep(0.01 * (attempt + 1))
    durability = "file_fsynced"
    if os.name == "posix":
        try:
            dfd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            durability = "file_and_directory_fsynced"
        except OSError:
            durability = "file_fsynced_directory_uncertain"
    receipt = {"archive_sha256_before": expected, "archive_sha256_after": digest,
               "archive_bytes": size, "lock_acquired": True, "precondition_checked": True,
               "status": "committed", "commit_id": owner, "durability": durability}
    info = current()
    if info is not None:
        info.setdefault("generation_before", expected)
        info.update(generation_after=digest, commit_id=owner)
    return receipt
