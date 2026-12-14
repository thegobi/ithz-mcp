"""Local single-writer transactions. The guard object is permanent, ownership is not."""
from __future__ import annotations

import ctypes
import errno
import sys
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


def require_local_volume(directory: Path):
    """Refuse shared or unknown lock domains, including Windows drives exported via WSL 9P."""
    folder = directory.resolve(strict=True)
    if os.name == "nt":
        api = ctypes.windll.kernel32
        volume = ctypes.create_unicode_buffer(32768)
        ok = api.GetVolumePathNameW(str(folder), volume, len(volume))
        if ok and api.GetDriveTypeW(volume) in (2, 3, 6):
            return
    elif sys.platform.startswith("linux"):
        info = ctypes.create_string_buffer(1024)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.statfs(os.fsencode(folder), ctypes.byref(info)) == 0:
            filesystem = ctypes.c_ulong.from_buffer(info).value & 0xFFFFFFFF
            # ext*, tmpfs, XFS, Btrfs, overlay, ZFS, F2FS. Never infer from path prefixes.
            if filesystem in (0xEF53, 0x01021994, 0x58465342, 0x9123683E,
                              0x794C7630, 0x2FC12FC1, 0xF2F52010):
                return
    elif sys.platform == "darwin" and hasattr(os, "ST_LOCAL"):
        if os.statvfs(folder).f_flag & os.ST_LOCAL:
            return
    raise ArchiveWriteLockError("local_archive_writer_required")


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
    ancestor = target.parent
    while not ancestor.exists() and ancestor.parent != ancestor:
        ancestor = ancestor.parent
    require_local_volume(ancestor)
    target.parent.mkdir(parents=True, exist_ok=True)
    require_local_volume(target.parent)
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
    while True:
        try:
            with _gate:
                fd = os.open(guard, flags, 0o600)
                _fds.add(fd)
            break
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(min(.025, max(0, deadline - time.monotonic())))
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
        expected = set()
        journal = folder / ".files"
        if os.path.lexists(journal):
            if regular_file(journal).st_size > (64 << 20):
                raise ValueError("invalid cleanup journal")
            from .safety import validate_archive_path
            for name in journal.read_text("utf-8").split("\n"):
                validate_archive_path(name)
                path = folder / "dataset" / name
                if not path.is_relative_to(folder / "dataset"):
                    raise ValueError("invalid recovery path")
                expected.add(path)
            allowed.add(".files")
        files, dirs = [], []
        pending = [folder]
        while pending:
            parent = pending.pop()
            for item in parent.iterdir():
                if item == marker:
                    continue
                attr = item.lstat()
                if getattr(attr, "st_file_attributes", 0) & 0x400 or item.resolve(strict=True) != item:
                    raise ValueError("unsafe recovery object")
                if stat.S_ISDIR(attr.st_mode):
                    if not ((expected and item.is_relative_to(folder / "dataset")) or
                            (parent == folder and re.fullmatch(r"[.]ithz-stage-[0-9]{1,10}-[0-9]{1,10}", item.name))):
                        raise ValueError("unknown recovery folder")
                    dirs.append(item)
                    pending.append(item)
                else:
                    regular_file(item)
                    if not (item in expected or (parent == folder and item.name in allowed) or
                            (parent.parent == folder and parent.name.startswith(".ithz-stage-") and item.name == "new.ithz")):
                        raise ValueError("unknown recovery file")
                    files.append(item)
                if len(files) + len(dirs) > 500_000:
                    raise ValueError("recovery limit")
        for item in files:
            if item != journal:
                item.unlink()
        for item in reversed(dirs):
            item.rmdir()
        if journal in files:
            journal.unlink()
        marker.unlink()
        folder.rmdir()
    except (OSError, ValueError):
        # Do not destroy an unrecognized tree. Preserve the journal for a local operator.
        if "folder" in locals() and os.path.lexists(folder):
            raise ArchiveWriteLockError("interrupted_stage_requires_inspection")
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
            from . import control
            with phase("replace"), control.admit(target.parent, "archive"):
                from .memory_trust import recheck
                recheck()
                if expected is not None:
                    os.replace(candidate, target)
                elif os.name == "nt":
                    os.rename(candidate, target)  # Win32 fails on existing destination.
                else:
                    libc = ctypes.CDLL(None, use_errno=True)
                    if sys.platform == "darwin":
                        rc = libc.renamex_np(os.fsencode(candidate), os.fsencode(target), 4)
                    else:
                        rc = libc.renameat2(-100, os.fsencode(candidate), -100, os.fsencode(target), 1)
                    if rc != 0:
                        err = ctypes.get_errno()
                        raise OSError(err, os.strerror(err))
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
