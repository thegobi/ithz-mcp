"""Pin an archive for the whole operation, including nested library lookups.

Only verified immutable logical bytes are reused across requests. No rankings,
mutable parsed objects, policy, trust decision or capability crosses the scope.
"""
from __future__ import annotations

import contextlib
import contextvars
import functools
import hashlib
import io
import os
import struct
import tempfile
import threading
import unicodedata
from collections import OrderedDict
from pathlib import Path

from .hashing import sha256_file
from .observability import current, phase
from .publication import GenerationConflict, regular_file
from .safety import validate_archive_path

_MAX_COMPRESSED = 512 << 20
_MAX_DECODED = 768 << 20
_MAX_FILES = 250_000
_CACHE_LIMIT = 192 << 20
_CACHE_SLOTS = 4
_views = contextvars.ContextVar("ithz_views", default=None)
_cache: OrderedDict = OrderedDict()
_mutex = threading.Lock()
_stripes = [threading.Lock() for _ in range(16)]


def _lookup(key):
    with _mutex:
        item = _cache.get(key)
        if item is not None:
            _cache.move_to_end(key)
            return item[1]
    return None


def _put(key, value):
    size = sum(len(name.encode()) + len(data) + 160 for name, data in value.items())
    if size > _CACHE_LIMIT:
        return
    with _mutex:
        _cache[key] = (size, value)
        _cache.move_to_end(key)
        while len(_cache) > _CACHE_SLOTS or sum(v[0] for v in _cache.values()) > _CACHE_LIMIT:
            _cache.popitem(last=False)


def clear_cache():
    from . import evidence
    evidence.clear_cache()
    with _mutex:
        _cache.clear()


def dataset_hash(entries: dict[str, bytes]) -> str:
    """Hash the complete logical inventory, rejecting platform-dependent aliases."""
    if not 0 < len(entries) <= _MAX_FILES:
        raise ValueError("invalid inventory size")
    digest = hashlib.sha256()
    names, folders = set(), set()
    left = _MAX_DECODED
    for name in sorted(entries):
        validate_archive_path(name)
        key = unicodedata.normalize("NFC", name).casefold()
        prefix = key
        while "/" in prefix:
            prefix = prefix.rsplit("/", 1)[0]
            if prefix in names:
                raise ValueError("archive file shadows directory")
            folders.add(prefix)
        if key in names or key in folders:
            raise ValueError("colliding portable archive paths")
        names.add(key)
        raw, data = name.encode(), entries[name]
        left -= len(data)
        if left < 0:
            raise ValueError("inventory decoded over limit")
        digest.update(struct.pack("<I", len(raw)) + raw + struct.pack("<Q", len(data)) + hashlib.sha256(data).digest())
    return digest.hexdigest()


def decode_verified(data: bytes) -> dict[str, bytes]:
    """Independently verify size, canonical order and the native dataset hash."""
    f = io.BytesIO(data)
    if f.read(8) != b"ITHZVF01":
        raise ValueError("invalid verified frame")
    expected = f.read(32)
    count = int.from_bytes(f.read(4), "little")
    if not 0 < count <= _MAX_FILES:
        raise ValueError("invalid verified file count")
    result = {}
    digest = hashlib.sha256()
    previous = b""
    left = _MAX_DECODED
    for _ in range(count):
        sizes = f.read(12)
        if len(sizes) != 12:
            raise ValueError("incomplete verified frame")
        path_size, size = struct.unpack("<IQ", sizes)
        if not 0 < path_size <= 240 or size > left:
            raise ValueError("invalid verified frame length")
        left -= size
        raw = f.read(path_size)
        if len(raw) != path_size or raw <= previous:
            raise ValueError("unordered or duplicate archive path")
        previous = raw
        name = raw.decode("utf-8", "strict")
        validate_archive_path(name)
        payload = f.read(size)
        if len(payload) != size:
            raise ValueError("incomplete verified payload")
        digest.update(sizes[:4] + raw + sizes[4:] + hashlib.sha256(payload).digest())
        result[name] = payload
    if f.read(1) or digest.digest() != expected:
        raise ValueError("verified dataset digest mismatch")
    return result


@functools.lru_cache(maxsize=12)
def _features(exe: Path, binary_hash: str):
    from .native_archive_store import _run_native_bytes
    r = _run_native_bytes(["--version"], exe, timeout=10)
    if r.returncode:
        raise RuntimeError("native_version_unavailable")
    return b"verified_files_v1=1" in r.stdout.splitlines()


def bulk_supported(exe: Path) -> bool:
    return _features(exe, sha256_file(exe))


class View:
    def __init__(self, path: Path, exe: Path):
        self.dataset_sha = None
        self.target = path
        self.exe = exe
        self.scratch = None
        self._legacy: dict[str, bytes | None] = {}
        self._all = None
        self.verified = False
        with phase("snapshot"):
            regular_file(path)
            with path.open("rb") as file:
                stat = os.fstat(file.fileno())
                if stat.st_size > _MAX_COMPRESSED:
                    raise ValueError("archive exceeds compressed limit")
                encoded = file.read(stat.st_size + 1)
            if len(encoded) != stat.st_size:
                raise GenerationConflict("archive changed during snapshot")
            self.sha = hashlib.sha256(encoded).hexdigest()
            self.size = len(encoded)
            self.binary = sha256_file(exe)
            self.key = (path, self.sha, self.binary)
            self._all = _lookup(self.key)
            self._encoded = encoded if self._all is None else None
            self.verified = self._all is not None
            info = current()
            if info is not None:
                info.setdefault("generation_before", self.sha)
                info.setdefault("generation_after", self.sha)
                info["cache"] = "hit" if self.verified else "miss"

    def close(self):
        if self.scratch is not None:
            self.scratch.cleanup()
            self.scratch = None

    @property
    def path(self) -> Path:
        if self.scratch is None:
            self.scratch = tempfile.TemporaryDirectory(prefix="ithz-read-")
            dest = Path(self.scratch.name) / "snapshot.ithz"
            data = self._encoded
            if data is None:
                data = self.target.read_bytes()
                if hashlib.sha256(data).hexdigest() != self.sha:
                    raise GenerationConflict("archive changed, retry the entire operation")
            dest.write_bytes(data)
            self._encoded = None
        return Path(self.scratch.name) / "snapshot.ithz"

    def verify(self):
        if self.verified:
            return
        from .native_archive_store import _native_update_timeout_seconds, _run_native_bytes
        with _stripes[hash(self.key) % len(_stripes)]:
            self._all = _lookup(self.key)
            if self._all is None:
                bulk = _features(self.exe, self.binary)
                args = ["--verified-files", str(self.path)] if bulk else ["--verify", str(self.path), "--verify=safe"]
                with phase("decode_and_native_verify"):
                    result = _run_native_bytes(args, self.exe, timeout=_native_update_timeout_seconds())
                if result.returncode:
                    raise RuntimeError(f"archive_verification_failed:{result.returncode}")
                if bulk:
                    with phase("dataset_integrity"):
                        self._all = decode_verified(result.stdout)
                    _put(self.key, self._all)
                else:
                    fields = dict(line.split(b"=", 1) for line in result.stdout.splitlines() if b"=" in line)
                    if fields.get(b"verify_ok") != b"true":
                        raise RuntimeError("archive_verify_receipt_missing")
                    self.dataset_sha = fields.get(b"decoded_sha256", b"").decode("ascii")
            self.verified = True

    def inventory(self) -> dict[str, bytes]:
        """Full logical scan for audit or merge. Old codecs use a private extraction."""
        self.verify()
        if self._all is not None:
            return dict(self._all)
        from .native_archive_store import _native_update_timeout_seconds, _run_native_bytes
        with tempfile.TemporaryDirectory(prefix="ithz-inventory-") as tmp:
            out = Path(tmp) / "files"
            result = _run_native_bytes(["--extract", str(self.path), "--output", str(out), "--verify=safe"],
                                       self.exe, cwd=Path(tmp), timeout=_native_update_timeout_seconds())
            if result.returncode:
                raise RuntimeError("archive_inventory_unavailable")
            entries = {}
            left = _MAX_DECODED
            for path in out.rglob("*"):
                if path.is_dir() and not path.is_symlink():
                    continue
                name = path.relative_to(out).as_posix()
                validate_archive_path(name)
                left -= regular_file(path).st_size
                if left < 0 or len(entries) >= _MAX_FILES or not path.resolve().is_relative_to(out.resolve()):
                    raise ValueError("archive inventory limit")
                entries[name] = path.read_bytes()
        if dataset_hash(entries) != self.dataset_sha:
            raise ValueError("legacy_extracted_inventory_mismatch")
        _put(self.key, entries)
        self._all = entries
        return dict(entries)

    def read(self, name: str) -> bytes:
        validate_archive_path(name)
        self.verify()
        if self._all is not None:
            data = self._all.get(name)
        else:
            # CFC v1 legacy executable. Pin exactly the same bytes across all
            # logical reads, including optional and missing layers.
            from .native_archive_store import _native_update_timeout_seconds, _run_native_bytes
            with _stripes[hash(self.key) % len(_stripes)]:
                local_key = (*self.key, "legacy")
                if name not in self._legacy:
                    hit = _lookup(local_key)
                    if hit and name in hit:
                        self._legacy[name] = hit[name]
                    else:
                        args = ["--extract-file", str(self.path), "--path", name, "--output", "-"]
                        with phase("decode_file"):
                            result = _run_native_bytes(args, self.exe, timeout=_native_update_timeout_seconds())
                        if result.returncode:
                            if b"path not found" not in result.stderr.lower():
                                raise RuntimeError(f"archive_extract_failed:{result.returncode}")
                            self._legacy[name] = None
                        else:
                            self._legacy[name] = result.stdout
                            _put(local_key, {**(hit or {}), name: result.stdout})
            data = self._legacy[name]
        if data is None:
            raise RuntimeError("archive path not found")
        return data


@contextlib.contextmanager
def scope():
    existing = _views.get()
    if existing is not None:
        yield existing
        return
    views = {}
    token = _views.set(views)
    try:
        yield views
    finally:
        _views.reset(token)
        for obj in views.values():
            obj.close()


def view(path: Path, exe: Path) -> View:
    pool = _views.get()
    if pool is None:
        raise RuntimeError("archive snapshot scope required")
    if path not in pool:
        pool[path] = View(path, exe)
    elif pool[path].exe != exe:
        raise GenerationConflict("archive codec changed during read")
    return pool[path]


def scoped_roots():
    return {path.parent for path in (_views.get() or {})}


def pinned_sha(path: Path):
    pinned = (_views.get() or {}).get(path)
    return pinned.sha if pinned is not None else None


def discard(path: Path):
    pool = _views.get()
    if pool is not None and path in pool:
        pool.pop(path).close()


def consistent(fn):
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        with scope():
            return fn(*args, **kwargs)
    return wrapped
