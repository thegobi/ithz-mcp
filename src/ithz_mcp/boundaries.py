"""Host-chosen MCP roots. A project or stored link cannot grant access to another project."""
from __future__ import annotations

import contextlib
import contextvars
import os
import stat
from pathlib import Path

from . import protocol, observability
from .publication import regular_file
from .safety import ignore_reason, validate_archive_path

_roots = contextvars.ContextVar("ithz_allowed_roots", default=None)


def _paths(key):
    for text in os.environ.get(key, "").split(os.pathsep):
        if text:
            path = Path(text)
            if not path.is_absolute():
                raise protocol.RpcError(-32003, "invalid_host_root")
            yield path.resolve()


def permitted_roots():
    return _roots.get()


def visible(path):
    roots = _roots.get()
    return roots is None or Path(path).resolve() in roots


def admit_zone(path):
    if not visible(path):
        raise protocol.RpcError(-32003, "project_scope_denied")


def checked_path(path: Path, root: Path | None = None) -> Path:
    """Refuse redirects, hard links and special files below an admitted root.

    Called at each state-file access, including on missing destinations. The
    host must still prevent concurrent replacement of the containing tree.
    """
    if root is None:
        roots = _roots.get()
        if roots is None:
            return path
        root = next((p for p in roots if path.is_relative_to(p)), None)
    if root is None or not path.is_relative_to(root):
        raise protocol.RpcError(-32003, "state_scope_denied")
    current = root
    for part in path.relative_to(root).parts:
        if part in {".", ".."} or ":" in part:
            raise protocol.RpcError(-32003, "state_scope_denied")
        current /= part
        try:
            st = current.lstat()
        except FileNotFoundError:
            continue
        if (getattr(st, "st_file_attributes", 0) & 0x400 or
                not (stat.S_ISDIR(st.st_mode) or
                     (current == path and stat.S_ISREG(st.st_mode) and st.st_nlink == 1))):
            raise protocol.RpcError(-32003, "redirected_state_entry")
    if path.resolve() != path:
        raise protocol.RpcError(-32003, "redirected_state_entry")
    return path


def _check_state(root, path):
    checked_path(path, root)
    if not path.is_dir():
        return
    stack, count = [path], 0
    while stack:
        directory = stack.pop()
        for item in directory.iterdir():
            count += 1
            if count > 100000 or len(item.parts) - len(root.parts) > 48:
                raise protocol.RpcError(-32003, "state_tree_limit")
            meta = item.lstat()
            if stat.S_ISDIR(meta.st_mode) and not getattr(meta, "st_file_attributes", 0) & 0x400:
                stack.append(item)
            elif (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
                  or getattr(meta, "st_file_attributes", 0) & 0x400):
                raise protocol.RpcError(-32003, "redirected_state_entry")


def _input(project, value):
    """Import individual regular, non-secret files. Never follow a redirected input."""
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = project / candidate
    if not candidate.is_relative_to(project):
        raise protocol.RpcError(-32003, "input_scope_denied")
    checked_path(candidate, project)
    rel = candidate.relative_to(project).as_posix()
    validate_archive_path(rel)
    if candidate.resolve(strict=True) != candidate or not candidate.is_relative_to(project):
        raise protocol.RpcError(-32003, "input_scope_denied")
    if ignore_reason(rel, regular_file(candidate).st_size) or any(
        p.lower() in {".ccg", ".ithz-ccg", ".codex", ".ssh"} for p in Path(rel).parts
    ):
        raise protocol.RpcError(-32003, "input_scope_denied")
    return str(candidate)


@contextlib.contextmanager
def project_scope(default, params, method, *, archive=False):
    default = Path(default).resolve()
    allowed = frozenset((default, *_paths("ITHZ_MCP_PROJECTS")))
    observability.protect(*allowed, *_paths("ITHZ_WORKFLOW_STORES"))
    inherited = _roots.get()
    token = _roots.set(allowed if inherited is None else allowed & inherited)
    try:
        project = (default / (params.get("project") or ".")).resolve()
        admit_zone(project)
        if archive:
            from .native_archive_store import resolve_memory_zone
            if params.get("memory_zone_path"):
                params["memory_zone_path"] = str((project / params["memory_zone_path"]).resolve())
            zone = resolve_memory_zone(project, params.get("memory_zone", "nearest"), params.get("memory_zone_path"))
            project = Path(zone.active_root)
            # Resolve once, including for handlers without an explicit zone parameter.
            params.pop("memory_zone_path", None)
            params["memory_zone"] = "current"
        params["project"] = str(project)
        if method in {"ithz_archive_record_prompt_response", "ithz_archive_adopt_project_workflow",
                      "ithz_workflow_ingest_prompt", "ithz_archive_ingest_project_memory"}:
            for field in ("prompt", "response"):
                if params.get(field):
                    params[field] = _input(project, params[field])
            if "source" in params:
                params["source"] = [_input(project, p) for p in params["source"]]
        if "store_root" in params:
            root = Path(params["store_root"]).resolve()
            if root not in set(_paths("ITHZ_WORKFLOW_STORES")):
                raise protocol.RpcError(-32003, "workflow_store_denied")
            params["store_root"] = str(root)
        folders = (".ccg", ".ithz-ccg", ".ccg-sandbox") if method.startswith("ccg_") else (".ithz_mcp",)
        for directory in folders:
            _check_state(project, project / directory)
        for item in ("project.md", "project.ithz", "AGENTS.md", "ITHZ_CONTEXT.md"):
            checked_path(project / item, project)
        yield project
    finally:
        _roots.reset(token)
