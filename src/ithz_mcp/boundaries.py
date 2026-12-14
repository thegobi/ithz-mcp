"""Host-chosen MCP roots. A project or stored link cannot grant access to another project."""
from __future__ import annotations

import contextlib
import contextvars
import os
from pathlib import Path

from . import protocol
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


def visible(path):
    roots = _roots.get()
    return roots is None or Path(path).resolve() in roots


def admit_zone(path):
    if not visible(path):
        raise protocol.RpcError(-32003, "project_scope_denied")


def _input(project, value):
    """Import individual regular, non-secret files. Never follow a redirected input."""
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = project / candidate
    if not candidate.is_relative_to(project):
        raise protocol.RpcError(-32003, "input_scope_denied")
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
        for directory in (".ithz_mcp", ".ccg", ".ithz-ccg", ".ccg-sandbox"):
            child = project / directory
            if os.path.lexists(child) and child.resolve(strict=True) != child:
                raise protocol.RpcError(-32003, "redirected_state_directory")
        yield project
    finally:
        _roots.reset(token)
