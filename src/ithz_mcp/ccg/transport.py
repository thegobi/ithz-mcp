"""Admission and bounded transport for the bundled review adapters."""
from __future__ import annotations

import contextlib
import contextvars
import hashlib
import http.client
import io
import socket
import urllib.error
import urllib.parse
from pathlib import Path

from .. import control
from ..hashing import sha256_file, stable_json_hash

_dispatch = contextvars.ContextVar("ithz_provider_request", default=None)
MAX_BODY = 8 << 20


def invoke(project, backend, role, prompt, schema, evidence, directory, *, template_hash=None, recovery=None):
    """Bind every part, alternate provider and integration pass to the ingress epoch."""
    from .models import CodexAppServerBackend, GeminiBackend, GrokBackend, ScriptedBackend
    with control.bound(project, "ccg") as head:
        material = {"provider": backend.provider, "model": getattr(backend, "model", None),
                    "role": role, "evidence": evidence, "template": template_hash, "recovery": recovery,
                    "input": stable_json_hash({"prompt": prompt, "schema": schema})}
        token = _dispatch.set((project, head, material))
        try:
            if type(backend) not in (CodexAppServerBackend, GeminiBackend, GrokBackend, ScriptedBackend):
                # An adapter injected directly by trusted Python code is outside
                # MCP. Protected hosts must authorize even this explicit hook.
                if control.configured():
                    with control.admit(project, "provider", expected=head, subject=material):
                        pass
            kwargs = {"template_hash": template_hash} if template_hash is not None else {}
            return backend.run(role, prompt, schema, evidence, directory, **kwargs)
        finally:
            _dispatch.reset(token)


def _context():
    value = _dispatch.get()
    if not value:
        raise control.Denied("provider_dispatch_context_required")
    return value


@contextlib.contextmanager
def process_start(executable, effort, service_tier):
    root, head, body = _context()
    path = Path(executable).resolve(strict=True)
    subject = {**body, "executable_sha256": sha256_file(path), "effort": effort, "service_tier": service_tier}
    with control.admit(root, "provider", expected=head, subject=subject):
        yield


@contextlib.contextmanager
def process_message():
    root, head, _ = _context()
    with control.admit(root, "ccg", expected=head):
        yield


def network_subject(request):
    _, _, body = _context()
    return {**body, "method": request.get_method(), "endpoint": request.full_url,
            "body_sha256": hashlib.sha256(request.data).hexdigest()}


def post(request, *, timeout):
    """Exact HTTPS destination. No redirect, proxy inheritance, retry, or key logging."""
    root, head, _ = _context()
    url = urllib.parse.urlsplit(request.full_url)
    if (url.scheme != "https" or url.netloc not in {"api.x.ai", "generativelanguage.googleapis.com"}
            or url.query or url.fragment or request.get_method() != "POST" or not request.data
            or len(request.data) > 16 << 20):
        raise control.Denied("invalid_provider_request")
    conn = http.client.HTTPSConnection(url.netloc, timeout=min(5, max(1, timeout)))
    try:
        # Only admission and send hold the fence. Waiting for the answer does not.
        with control.admit(root, "provider", expected=head, subject=network_subject(request)):
            conn.request("POST", url.path, request.data, dict(request.header_items()))
        if conn.sock:
            conn.sock.settimeout(min(600, max(1, timeout)))
        with conn.getresponse() as response:
            if response.status != 200:
                raise urllib.error.HTTPError(request.full_url, response.status, "provider_status",
                                             {}, io.BytesIO(response.read(65536)))
            raw = response.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise ValueError("provider_output_limit")
            return io.BytesIO(raw)
    except (socket.gaierror, ConnectionRefusedError) as exc:
        raise urllib.error.URLError(exc) from exc
    finally:
        conn.close()
