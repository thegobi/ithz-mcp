from __future__ import annotations

import base64
import hashlib
import hmac
import tempfile
import os
import secrets
import time
from pathlib import Path
from typing import Any

from ..canonical_json import dump_pretty, dumps
from ..hashing import stable_json_hash
from .ledger import EvidenceLedger
from .. import control, history, publication
from ..boundaries import checked_path
from ..safety import validate_archive_path


TOKEN_SCHEMA = "ccg_capability_token_v1"


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _atomic_bytes(path: Path, data: bytes, *, overwrite=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(prefix=".ccg-", dir=path.parent)
    tmp = Path(filename)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(tmp, path)
        elif os.name == "nt":
            os.rename(tmp, path)
        else:
            os.link(tmp, path)
            tmp.unlink()
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        tmp.unlink(missing_ok=True)


def _atomic_json(path: Path, value: Any) -> None:
    _atomic_bytes(path, dump_pretty(value).encode("utf-8"))


class CapabilityBroker:
    """Small capability core with exact-scope, expiring, single-use tokens."""

    def __init__(self, project: Path, ledger: EvidenceLedger) -> None:
        self.project = project.resolve()
        self.ledger = ledger
        self.private_dir = ledger.root / "private"
        self.key_path = self.private_dir / "signing.key"

    def _key(self, *, create=False) -> bytes:
        # This shared secret gates only a local demo. Never use as a trust key.
        env_key = os.getenv("CCG_SIGNING_KEY", "")
        if env_key:
            return hashlib.sha256(env_key.encode("utf-8")).digest()
        key = checked_path(self.key_path, self.project)
        if not key.exists() and create:
            with publication.writer(key, 5):
                if not key.exists():
                    _atomic_bytes(key, base64.b64encode(secrets.token_bytes(32)), overwrite=False)
        if not key.exists() or publication.regular_file(key).st_size != 44:
            raise ValueError("capability_key_missing")
        raw = base64.b64decode(key.read_bytes(), validate=True)
        if len(raw) != 32:
            raise ValueError("capability_key_invalid")
        return raw

    def issue(self, case_id: str, evidence_hash: str, action: dict[str, Any], ttl_seconds: int = 600) -> dict[str, Any]:
        with control.admit(self.project, "sandbox") as session:
            target = checked_path(self.ledger.case_dir(case_id) / "token_state.json", self.project)
            with publication.writer(target, 5):
                if target.exists():
                    raise ValueError("capability_already_issued")
                return self._issue(case_id, evidence_hash, action, ttl_seconds,
                                   session.head if session else "standalone")

    def _issue(self, case_id, evidence_hash, action, ttl_seconds, head):
        now = int(time.time())
        parameters = action.get("parameters", {})
        if not isinstance(parameters, dict):
            parameters = {}
        claims = {
            "schema": TOKEN_SCHEMA,
            "case_id": case_id,
            "project_sha256": control.root_digest(self.project),
            "epoch_head": head,
            "evidence_hash": evidence_hash,
            "capability": action["capability"],
            "action_hash": stable_json_hash(action),
            "relative_path": str(parameters.get("relative_path", "")),
            "content_hash": hashlib.sha256(str(parameters.get("content", "")).encode("utf-8")).hexdigest(),
            "allow_overwrite": parameters.get("allow_overwrite") is True,
            "issued_at": now,
            "expires_at": now + max(30, min(int(ttl_seconds), 3600)),
            "max_uses": 1,
            "nonce": secrets.token_hex(12),
        }
        body = _b64url_encode(dumps(claims).encode("utf-8"))
        signature = _b64url_encode(hmac.new(self._key(create=True), body.encode("ascii"), hashlib.sha256).digest())
        token = f"{body}.{signature}"
        state = {
            "schema": TOKEN_SCHEMA,
            "token_hash": hashlib.sha256(token.encode("ascii")).hexdigest(),
            "claims_hash": stable_json_hash(claims),
            "spent": False,
            "execution_status": "not_started",
        }
        _atomic_json(self.ledger.case_dir(case_id) / "token_state.json", state)
        self.ledger.append(
            case_id,
            "capability_issued",
            {
                "token_hash": state["token_hash"],
                "claims_hash": state["claims_hash"],
                "capability": claims["capability"],
                "expires_at": claims["expires_at"],
                "max_uses": 1,
            },
        )
        return {"token": token, "claims": claims, "token_hash": state["token_hash"]}

    def decode_and_verify(self, token: str) -> dict[str, Any]:
        try:
            body, signature = token.split(".", 1)
        except ValueError as exc:
            raise ValueError("invalid_capability_token_format") from exc
        expected = hmac.new(self._key(), body.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(signature, _b64url_encode(expected)):
            raise ValueError("invalid_capability_token_signature")
        try:
            claims = history.loads(_b64url_decode(body))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("invalid_capability_token_payload") from exc
        if claims.get("schema") != TOKEN_SCHEMA:
            raise ValueError("unsupported_capability_token_schema")
        if (claims.get("project_sha256") != control.root_digest(self.project)
                or not isinstance(claims.get("epoch_head"), str)):
            raise ValueError("capability_scope_mismatch")
        if not claims["issued_at"] <= int(time.time()) < claims["expires_at"]:
            raise ValueError("capability_token_expired")
        return claims

    def execute_demo_write(self, case_id: str, token: str, relative_path: str, content: str) -> dict[str, Any]:
        with control.admit(self.project, "sandbox") as session:
            target = checked_path(self.ledger.case_dir(case_id) / "token_state.json", self.project)
            with publication.writer(target, 5):
                claims = self.decode_and_verify(token)
                if claims["epoch_head"] != (session.head if session else "standalone"):
                    raise ValueError("capability_stale_mandate")
                return self._spend(case_id, token, relative_path, content, claims, session)

    def _spend(self, case_id, token, relative_path, content, claims, session):
        if claims.get("case_id") != case_id:
            raise ValueError("capability_case_mismatch")
        if claims.get("capability") != "file.write.sandboxed":
            raise ValueError("unsupported_demo_capability")
        if claims.get("relative_path") != relative_path:
            raise ValueError("capability_path_mismatch")
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if claims.get("content_hash") != content_hash:
            raise ValueError("capability_content_mismatch")
        validate_archive_path(relative_path)
        relative = Path(relative_path)
        if relative.is_absolute() or ".." in relative.parts or not relative.parts:
            raise ValueError("unsafe_demo_relative_path")
        sandbox = checked_path(self.project / ".ccg-sandbox", self.project)
        target = checked_path(sandbox / relative, self.project)
        state_path = checked_path(self.ledger.case_dir(case_id) / "token_state.json", self.project)
        state = history.loads(state_path.read_bytes())
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        if state.get("token_hash") != token_hash:
            raise ValueError("capability_token_not_registered")
        if state.get("claims_hash") != stable_json_hash(claims) or state.get("schema") != TOKEN_SCHEMA:
            raise ValueError("capability_claims_mismatch")
        if state.get("spent") is not False:
            raise ValueError("capability_token_already_spent")

        # Spend before the side effect. A crash can deny the action, never make the token reusable.
        state["spent"] = True
        state["spent_at"] = int(time.time())
        state["execution_status"] = "started"
        _atomic_json(state_path, state)
        if target.exists() and not claims.get("allow_overwrite", False):
            state["execution_status"] = "denied_precondition"
            state["denial_reason"] = "target_exists_and_overwrite_not_authorized"
            _atomic_json(state_path, state)
            self.ledger.append(
                case_id,
                "capability_denied",
                {
                    "reason": state["denial_reason"],
                    "relative_path": relative.as_posix(),
                    "token_hash": token_hash,
                    "token_spent": True,
                },
            )
            raise ValueError("target_exists_and_overwrite_not_authorized")
        if session:
            session.authorize("sandbox", "project", claims["epoch_head"])
        self.decode_and_verify(token)
        _atomic_bytes(target, content.encode("utf-8"), overwrite=claims.get("allow_overwrite") is True)
        state["execution_status"] = "completed"
        state["output_hash"] = hashlib.sha256(target.read_bytes()).hexdigest()
        _atomic_json(state_path, state)
        self.ledger.append(
            case_id,
            "capability_executed",
            {
                "adapter": "demo.write_text",
                "relative_path": relative.as_posix(),
                "output_hash": state["output_hash"],
                "token_hash": token_hash,
            },
        )
        return {
            "executed": True,
            "adapter": "demo.write_text",
            "target": str(target),
            "output_hash": state["output_hash"],
            "token_spent": True,
        }
