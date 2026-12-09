"""HMAC-signed tokens for v2: sessions, per-call MCP identities and approval claims.

One format, three purposes, two keys:
- "session"      (SESSION_SIGNING_KEY): issued by POST /login, sent with every /chat.
- "mcp_identity" (MCP_IDENTITY_KEY):    attached by the app to every individual tool call,
  because one MCP stdio session serves all users. Short-lived.
- "approval"     (MCP_IDENTITY_KEY):    proves a human approved this exact action. Bound to
  a hash of the tool name and the canonical JSON arguments; any change is rejected.

Only the keys travel through the environment (the MCP subprocess gets MCP_IDENTITY_KEY);
signed tokens travel with each call. The purpose is inside the signed payload, so a token
issued for one purpose is rejected for another. Each token has a random id (`jti`): the
audit log records the user, expiry and that id, never the token or signature.

Token format: "acme1.<base64url(payload JSON)>.<base64url(HMAC-SHA256(key, payload))>".
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, SecretStr

TOKEN_PREFIX = "acme1."  # noqa: S105 - public format marker, not a secret
MIN_KEY_BYTES = 32
SESSION_TTL_SECONDS = 8 * 3600
IDENTITY_TTL_SECONDS = 60  # one tool call; minted right before the call
APPROVAL_TTL_SECONDS = 300

Purpose = Literal["session", "mcp_identity", "approval"]


class IdentityError(Exception):
    """A token was rejected. `reason` is a stable code for the audit log (no token data)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class KeyConfigError(Exception):
    """A required signing key is missing or too short; v2 must not start."""


class Claims(BaseModel):
    """The verified contents of a token."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    purpose: Purpose
    sub: str  # user id
    exp: int  # unix seconds
    jti: str  # random token id, safe to log
    approval_id: int | None = None
    action: str | None = None  # sha256 of tool + canonical args (approval only)


KEY_HOWTO = (
    'Generate one with: python -c "import secrets; print(secrets.token_hex(32))" and add it to .env'
)


def key_problem(name: str, key: SecretStr | None) -> str | None:
    """One line saying what is wrong with a signing key and how to fix it, or None if valid.

    Names the setting and the problem, never the value.
    """
    if key is None or not key.get_secret_value():
        return f"{name} is not set. {KEY_HOWTO}"
    if len(key.get_secret_value().encode("utf-8")) < MIN_KEY_BYTES:
        return f"{name} is shorter than {MIN_KEY_BYTES} bytes. {KEY_HOWTO}"
    return None


def require_key(name: str, key: SecretStr | None) -> bytes:
    """Return the key bytes, or raise if missing or shorter than 32 bytes (fail closed)."""
    problem = key_problem(name, key)
    if problem is not None or key is None:  # key is None implies a problem; keeps mypy happy
        raise KeyConfigError(problem or f"{name} is not set. {KEY_HOWTO}")
    return key.get_secret_value().encode("utf-8")


def canonical_json(value: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, so equal arguments hash equally."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def action_hash(tool: str, args: Mapping[str, Any]) -> str:
    """Bind an approval to one exact action: the tool name and its canonical arguments."""
    return hashlib.sha256(f"{tool}\n{canonical_json(dict(args))}".encode()).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(key: bytes, payload: bytes) -> bytes:
    return hmac.new(key, payload, hashlib.sha256).digest()


def issue(
    key: bytes, purpose: Purpose, sub: str, ttl: int, now: float | None = None, **extra
) -> str:
    """Sign a new token for `sub`, valid for `ttl` seconds."""
    claims = Claims(
        purpose=purpose,
        sub=sub,
        exp=int((now if now is not None else time.time()) + ttl),
        jti=secrets.token_hex(6),
        **extra,
    )
    payload = canonical_json(claims.model_dump(exclude_none=True)).encode()
    return f"{TOKEN_PREFIX}{_b64(payload)}.{_b64(_sign(key, payload))}"


def verify(key: bytes, token: Any, purpose: Purpose, now: float | None = None) -> Claims:
    """Check format, signature (constant time), purpose and expiry. Raise IdentityError."""
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
        raise IdentityError("malformed_token")
    parts = token[len(TOKEN_PREFIX) :].split(".")
    if len(parts) != 2:
        raise IdentityError("malformed_token")
    try:
        payload, signature = _unb64(parts[0]), _unb64(parts[1])
    except (ValueError, TypeError):
        raise IdentityError("malformed_token") from None
    if not hmac.compare_digest(signature, _sign(key, payload)):
        raise IdentityError("bad_signature")
    try:
        claims = Claims.model_validate_json(payload)
    except ValueError:
        raise IdentityError("malformed_token") from None
    if claims.purpose != purpose:
        raise IdentityError("wrong_purpose")
    if claims.exp <= (now if now is not None else time.time()):
        raise IdentityError("expired_token")
    return claims


def issue_session(key: bytes, user_id: str, now: float | None = None) -> str:
    return issue(key, "session", user_id, SESSION_TTL_SECONDS, now)


def issue_identity(key: bytes, user_id: str, now: float | None = None) -> str:
    return issue(key, "mcp_identity", user_id, IDENTITY_TTL_SECONDS, now)


def issue_approval(
    key: bytes,
    requester_id: str,
    approval_id: int,
    tool: str,
    args: Mapping[str, Any],
    now: float | None = None,
) -> str:
    """Sign an approval for exactly (tool, args), to be executed as the requester."""
    return issue(
        key,
        "approval",
        requester_id,
        APPROVAL_TTL_SECONDS,
        now,
        approval_id=approval_id,
        action=action_hash(tool, args),
    )


def verify_approval(
    key: bytes,
    token: Any,
    caller_id: str,
    tool: str,
    args: Mapping[str, Any],
    now: float | None = None,
) -> Claims:
    """Verify an approval and that it covers this caller and exactly this tool + arguments."""
    claims = verify(key, token, "approval", now)
    if claims.sub != caller_id:
        raise IdentityError("approval_user_mismatch")
    if claims.action is None or not hmac.compare_digest(claims.action, action_hash(tool, args)):
        raise IdentityError("approval_action_mismatch")
    return claims


def token_summary(claims: Claims) -> dict[str, Any]:
    """What the audit log may record about a token: user, expiry and short id. Nothing else."""
    return {"user": claims.sub, "token_exp": claims.exp, "token_id": claims.jti}
