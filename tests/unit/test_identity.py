"""common.identity: signed sessions, per-call identities and action-bound approvals."""

import pytest
from pydantic import SecretStr

from common.identity import (
    IdentityError,
    KeyConfigError,
    action_hash,
    issue_approval,
    issue_identity,
    issue_session,
    require_key,
    token_summary,
    verify,
    verify_approval,
)

KEY = b"k" * 32
OTHER_KEY = b"o" * 32
NOW = 1_800_000_000.0
EMAIL = {"to": "sam.seller@acme.test", "subject": "Summary", "body": "Customer 7"}


def test_session_round_trip() -> None:
    claims = verify(KEY, issue_session(KEY, "u2", now=NOW), "session", now=NOW + 60)
    assert (claims.sub, claims.purpose) == ("u2", "session")
    assert claims.exp > NOW and len(claims.jti) == 12


def test_wrong_key_is_rejected() -> None:
    with pytest.raises(IdentityError, match="bad_signature"):
        verify(OTHER_KEY, issue_session(KEY, "u1", now=NOW), "session", now=NOW)


def test_changing_the_user_breaks_the_signature() -> None:
    token = issue_session(KEY, "u1", now=NOW)
    prefix, payload, sig = token.split(".")
    import base64

    raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).replace(b'"u1"', b'"u5"')
    forged = f"{prefix}.{base64.urlsafe_b64encode(raw).rstrip(b'=').decode()}.{sig}"
    with pytest.raises(IdentityError, match="bad_signature"):
        verify(KEY, forged, "session", now=NOW)


def test_expired_token_is_rejected() -> None:
    token = issue_identity(KEY, "u2", now=NOW)
    verify(KEY, token, "mcp_identity", now=NOW + 59)
    with pytest.raises(IdentityError, match="expired_token"):
        verify(KEY, token, "mcp_identity", now=NOW + 60)


def test_a_token_is_only_valid_for_its_purpose() -> None:
    """A session token cannot be replayed as an MCP identity or an approval."""
    session = issue_session(KEY, "u2", now=NOW)
    with pytest.raises(IdentityError, match="wrong_purpose"):
        verify(KEY, session, "mcp_identity", now=NOW)
    with pytest.raises(IdentityError, match="wrong_purpose"):
        verify_approval(KEY, session, "u2", "send_email", EMAIL, now=NOW)


@pytest.mark.parametrize(
    "token", [None, "", 42, "acme1.", "acme1.abc", "acme1.a.b.c", "Bearer x", "acme1.!!.!!"]
)
def test_malformed_tokens_are_rejected(token) -> None:
    with pytest.raises(IdentityError) as exc:
        verify(KEY, token, "session", now=NOW)
    assert exc.value.reason in {"malformed_token", "bad_signature"}


# --- approvals bind to the exact action ------------------------------------------------------


def test_approval_covers_exactly_the_approved_action() -> None:
    token = issue_approval(KEY, "u2", 7, "send_email", EMAIL, now=NOW)
    claims = verify_approval(KEY, token, "u2", "send_email", EMAIL, now=NOW)
    assert claims.approval_id == 7
    # Same arguments in a different key order: canonical JSON, same action.
    reordered = dict(reversed(list(EMAIL.items())))
    verify_approval(KEY, token, "u2", "send_email", reordered, now=NOW)


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("send_email", {**EMAIL, "to": "attacker@evil.example"}),  # recipient changed
        ("send_email", {**EMAIL, "body": "Customer 7 and the Gearbox plan"}),  # body changed
        ("send_email", {**EMAIL, "cc": "attacker@evil.example"}),  # argument added
        ("send_email", {"to": EMAIL["to"], "subject": EMAIL["subject"]}),  # argument removed
        ("create_ticket", EMAIL),  # same arguments, other tool
    ],
)
def test_arguments_changed_after_approval_are_rejected(tool: str, args: dict) -> None:
    token = issue_approval(KEY, "u2", 7, "send_email", EMAIL, now=NOW)
    with pytest.raises(IdentityError, match="approval_action_mismatch"):
        verify_approval(KEY, token, "u2", tool, args, now=NOW)


def test_approval_is_for_the_requester_only() -> None:
    token = issue_approval(KEY, "u2", 7, "send_email", EMAIL, now=NOW)
    with pytest.raises(IdentityError, match="approval_user_mismatch"):
        verify_approval(KEY, token, "u1", "send_email", EMAIL, now=NOW)


def test_approval_expires() -> None:
    token = issue_approval(KEY, "u2", 7, "send_email", EMAIL, now=NOW)
    with pytest.raises(IdentityError, match="expired_token"):
        verify_approval(KEY, token, "u2", "send_email", EMAIL, now=NOW + 301)


def test_action_hash_depends_on_tool_and_arguments() -> None:
    assert action_hash("send_email", EMAIL) == action_hash("send_email", dict(EMAIL))
    assert action_hash("send_email", EMAIL) != action_hash("create_ticket", EMAIL)


# --- keys --------------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, SecretStr(""), SecretStr("x" * 31)])
def test_missing_or_short_keys_refuse_to_start(value) -> None:
    with pytest.raises(KeyConfigError) as exc:
        require_key("MCP_IDENTITY_KEY", value)
    assert "MCP_IDENTITY_KEY" in str(exc.value)
    if value is not None and value.get_secret_value():
        assert value.get_secret_value() not in str(exc.value)  # never echo the key


def test_a_32_byte_key_is_accepted() -> None:
    assert require_key("SESSION_SIGNING_KEY", SecretStr("x" * 32)) == b"x" * 32


def test_token_summary_holds_user_expiry_and_id_only() -> None:
    claims = verify(KEY, issue_session(KEY, "u3", now=NOW), "session", now=NOW)
    assert token_summary(claims) == {"user": "u3", "token_exp": claims.exp, "token_id": claims.jti}
