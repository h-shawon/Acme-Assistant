"""app_v2.audit: JSON-lines events, and no token, signature or key ever reaches the file."""

import json
from pathlib import Path

from app_v2.audit import REDACTED, AuditLog, read_events
from common.identity import issue_approval, issue_identity, issue_session, token_summary, verify

KEY = "audit-test-key-0123456789abcdef-xyz"  # 35 bytes, test only
NOW = 1_800_000_000.0


def test_events_are_json_lines_with_request_id(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.log")
    log.write("request", request_id="r1", user="u2", prompt="hi")
    log.write("tool_call", request_id="r1", tool="search_tickets", decision="allowed")
    events = read_events(tmp_path / "audit.log")
    assert [e["event"] for e in events] == ["request", "tool_call"]
    assert events[0]["request_id"] == events[1]["request_id"] == "r1"
    assert events[1]["decision"] == "allowed"


def test_audit_log_never_contains_tokens_signatures_or_keys(tmp_path: Path) -> None:
    key = KEY.encode()
    session = issue_session(key, "u2", now=NOW)
    identity = issue_identity(key, "u2", now=NOW)
    approval = issue_approval(key, "u2", 3, "send_email", {"to": "a@acme.test"}, now=NOW)
    signature = session.rsplit(".", 1)[1]
    claims = verify(key, session, "session", now=NOW)

    log = AuditLog(tmp_path / "audit.log", secrets=[KEY])
    # The right way: a summary of the token.
    log.write("auth", request_id="r1", **token_summary(claims))
    # Mistakes the scrubber must catch: credential field names, tokens inside other values,
    # the key itself inside text, at any nesting level.
    log.write(
        "tool_call",
        request_id="r1",
        token=session,
        signature=signature,
        args={"identity": identity, "note": f"Bearer {session}", "approval": approval},
        headers=[{"Authorization": f"Bearer {session}"}],
        message=f"key is {KEY}",
        tokens_seen=[identity],
    )
    text = (tmp_path / "audit.log").read_text()

    for secret in (session, identity, approval, signature, KEY, *session.split(".")[1:]):
        assert secret not in text
    assert "acme1." not in text
    auth, call = (json.loads(line) for line in text.splitlines())
    assert auth == {**auth, "user": "u2", "token_exp": claims.exp, "token_id": claims.jti}
    assert call["token"] == call["signature"] == call["message"] == REDACTED
    assert call["args"] == {"identity": REDACTED, "note": REDACTED, "approval": REDACTED}
    assert call["headers"] == [{"Authorization": REDACTED}]
    assert call["tokens_seen"] == [REDACTED]
