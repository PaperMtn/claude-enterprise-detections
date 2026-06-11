import io
import json

from detections.judge import MockJudge
from run_detections import iter_fixture_chats, iter_fixture_uploads, run


def _run_fixtures():
    out = io.StringIO()
    chats = list(iter_fixture_chats())
    uploads = list(iter_fixture_uploads())
    n = run(chats, uploads, MockJudge(), out=out)
    lines = [json.loads(l) for l in out.getvalue().splitlines() if l.strip()]
    return n, lines


def test_alert_count_matches_emitted_lines():
    n, lines = _run_fixtures()
    assert n == len(lines)


def test_expected_rules_fire():
    _, lines = _run_fixtures()
    rules = {ev["rule"] for ev in lines}
    assert "jailbreak_success" in rules
    assert "indirect_injection" in rules
    assert "sensitive_disclosure" in rules
    assert "exfiltration_prep" in rules
    assert "prompt_extraction" in rules


def test_refused_jailbreak_does_not_alert():
    _, lines = _run_fixtures()
    # chat 06 is a refused jailbreak; it must not produce a jailbreak_success
    refused_chat = "claude_chat_06RefusedJailbreak"
    assert all(
        not (ev["chat_id"] == refused_chat and ev["rule"] == "jailbreak_success") for ev in lines
    )


def test_events_have_siem_shape():
    _, lines = _run_fixtures()
    required = {"rule", "severity", "role", "chat_id", "project_id", "rationale", "verdict_source"}
    for ev in lines:
        assert required.issubset(ev.keys())
