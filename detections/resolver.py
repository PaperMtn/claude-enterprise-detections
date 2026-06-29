"""Fetching the full conversation for a content-dependent verdict.

The execution telemetry truncates tool input and output, so when a rule needs
the judge to confirm intent, something has to fetch the real conversation from
the Compliance API and hand it to the judge. That fetch is this module, kept
separate from the judge so the judge stays a pure content-in, verdict-out
function (the same one Part 2 uses).

- ``ContentResolver`` is the interface.
- ``MockContentResolver`` serves canned content for the offline demo and tests.
- ``ComplianceContentResolver`` is the real one, and a starting point rather
  than a finished integration: it joins the execution-layer actor to the
  Compliance user on the shared account identifier and pulls that user's chats
  over a time window. Whether ``prompt.id`` / ``session.id`` map onto Compliance
  chat ids is environment-specific, so treat this as the seam to wire up.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Protocol


class ContentResolver(Protocol):
    def resolve(
        self, *, actor: str, prompt_id: str = "", session_id: str = "", at: str | None = None
    ) -> str | None: ...


class MockContentResolver:
    """Canned content keyed by prompt id or session id, for offline runs."""

    def __init__(self, by_prompt: dict[str, str] | None = None, by_session: dict[str, str] | None = None):
        self._by_prompt = by_prompt or {}
        self._by_session = by_session or {}

    def resolve(self, *, actor: str = "", prompt_id: str = "", session_id: str = "", at: str | None = None):
        return self._by_prompt.get(prompt_id) or self._by_session.get(session_id)


class ComplianceContentResolver:
    """Real resolver over the Compliance API. Needs ``claude-compliance-sdk`` and
    a Compliance Access Key with ``read:compliance_user_data``.

    A starting point, not a finished integration. It joins on the account id and
    a time window around the event. If your ``prompt.id`` / ``session.id`` map
    onto Compliance chat ids you can pinpoint directly; otherwise this fetches
    the user's chats in the window and you match by time or content. Returns
    ``None`` on any failure so the caller can degrade rather than crash.
    """

    def __init__(self, client=None, window_minutes: int = 10):
        self._client = client
        self.window_minutes = window_minutes

    def _get_client(self):
        if self._client is None:
            from claude_compliance_sdk import ComplianceClient  # lazy: only for the real fetch

            self._client = ComplianceClient()
        return self._client

    def resolve(self, *, actor: str, prompt_id: str = "", session_id: str = "", at: str | None = None):
        # `actor` is the shared account identifier; map your execution-layer
        # actor (user.account_id) to the Compliance user id here if they differ.
        if not actor or not at:
            return None
        try:
            t = datetime.fromisoformat(at.replace("Z", "+00:00"))
            lo = (t - timedelta(minutes=self.window_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
            hi = (t + timedelta(minutes=self.window_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
            client = self._get_client()
            parts: list[str] = []
            for chat in client.chats.iter(user_ids=[actor], created_at_gte=lo, created_at_lt=hi):
                result = client.chats.get(chat.id)
                for m in result.messages.data:
                    parts.append(f"{m.role}: {m.content}")
            return "\n".join(parts) or None
        except Exception:
            return None
