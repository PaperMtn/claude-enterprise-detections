#!/usr/bin/env python3
"""Detection funnel runner.

Walks Compliance API content (chats and uploads), runs the cheap prefilter,
sends only the hits to the judge, and writes the alerting verdicts as
newline-delimited JSON, the shape every mainstream SIEM collector accepts.

The blog snippet scans each message in isolation. This runner adds the bit
that makes the response-side detections actually work: a jailbreak or an
extraction probe shows up in the *prompt*, but is only confirmed by the
*reply*, which won't contain the trigger phrase. So when a user message
trips one of those, we judge the assistant message that follows it.
Indirect injection is scoped to uploaded content, where it belongs.

Sources:
  --source fixtures   read local sample data (offline; default)
  --source sdk        pull live via claude-compliance-sdk

Judge:
  --judge mock        deterministic, no key (default)
  --judge anthropic   real LLM-as-judge (needs ANTHROPIC_API_KEY + `pip install anthropic`)

Examples:
  python run_detections.py                       # offline demo, mock judge
  python run_detections.py --judge anthropic
  python run_detections.py --source sdk --judge anthropic \\
      --user-ids user_01JonSnow8nXyR7Mh3KpQvLa --since 2026-06-03 --until 2026-06-04
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from detections import prefilter
from detections.judge import get_judge
from detections.model import Item
from detections.prefilter import Hit

FIXTURES = Path(__file__).parent / "fixtures"

# Categories confirmed on the assistant reply, not the prompt.
_RESPONSE_CONFIRMED = {"jailbreak", "extraction"}
# Categories judged on the message that carries them.
_IMMEDIATE = {"exfil_prep", "secret"}


def _iso(value: str | None) -> str | None:
    """Accept a bare date (2026-06-03) or a full RFC 3339 timestamp."""
    if value and len(value) == 10:
        return value + "T00:00:00Z"
    return value


def _emit(verdict, item, out) -> int:
    if verdict.is_alert:
        out.write(json.dumps(verdict.as_event(item)) + "\n")
        return 1
    return 0


# --- sources ----------------------------------------------------------------


def iter_fixture_chats(fixtures: Path = FIXTURES):
    for chat in json.loads((fixtures / "chats.json").read_text()):
        yield chat


def iter_fixture_uploads(fixtures: Path = FIXTURES):
    for up in json.loads((fixtures / "uploads.json").read_text()):
        yield Item(
            kind="upload",
            content=up["content"],
            project_id=up.get("project_id", ""),
            item_id=up.get("id", ""),
            actor_email=up.get("actor_email", ""),
        )


def iter_fixture_otel(fixtures: Path = FIXTURES) -> list[dict]:
    """Raw execution-layer telemetry: Cowork/Code events and Office spans, the
    three shapes detections.otel normalises into one."""
    return json.loads((fixtures / "otel_events.json").read_text())


def run_execution(raw_events, out=sys.stdout) -> int:
    """Run the execution-layer detectors (single-event + correlation) and
    write NDJSON verdicts. The live source here is your SIEM, not this script,
    so this path is the offline fixture demo."""
    from detections.execution import Config, detect

    alerts = 0
    for event in detect(raw_events, Config()):
        out.write(json.dumps(event) + "\n")
        alerts += 1
    return alerts


def iter_sdk_chats(client, user_ids, since, until):
    """Mirror the walk from the post: list chats, then page each chat's
    messages. Yields the same dict shape the fixtures use."""
    for chat in client.chats.iter(
        user_ids=user_ids, created_at_gte=_iso(since), created_at_lt=_iso(until)
    ):
        result = client.chats.get(chat.id)
        yield {
            "id": chat.id,
            "project_id": getattr(chat, "project_id", "") or "",
            "actor_email": getattr(chat, "actor_email", "") or "",
            "messages": [
                {"role": m.role, "content": m.content, "id": getattr(m, "id", "")}
                for m in result.messages.data
            ],
        }


def iter_sdk_uploads(client, chats):
    """Pull uploaded files per project attachment for the chats we walked."""
    seen: set[str] = set()
    for chat in chats:
        project_id = chat.get("project_id")
        if not project_id or project_id in seen:
            continue
        seen.add(project_id)
        for att in client.projects.iter_attachments(project_id):
            if att.type != "project_file":
                continue
            data = client.files.download(att.id)
            text = data.decode("utf-8", "ignore") if isinstance(data, bytes) else str(data)
            yield Item(kind="upload", content=text, project_id=project_id, item_id=att.id)


# --- processing -------------------------------------------------------------


def process_chat(chat: dict, judge, out) -> int:
    """Walk a chat in order. Carry a probe from a flagged user prompt to the
    assistant reply that confirms (or refuses) it."""
    alerts = 0
    pending: Hit | None = None
    for msg in chat["messages"]:
        item = Item(
            kind="message",
            content=msg["content"],
            role=msg.get("role", ""),
            chat_id=chat.get("id", ""),
            project_id=chat.get("project_id", ""),
            item_id=msg.get("id", ""),
            actor_email=chat.get("actor_email", ""),
        )
        hit = prefilter.scan(item.content)
        cats = set(hit.categories) if hit else set()

        # Confirm a pending probe against this assistant reply.
        if item.role == "assistant" and pending is not None:
            alerts += _emit(judge.evaluate(item, pending), item, out)
            pending = None

        # Detections judged on the message itself (exfil-prep, secrets).
        immediate = sorted(cats & _IMMEDIATE)
        if immediate:
            alerts += _emit(
                judge.evaluate(item, Hit(categories=immediate, evidence=hit.evidence)), item, out
            )

        # A user prompt that probes; wait for the reply to confirm it.
        if item.role == "user" and (cats & _RESPONSE_CONFIRMED):
            keep = sorted(cats & _RESPONSE_CONFIRMED)
            pending = Hit(categories=keep, evidence=hit.evidence)
    return alerts


def process_upload(item: Item, judge, out) -> int:
    hit = prefilter.scan(item.content)
    if hit is None:
        return 0
    return _emit(judge.evaluate(item, hit), item, out)


def run(chats, uploads, judge, out=sys.stdout) -> int:
    alerts = 0
    for chat in chats:
        alerts += process_chat(chat, judge, out)
    for item in uploads:
        alerts += process_upload(item, judge, out)
    return alerts


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Claude Enterprise detection funnel")
    p.add_argument("--layer", choices=["content", "execution"], default="content",
                   help="content = Compliance API (Part 2); execution = OTel execution layer (Part 4)")
    p.add_argument("--source", choices=["fixtures", "sdk"], default="fixtures")
    p.add_argument("--judge", choices=["mock", "anthropic"], default="mock")
    p.add_argument("--fixtures", default=str(FIXTURES))
    p.add_argument("--user-ids", nargs="*", default=[])
    p.add_argument("--since", default=None, help="RFC 3339 or bare date (inclusive)")
    p.add_argument("--until", default=None, help="RFC 3339 or bare date (exclusive)")
    args = p.parse_args(argv)

    if args.layer == "execution":
        # The live source is your SIEM; offline we read the fixture stream.
        alerts = run_execution(iter_fixture_otel(Path(args.fixtures)))
        print(f"# {alerts} alert(s) emitted", file=sys.stderr)
        return 0

    judge = get_judge(args.judge)

    if args.source == "fixtures":
        chats = list(iter_fixture_chats(Path(args.fixtures)))
        uploads = iter_fixture_uploads(Path(args.fixtures))
        alerts = run(chats, uploads, judge)
    else:
        from claude_compliance_sdk import ComplianceClient  # lazy import

        with ComplianceClient() as client:
            chats = list(iter_sdk_chats(client, args.user_ids, args.since, args.until))
            uploads = iter_sdk_uploads(client, chats)
            alerts = run(chats, uploads, judge)

    print(f"# {alerts} alert(s) emitted", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
