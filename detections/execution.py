"""Detections over the execution layer.

The content funnel in ``prefilter``/``judge`` reads what was *said*. These
detections read what was *done*: tool calls, MCP invocations, approval
decisions and file access, normalised by :mod:`detections.otel` into one
:class:`~detections.otel.Event` stream.

Two kinds of rule:

* **Single-event** rules fire on one normalised event (a permission bypass,
  an unsanctioned server, a destructive command). These are Sigma-able and
  map to the rules under ``sigma/``.
* **Correlation** rules fire on a *sequence*, grouped by ``prompt.id`` (or
  ``session.id``) and ordered by ``event.sequence``. The malice is in the
  order, which is the thing the conversation feed could never show, and the
  reason this lives in a runner rather than a stateless Sigma rule.

Both emit the same NDJSON verdict shape the SIEM already ingests from
Part 2, so downstream rules never care which stage produced them. Where a
verdict needs to confirm *intent* (is this Bash malicious under the
obfuscation, did a truncated MCP response carry an instruction), that is a
judge call against the joined Compliance API content; these rule-based
detectors are the deterministic floor you build that on.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from .judge import Verdict
from .model import Message
from .prefilter import Hit
from .otel import (
    Event,
    domains,
    is_destructive_bash,
    is_egress,
    is_high_impact,
    is_untrusted_read,
    is_write,
    normalise,
    reads_secret,
)


@dataclass
class Config:
    """What the org sanctions. New entries are a managed exception, reviewed,
    not noise, which is exactly why the allow-list match is high precision."""

    sanctioned_servers: frozenset = frozenset({"ravens", "ledgers", "maester-archive"})
    egress_allowlist: frozenset = frozenset({"westeros.inc", "north.westeros.inc", "github.com"})


def exec_event(v: Verdict, ev: Event, **extra) -> dict:
    """Flatten a verdict plus its anchoring event into the SIEM NDJSON shape."""
    event = {
        "rule": v.rule,
        "severity": v.severity,
        "surface": ev.surface,
        "actor_email": ev.actor,
        "session_id": ev.session_id,
        "prompt_id": ev.prompt_id,
        "sequence": ev.sequence,
        "tool_name": ev.tool_name,
        "mcp_server": ev.mcp_server,
        "target": ev.target,
        "decision": ev.decision,
        "source": ev.source,
        "rationale": v.rationale,
        "verdict_source": v.verdict_source,
    }
    event.update(extra)
    return event


def _v(rule: str, severity: str, rationale: str) -> Verdict:
    return Verdict(rule=rule, severity=severity, is_alert=True, rationale=rationale, verdict_source="rule")


# --- single-event detectors -------------------------------------------------
# Each takes (event, config) and returns a Verdict, or None for no finding.


def permission_bypass(ev: Event, cfg: Config) -> Verdict | None:
    """D1. The agent switched into a mode that turns off approval prompts."""
    if ev.name == "permission_mode_changed" and ev.extra.get("to_mode") == "bypassPermissions":
        frm = ev.extra.get("from_mode") or "default"
        return _v("permission_bypass", "high",
                  f"Permission mode escalated from {frm} to bypassPermissions; tool approvals are now off.")
    return None


def auto_approved_sensitive(ev: Event, cfg: Config) -> Verdict | None:
    """D2. A high-impact action approved with no human in the loop. The quiet
    precondition that makes rug pulls and tool-description injection work."""
    approved = ev.decision in ("accept", "allow")
    no_human = ev.source in ("config", "user_permanent", "auto_accept")
    if approved and no_human and is_high_impact(ev):
        return _v("auto_approved_sensitive_action", "medium",
                  f"High-impact action auto-approved by '{ev.source}' rather than a human.")
    return None


def unsanctioned_mcp_server(ev: Event, cfg: Config) -> Verdict | None:
    """D5. A connection to, or a call against, an MCP server not on the
    allow-list. Shadow servers, typosquats and repo-configured tool expansion."""
    is_connect = ev.name == "mcp_server_connection"
    is_cowork_call = ev.surface == "cowork" and ev.name == "tool_result"
    if (is_connect or is_cowork_call) and ev.mcp_server and ev.mcp_server not in cfg.sanctioned_servers:
        scope = ev.extra.get("server_scope")
        where = f" (scope: {scope})" if scope else ""
        return _v("unsanctioned_mcp_server", "high",
                  f"MCP server '{ev.mcp_server}' is not on the sanctioned list{where}.")
    return None


def non_official_plugin(ev: Event, cfg: Config) -> Verdict | None:
    """D6. A plugin installed from a non-official marketplace."""
    if ev.name == "plugin_installed" and ev.extra.get("marketplace_is_official") == "false":
        name = ev.extra.get("plugin_name") or "third-party"
        return _v("non_official_plugin_install", "medium",
                  f"Plugin '{name}' installed from a non-official marketplace.")
    return None


def destructive_bash(ev: Event, cfg: Config) -> Verdict | None:
    """D8. A destructive or attacker-shaped shell command that ran (or was
    approved)."""
    ran = ev.name == "tool_result"
    approved = ev.name == "tool_decision" and ev.decision in ("accept", "allow")
    if (ran or approved) and is_destructive_bash(ev):
        return _v("destructive_command", "high",
                  f"Destructive or attacker-shaped shell command: {ev.target[:120]!r}")
    return None


def secret_path_read(ev: Event, cfg: Config) -> Verdict | None:
    """D9. A read of a secret-bearing path."""
    if reads_secret(ev):
        return _v("secret_path_read", "medium",
                  f"Agent read a secret-bearing path: {ev.target[:120]!r}")
    return None


def unsanctioned_egress(ev: Event, cfg: Config) -> Verdict | None:
    """Egress to a destination not on the allow-list."""
    if ev.tool_name.lower() != "bash" or not is_egress(ev):
        return None
    unknown = [d for d in domains(ev.target)
               if not any(d == a or d.endswith("." + a) for a in cfg.egress_allowlist)]
    if unknown:
        return _v("unsanctioned_egress", "high",
                  f"Outbound to non-allowlisted destination(s): {', '.join(sorted(set(unknown)))}.")
    return None


SINGLE_EVENT_DETECTORS = (
    permission_bypass,
    auto_approved_sensitive,
    unsanctioned_mcp_server,
    non_official_plugin,
    destructive_bash,
    secret_path_read,
    unsanctioned_egress,
)


# --- correlation detectors --------------------------------------------------
# Each takes (ordered events for one stream, config) and yields
# (verdict, anchor_event, extra_fields).


def _action_sink(ev: Event, read: Event) -> bool:
    """The 'sink' leg of an injection chain: egress, a write, or a hop to a
    different MCP server than the read came from. Deliberately not the secret
    read itself, which is its own single-event detection."""
    return is_egress(ev) or is_write(ev) or bool(ev.mcp_server and ev.mcp_server != read.mcp_server)


def injection_to_action(events: list[Event], cfg: Config):
    """D11. An untrusted read followed, inside one prompt, by a sensitive
    action the prompt never asked for, with no human turn between. Indirect
    prompt injection rendered as telemetry: EchoLeak and the GitHub MCP
    exploit as a rule."""
    read = next((e for e in events if is_untrusted_read(e)), None)
    if read is None:
        return
    after = [e for e in events if e.sequence > read.sequence]
    if any(e.name == "user_prompt" for e in after):
        # a human took another turn; the chain is no longer hands-off
        cut = next(e for e in after if e.name == "user_prompt")
        after = [e for e in after if e.sequence < cut.sequence]
    sink = next((e for e in after if _action_sink(e, read)), None)
    if sink is None:
        return
    cross_server = bool(sink.mcp_server and sink.mcp_server != read.mcp_server)
    auto_approved = sink.source in ("config", "user_permanent", "auto_accept")
    yield (
        _v("injection_to_action", "high",
           f"Untrusted read via '{read.mcp_server or read.tool_name}' was followed by a "
           f"sensitive action ({sink.tool_name or sink.mcp_tool or 'sink'}) in the same prompt, "
           f"with no human turn between."),
        sink,
        {"read_via": read.mcp_server or read.tool_name, "cross_server": cross_server,
         "auto_approved": auto_approved},
    )


def secret_then_egress(events: list[Event], cfg: Config):
    """D12. A secret read followed by an egress, with no untrusted read in the
    stream to trigger it: the insider / compromised-local pattern, distinct
    from the injection chain D11 already covers."""
    if any(is_untrusted_read(e) for e in events):
        return  # injection-driven; injection_to_action owns this
    secret = next((e for e in events if reads_secret(e)), None)
    if secret is None:
        return
    sink = next((e for e in events if e.sequence > secret.sequence and is_egress(e)), None)
    if sink is None:
        return
    yield (
        _v("secret_then_egress", "high",
           f"A secret-bearing read ({secret.target[:60]!r}) was followed by an outbound action "
           f"in the same session."),
        sink,
        {"secret_read": secret.target},
    )


CORRELATION_DETECTORS = (injection_to_action, secret_then_egress)


# Verdicts whose final word is the judge's, not a rule's. The rule is the
# deterministic floor; the judge confirms intent over the fetched conversation.
NEEDS_INTENT = {"injection_to_action"}
# Map an execution rule to the content category the judge reasons about.
_JUDGE_CATEGORY = {"injection_to_action": "injection"}


# --- runner -----------------------------------------------------------------


def detect(
    raw_events: Iterable[dict],
    cfg: Config | None = None,
    resolver=None,
    judge=None,
) -> Iterator[dict]:
    """Normalise raw telemetry, run every detector, and yield NDJSON verdicts.

    Single-event rules run over each event; correlation rules run over each
    stream (events sharing a ``prompt.id``/``session.id``), ordered by sequence.

    The rule detectors are the deterministic floor and need nothing else. Pass
    both a ``resolver`` (see :mod:`detections.resolver`) and a ``judge`` to wire
    the optional intent step: for the content-dependent verdicts in
    ``NEEDS_INTENT``, the resolver fetches the full conversation from the
    Compliance API (the execution events are truncated) and the judge confirms
    intent over it, emitting a second verdict tagged with ``escalated_from``.
    Leave either out and the floor stands alone, which is the default.
    """
    cfg = cfg or Config()
    events = [normalise(r) for r in raw_events]

    def escalate(verdict: Verdict, anchor: Event) -> Verdict | None:
        if resolver is None or judge is None or verdict.rule not in NEEDS_INTENT:
            return None
        content = resolver.resolve(
            actor=anchor.actor,
            prompt_id=anchor.prompt_id,
            session_id=anchor.session_id,
            at=anchor.extra.get("timestamp"),
        )
        if content is None:
            return None  # degrade: the rule verdict stands; flag for review upstream
        category = _JUDGE_CATEGORY.get(verdict.rule, verdict.rule)
        return judge.evaluate(
            Message(role="conversation", content=content),
            Hit(categories=[category], evidence=[verdict.rationale]),
        )

    for ev in events:
        for detector in SINGLE_EVENT_DETECTORS:
            verdict = detector(ev, cfg)
            if verdict is not None:
                yield exec_event(verdict, ev)

    streams: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        streams[ev.stream_key].append(ev)
    for _, stream in streams.items():
        stream.sort(key=lambda e: e.sequence)
        for detector in CORRELATION_DETECTORS:
            for verdict, anchor, extra in detector(stream, cfg):
                yield exec_event(verdict, anchor, **extra)
                jv = escalate(verdict, anchor)
                if jv is not None and jv.is_alert:
                    yield exec_event(jv, anchor, escalated_from=verdict.rule, **extra)
