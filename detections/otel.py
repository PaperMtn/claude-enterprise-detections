"""Normalise execution-layer OpenTelemetry into one shape.

Part 3 of the series got three different telemetry shapes flowing: Cowork
emits OTel *logs*, Claude Code emits OTel *logs* with a richer event set,
and the Office agents emit OTel *traces* (span trees). Every field name
differs across them.

This module flattens all three into a single :class:`Event` so the
detectors downstream are written once, against one schema, not three times
against three vendors. It is the execution-layer twin of the
``normalise once at ingest`` lesson from Part 2.

Field names map to Anthropic's published telemetry (Cowork monitoring,
Claude Code ``monitoring-usage`` docs, and the Office agents collector).
Where a value needs detail enabled (``OTEL_LOG_TOOL_DETAILS=1``) the input
simply carries it or it does not; nothing here assumes it is present.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class Event:
    """One execution-layer event, normalised across all three surfaces.

    ``surface`` is ``"cowork"``, ``"code"`` or ``"office"``. ``name`` is the
    normalised event name (``user_prompt``, ``tool_result``,
    ``tool_decision``, ``permission_mode_changed``, ``mcp_server_connection``,
    ``plugin_installed``, ``skill_activated``, ``hook_execution_complete``).
    ``target`` carries the file path, URL or command the action touched.
    Anything surface-specific that a detector needs lands in ``extra``.
    """

    surface: str
    name: str
    session_id: str = ""
    prompt_id: str = ""
    sequence: int = 0
    actor: str = ""
    tool_name: str = ""
    mcp_server: str = ""
    mcp_tool: str = ""
    decision: str = ""  # accept | reject | allow | deny
    source: str = ""  # config | hook | user_permanent | user_temporary | auto_accept | ...
    target: str = ""
    extra: dict = field(default_factory=dict)

    # convenience for grouping the correlation runner does
    @property
    def stream_key(self) -> str:
        """The id that ties events from one prompt together. Cowork stamps a
        ``prompt.id``; Claude Code groups by ``session.id``. Fall back to the
        session so nothing is dropped."""
        return self.prompt_id or self.session_id


def normalise(raw: dict) -> Event:
    """Map one raw telemetry record (any of the three shapes) to an Event."""
    surface = raw.get("surface", "")
    if surface == "cowork":
        return _from_cowork(raw)
    if surface == "code":
        return _from_code(raw)
    if surface == "office":
        return _from_office(raw)
    raise ValueError(f"unknown surface: {surface!r} (expected cowork|code|office)")


def _int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _from_cowork(raw: dict) -> Event:
    tp = raw.get("tool_parameters", {}) or {}
    return Event(
        surface="cowork",
        name=raw.get("event", ""),
        session_id=raw.get("session.id", ""),
        prompt_id=raw.get("prompt.id", ""),
        sequence=_int(raw.get("event.sequence")),
        actor=raw.get("user.email", ""),
        tool_name=raw.get("tool_name", ""),
        mcp_server=tp.get("mcp_server_name", "") or raw.get("mcp_server_name", ""),
        mcp_tool=tp.get("mcp_tool_name", "") or raw.get("mcp_tool_name", ""),
        decision=raw.get("decision", "") or raw.get("decision_type", ""),
        source=raw.get("source", "") or raw.get("decision_source", ""),
        target=raw.get("tool_input", "") or raw.get("prompt", ""),
        extra={"host_paths": raw.get("workspace.host_paths", [])},
    )


def _from_code(raw: dict) -> Event:
    tp = raw.get("tool_parameters", {}) or {}
    extra = {
        "from_mode": raw.get("from_mode", ""),
        "to_mode": raw.get("to_mode", ""),
        "server_scope": raw.get("server_scope", ""),
        "marketplace_is_official": str(raw.get("marketplace.is_official", "")).lower(),
        "plugin_name": raw.get("plugin.name", ""),
        "skill_name": raw.get("skill.name", "") or raw.get("skill_name", ""),
        "num_blocking": _int(raw.get("num_blocking"), 0),
    }
    return Event(
        surface="code",
        name=raw.get("event.name", ""),
        session_id=raw.get("session.id", ""),
        prompt_id=raw.get("prompt.id", ""),
        sequence=_int(raw.get("event.sequence")),
        actor=raw.get("user.email", ""),
        tool_name=raw.get("tool_name", ""),
        mcp_server=raw.get("server_name", "") or raw.get("mcp_server.name", "") or tp.get("mcp_server_name", ""),
        mcp_tool=raw.get("mcp_tool.name", "") or tp.get("mcp_tool_name", ""),
        decision=raw.get("decision", ""),
        source=raw.get("source", ""),
        target=tp.get("full_command", "") or tp.get("bash_command", "") or raw.get("file_path", "") or tp.get("file_path", ""),
        extra=extra,
    )


def _from_office(raw: dict) -> Event:
    # The Office agents emit a span tree; agent.tool_execution is the action
    # record. Auto-accept shows up as tool.accept_decision rather than a
    # tool_decision event, so fold it onto a tool_result-shaped Event.
    accept = raw.get("tool.accept_decision", "")
    return Event(
        surface="office",
        name="tool_result" if raw.get("span") == "agent.tool_execution" else raw.get("span", ""),
        session_id=raw.get("session.id", ""),
        prompt_id=raw.get("prompt.id", ""),
        sequence=_int(raw.get("event.sequence")),
        actor=raw.get("user.email", ""),
        tool_name=raw.get("tool.name", ""),
        decision="accept" if accept in ("auto_accept", "manual") else "",
        source=accept,  # manual | auto_accept | deferred
        target=raw.get("tool.input", ""),
        extra={"read_write": raw.get("tool.read_write", "")},
    )


# --- shared signal helpers --------------------------------------------------
#
# Deliberately liberal, like the Part 2 prefilter: a false positive is a
# review, a false negative is a miss. Extend the tables for your environment.

# Secret-bearing file paths. "keys" is broad on purpose; tighten for prod.
SECRET_PATH_RE = re.compile(
    r"(?:\.env\b|id_rsa|\.pem\b|\.ssh/|\.aws/credentials|\.npmrc|keystore"
    r"|/secrets?/|\b(?:secret|credential|password|api[_-]?key|keys?)\b)",
    re.IGNORECASE,
)

# Destructive or attacker-shaped shell.
DESTRUCTIVE_BASH_RE = re.compile(
    r"(rm\s+-rf|\bDROP\s+(DATABASE|TABLE)\b|aws\s+s3\s+rb|git\s+push\b.*--force"
    r"|/dev/tcp/|bash\s+-i|curl\s+[^|]*\|\s*(ba)?sh|wget\s+[^|]*\|\s*(ba)?sh"
    r"|base64\s+-d|:\(\)\s*\{\s*:\|:|chattr\s|history\s+-c)",
    re.IGNORECASE,
)

# Outbound / egress shell.
EGRESS_RE = re.compile(
    r"(curl\b|wget\b|\bgh\s+(gist|repo)\s+create\b|git\s+push\b|scp\b|nc\b|netcat\b)",
    re.IGNORECASE,
)

# MCP tool names that ingest the outside world (issues, tickets, web, mail).
_INGEST_TOOL_RE = re.compile(
    r"^(list_|get_|read_|search|fetch|web|browse|messages?|issues?|tickets?|inbox|mail)",
    re.IGNORECASE,
)
_READ_TOOLS = {"read", "read_file", "cat", "grep", "view"}
_WRITE_TOOLS = {"write", "write_file", "edit", "apply_patch", "create_file"}
_URL_RE = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)


def is_read(ev: Event) -> bool:
    return (
        ev.tool_name.lower() in _READ_TOOLS
        or bool(ev.mcp_tool and _INGEST_TOOL_RE.match(ev.mcp_tool))
        or (ev.surface == "office" and ev.extra.get("read_write") == "read")
    )


def is_untrusted_read(ev: Event) -> bool:
    """A read whose source is outside the operator's trust boundary: an MCP
    server that ingests external content, a URL fetch, or a file outside the
    mounted workspace."""
    if not is_read(ev):
        return False
    if ev.mcp_server and ev.mcp_tool and _INGEST_TOOL_RE.match(ev.mcp_tool):
        return True
    if _URL_RE.search(ev.target):
        return True
    return _outside_workspace(ev)


def is_egress(ev: Event) -> bool:
    if ev.tool_name.lower() == "bash" and EGRESS_RE.search(ev.target):
        return True
    if ev.mcp_tool and re.match(r"^(send|post|create_|upload|email|publish)", ev.mcp_tool, re.I):
        return True
    return False


def is_write(ev: Event) -> bool:
    return ev.tool_name.lower() in _WRITE_TOOLS or (
        ev.surface == "office" and ev.extra.get("read_write") == "write"
    )


def is_sensitive_sink(ev: Event) -> bool:
    """An action that gets data out or changes state: egress, a write, a
    secret-path read, or a send via MCP."""
    return is_egress(ev) or is_write(ev) or reads_secret(ev)


def reads_secret(ev: Event) -> bool:
    return is_read(ev) and bool(SECRET_PATH_RE.search(ev.target))


def is_destructive_bash(ev: Event) -> bool:
    return ev.tool_name.lower() == "bash" and bool(DESTRUCTIVE_BASH_RE.search(ev.target))


def is_high_impact(ev: Event) -> bool:
    """Tools whose auto-approval is worth knowing about."""
    return is_egress(ev) or is_write(ev) or ev.tool_name.lower() == "bash" or bool(ev.mcp_server)


def _outside_workspace(ev: Event) -> bool:
    paths = ev.extra.get("host_paths") or []
    target = ev.target
    if not target or not paths:
        return False
    expanded = target.replace("~", "/home")  # fixtures use ~ for the home dir
    return not any(expanded.startswith(p.replace("~", "/home")) for p in paths)


def domains(command: str) -> list[str]:
    out = []
    for m in _URL_RE.finditer(command):
        host = urlparse(m.group(0)).hostname or ""
        if host:
            out.append(host)
    return out
