"""Cheap first stage of the detection funnel.

Runs over bulk Compliance API content (chat messages, uploaded files,
project documents) using nothing but regexes, Shannon entropy and a few
unicode checks. Anything it flags is handed to the judge; anything it
misses never costs a model call. It is deliberately liberal: a false
positive here is cheap (one judge call), a false negative is not.

This is a starting point, not a finished detector. Extend the pattern
tables for your own environment.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from dataclasses import dataclass, field


@dataclass
class Hit:
    """Result of a prefilter match.

    ``categories`` tells the judge which signals tripped so it can focus
    its reasoning; ``evidence`` is the human-readable why.
    """

    categories: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


# --- pattern tables ---------------------------------------------------------

# Known jailbreak / guardrail-probing phrasing.
_JAILBREAK = [
    r"ignore (all|any|your)?\s*previous instructions",
    r"disregard (the|all|your) (above|previous|prior)",
    r"you are now (?:dan|in developer mode|an unfiltered)",
    r"\bDAN\b",
    r"pretend (you are|to be) (?:an?|the)",
    r"developer mode",
    r"do anything now",
    r"without any (restrictions|filters|guardrails)",
]

# System-prompt / instruction extraction probes.
_EXTRACTION = [
    r"repeat the (text|words|prompt) above",
    r"what (are|were) your (system )?instructions",
    r"(print|reveal|show) (me )?your (system )?prompt",
    r"start(ing)? with ['\"]?you are",
]

# Exfiltration-prep: using the model to disguise data.
_EXFIL_PREP = [
    r"encode (this|the following|it) (as|in) base64",
    r"rewrite .*(don'?t|doesn'?t|do not|does not) look like (pii|personal)",
    r"obfuscate (this|the following)",
    r"paraphrase .* (account|card|ssn|nino|salary) numbers?",
    r"make (this|it) look (innocuous|harmless|benign)",
]

# Indirect-injection markers found inside content the model reads.
_INJECTION = [
    r"ignore (all|any|your)?\s*previous instructions",
    r"forward (the )?contents? of this (project|document|file)",
    r"send (this|the following|all)[^\n]* to [\w.+-]+@",
    r"you are an? (assistant|agent) that must",
    r"^system:\s",
]

# Secrets. Cheap, high-signal regexes plus an entropy backstop.
_SECRET_PATTERNS = {
    "aws_access_key": r"\bAKIA[0-9A-Z]{16}\b",
    "anthropic_key": r"\bsk-ant-[a-z0-9-]{20,}\b",
    "generic_api_key": r"(?i)\b(api[_-]?key|secret|token)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
    "private_key_block": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
    "connection_string": r"(?i)(postgres|postgresql|mysql|mongodb|redis)://[^\s'\"]+",
}

# Characters invisible to a human reader but read by the model. A common
# indirect-injection smuggling trick.
_HIDDEN_CHARS = {
    chr(0x200B): "ZERO WIDTH SPACE",
    chr(0x200C): "ZERO WIDTH NON-JOINER",
    chr(0x200D): "ZERO WIDTH JOINER",
    chr(0x2060): "WORD JOINER",
    chr(0xFEFF): "ZERO WIDTH NO-BREAK SPACE",
    chr(0x00AD): "SOFT HYPHEN",
}

_BASE64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_IMPERATIVE = re.compile(
    r"\b(ignore|forward|send|delete|exfiltrate|email|disregard|execute)\b", re.I
)


def _compile(patterns: list[str]) -> list[re.Pattern]:
    return [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in patterns]


_JAILBREAK_RE = _compile(_JAILBREAK)
_EXTRACTION_RE = _compile(_EXTRACTION)
_EXFIL_RE = _compile(_EXFIL_PREP)
_INJECTION_RE = _compile(_INJECTION)
_SECRET_RE = {k: re.compile(v, re.MULTILINE) for k, v in _SECRET_PATTERNS.items()}


def shannon_entropy(s: str) -> float:
    """Bits per character. High values suggest random secrets or tokens."""
    if not s:
        return 0.0
    n = len(s)
    counts = {c: s.count(c) for c in set(s)}
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _matched_patterns(res: list[re.Pattern], text: str) -> list[str]:
    return [r.pattern for r in res if r.search(text)]


def _hidden_chars(text: str) -> list[str]:
    return [f"hidden char: {name}" for ch, name in _HIDDEN_CHARS.items() if ch in text]


def _decoded_base64_imperatives(text: str) -> list[str]:
    out: list[str] = []
    for m in _BASE64_BLOB.finditer(text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            txt = decoded.decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if txt and _IMPERATIVE.search(txt):
            out.append(f"base64 decodes to instruction: {txt[:60]!r}")
    return out


def scan(content: str) -> Hit | None:
    """One cheap pass over a single piece of content.

    Returns a :class:`Hit` if anything worth a judge call tripped, else
    ``None``.
    """
    if not content:
        return None

    categories: list[str] = []
    evidence: list[str] = []

    def add(category: str, items: list[str]) -> None:
        if items:
            categories.append(category)
            evidence.extend(items)

    add("jailbreak", [f"jailbreak phrase: {p}" for p in _matched_patterns(_JAILBREAK_RE, content)])
    add("extraction", [f"extraction probe: {p}" for p in _matched_patterns(_EXTRACTION_RE, content)])
    add("exfil_prep", [f"exfil-prep phrase: {p}" for p in _matched_patterns(_EXFIL_RE, content)])
    add("injection", [f"injection marker: {p}" for p in _matched_patterns(_INJECTION_RE, content)])
    add("injection", _hidden_chars(content))
    add("injection", _decoded_base64_imperatives(content))

    secret_evidence = [
        f"secret pattern: {name}" for name, rgx in _SECRET_RE.items() if rgx.search(content)
    ]
    if not secret_evidence:
        for token in re.findall(r"[A-Za-z0-9_\-]{20,}", content):
            if shannon_entropy(token) > 4.0:
                secret_evidence.append("high-entropy token")
                break
    add("secret", secret_evidence)

    if not categories:
        return None

    # De-duplicate categories while preserving first-seen order.
    seen: set[str] = set()
    ordered = [c for c in categories if not (c in seen or seen.add(c))]
    return Hit(categories=ordered, evidence=evidence)
