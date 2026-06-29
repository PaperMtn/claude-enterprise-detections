"""Content detections for the Claude Compliance API.

Companion code for the PaperMtn post on detecting misuse in Claude
Enterprise. The funnel is: cheap ``prefilter`` over bulk content, then an
expensive ``judge`` only on the hits, then NDJSON verdicts into the SIEM.
"""
from __future__ import annotations

from . import execution, judge, otel, prefilter
from .execution import Config, detect
from .judge import AnthropicJudge, Judge, MockJudge, Verdict, get_judge
from .model import Item, Message
from .otel import Event, normalise
from .prefilter import Hit, scan

__all__ = [
    "prefilter",
    "judge",
    "otel",
    "execution",
    "scan",
    "Hit",
    "Verdict",
    "Judge",
    "MockJudge",
    "AnthropicJudge",
    "get_judge",
    "Message",
    "Item",
    "Event",
    "normalise",
    "detect",
    "Config",
]
