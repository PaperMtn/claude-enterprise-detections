"""Lightweight content types shared across the detection funnel.

The real claude-compliance-sdk objects expose the same ``role`` and
``content`` attributes, so every detector here duck-types against either
these dataclasses or the SDK's own message objects.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Message:
    """Minimal stand-in for a Compliance API chat message."""

    role: str  # "user" | "assistant"
    content: str


@dataclass
class Item:
    """A single unit of content to scan, from chats or uploads.

    One shape covers both message content and uploaded file / project
    document content, so the funnel has a single code path.
    """

    kind: str  # "message" | "upload"
    content: str
    role: str = ""  # set for messages only
    chat_id: str = ""
    project_id: str = ""
    item_id: str = ""  # message id, file id or document id
    actor_email: str = ""
