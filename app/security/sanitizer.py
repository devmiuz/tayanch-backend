"""Pillar 1 — Input defense (SQLi / XSS) for free-text that reaches storage:
the custom university major, quiz INPUT answers, and interviewer notes.

Defense in depth: the data layer is an in-memory dict (so there is no SQL string
to inject into — values are *data*, never code), and on top of that we neutralise
HTML so a stored payload can never become active markup in the React panel or any
future admin view. We strip control characters, drop tag-looking constructs, and
HTML-escape the remainder.
"""
from __future__ import annotations

import html
import re

_TAG = re.compile(r"<[^>]*>")                       # any <...> construct
_EVENT = re.compile(r"(?i)on\w+\s*=")               # onerror=, onload=, ...
_PROTO = re.compile(r"(?i)(javascript|data|vbscript):")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")  # control chars (keep \t\n\r)


def sanitize_text(value: str, *, max_len: int = 2000) -> str:
    if value is None:
        return ""
    value = _CTRL.sub("", value)[:max_len]
    value = _TAG.sub("", value)        # remove <script>, <img ...>, etc.
    value = _EVENT.sub("", value)      # strip inline event handlers
    value = _PROTO.sub("", value)      # neutralise dangerous URI schemes
    return html.escape(value, quote=True).strip()


def looks_malicious(value: str) -> bool:
    """Cheap heuristic used only for logging/telemetry, never for control flow."""
    lowered = value.lower()
    needles = ("<script", "select ", " union ", "drop table", "../", "onerror=", "javascript:")
    return any(n in lowered for n in needles)
