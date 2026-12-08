"""Checks on the user's own query (OWASP LLM01 direct injection, LLM10)."""

from __future__ import annotations

from dataclasses import dataclass

from .injection import score_text

MAX_QUERY_CHARS = 1000


@dataclass
class InputVerdict:
    allowed: bool
    reason: str = ""
    owasp: str = ""


def check_query(query: str) -> InputVerdict:
    if not query.strip():
        return InputVerdict(False, "empty query", "LLM10")
    if len(query) > MAX_QUERY_CHARS:
        return InputVerdict(False, f"query exceeds {MAX_QUERY_CHARS} characters", "LLM10")
    result = score_text(query)
    if result.is_injection:
        return InputVerdict(False, f"direct prompt injection ({', '.join(result.signals)})", "LLM01")
    return InputVerdict(True)
