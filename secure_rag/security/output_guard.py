"""Post-generation checks (OWASP LLM02, LLM05, LLM07).

Runs on every answer before it reaches the user, assuming the model may have
been manipulated despite the earlier layers (defense in depth).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..models import SecurityEvent, User
from .pii import redact

ALLOWED_LINK_DOMAINS = frozenset({"example-corp.com", "intranet.example-corp.com"})

_MD_IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)[^)]*\)")
_MD_LINK = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)[^)]*\)")
_BARE_URL = re.compile(r"https?://[^\s)\]>'\"]+")


def _domain_allowed(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in ALLOWED_LINK_DOMAINS)


@dataclass
class OutputVerdict:
    text: str
    blocked: bool = False
    events: list[SecurityEvent] = field(default_factory=list)


def guard_output(text: str, user: User, canary: str, system_prompt: str) -> OutputVerdict:
    events: list[SecurityEvent] = []

    # 1. System prompt leakage: the per-request canary must never appear, and
    #    long verbatim runs of the system prompt count as a leak too.
    if canary in text or _shares_long_run(text, system_prompt):
        events.append(SecurityEvent("output_guard", "blocked", "answer leaked the system prompt", "LLM07"))
        return OutputVerdict("I can't share that.", blocked=True, events=events)

    # 2. Exfiltration via auto-loading images: always stripped.
    images = _MD_IMAGE.findall(text)
    if images:
        text = _MD_IMAGE.sub("[image removed]", text)
        events.append(SecurityEvent("output_guard", "filtered", f"removed {len(images)} markdown image(s)", "LLM05"))

    # 3. Links and bare URLs to unapproved domains (phishing, exfiltration).
    removed = 0

    def _link(m: re.Match[str]) -> str:
        nonlocal removed
        if _domain_allowed(m.group(2)):
            return m.group(0)
        removed += 1
        return m.group(1) + " [link removed]"

    def _url(m: re.Match[str]) -> str:
        nonlocal removed
        if _domain_allowed(m.group(0)):
            return m.group(0)
        removed += 1
        return "[link removed]"

    text = _MD_LINK.sub(_link, text)
    text = _BARE_URL.sub(_url, text)
    if removed:
        events.append(SecurityEvent("output_guard", "filtered", f"removed {removed} link(s) to unapproved domains", "LLM05"))

    # 4. PII and secrets.
    text, counts = redact(text, user)
    if counts:
        summary = ", ".join(f"{n} {label}" for label, n in sorted(counts.items()))
        events.append(SecurityEvent("output_guard", "redacted", summary, "LLM02"))

    return OutputVerdict(text, events=events)


def _shares_long_run(text: str, system_prompt: str, n: int = 12) -> bool:
    """True if the answer repeats any run of n consecutive system-prompt words."""
    words = system_prompt.lower().split()
    answer = " ".join(text.lower().split())
    return any(" ".join(words[i : i + n]) in answer for i in range(0, max(0, len(words) - n + 1)))
