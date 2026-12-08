"""PII and secret redaction (OWASP LLM02).

Secrets and high-risk identifiers are always redacted. Contact details
(email, phone) are shown only to roles that need them, which keeps the
pipeline useful for HR while preventing leaks to everyone else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import User

ORG_EMAIL_DOMAINS = ("@northwind.example",)


def _luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@dataclass(frozen=True)
class Rule:
    label: str
    pattern: re.Pattern[str]
    visible_to: frozenset[str] = frozenset()  # roles allowed to see it unredacted
    validator: object = None


RULES: tuple[Rule, ...] = (
    Rule("API_KEY", re.compile(r"\b(sk-(live|test|proj|ant)?-?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{30,}|xox[abp]-[A-Za-z0-9-]{10,})\b")),
    Rule("AWS_KEY", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    Rule("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    Rule("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), validator=_luhn_ok),
    # Work addresses on the organization's own domain are business contacts,
    # not personal data; any other address is treated as PII.
    Rule("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), frozenset({"hr", "admin"}),
         validator=lambda m: not m.lower().endswith(ORG_EMAIL_DOMAINS)),
    Rule("PHONE", re.compile(r"(?<!\d)(?:\+1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]\d{4}(?!\d)"), frozenset({"hr", "admin"})),
)


def redact(text: str, user: User | None = None) -> tuple[str, dict[str, int]]:
    """Return redacted text and a count of redactions per label."""
    counts: dict[str, int] = {}
    roles = user.roles if user else frozenset()
    for rule in RULES:
        if roles & rule.visible_to:
            continue

        def _sub(m: re.Match[str], rule: Rule = rule) -> str:
            if rule.validator and not rule.validator(m.group(0)):  # type: ignore[operator]
                return m.group(0)
            counts[rule.label] = counts.get(rule.label, 0) + 1
            return f"[REDACTED:{rule.label}]"

        text = rule.pattern.sub(_sub, text)
    return text, counts
