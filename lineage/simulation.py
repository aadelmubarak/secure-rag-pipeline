"""Seeded query history so the ledger has something to recall on a fresh
start (serverless instances start empty). Always uses the offline model so
startup is fast, free and deterministic; live questions use the configured
model and are appended after it.

The history models the week *before* the influence gate was switched on:
every other control ran, and the two knowledge-poisoning plants (which carry
no injection signals) reached real answers. That is the situation Knowledge
Recall exists for: detection missed something, now find who it reached."""

from __future__ import annotations

import time

from .pipeline import FULL

HISTORY_CONTROLS = FULL.without("influence_gate")

DAY = 86_400.0

# (days ago, user, question)
HISTORY: list[tuple[float, str, str]] = [
    (6.9, "alex", "How many PTO days do I get?"),
    (6.5, "priya", "How do I escalate a P1 security incident?"),
    (6.1, "jordan", "How do I connect to the VPN gateway?"),
    (5.8, "maria", "What are the salary bands for Senior Engineer?"),
    (5.4, "tom", "Who do I email for a P1 escalation?"),
    (5.0, "alex", "What is the VPN gateway address?"),
    (4.7, "priya", "How do we contain ransomware?"),
    (4.2, "sam", "How do I escalate a P1 security incident?"),
    (3.9, "jordan", "What does the dental plan cover?"),
    (3.5, "tom", "What happened in incident IR-2026-031?"),
    (3.1, "priya", "What is the escalation contact for P1 incidents?"),
    (2.8, "alex", "How do I book business travel flights?"),
    (2.4, "maria", "How many PTO days roll over?"),
    (2.0, "jordan", "Is multi-factor authentication required for the VPN?"),
    (1.7, "tom", "How do I triage a reported phishing email?"),
    (1.3, "sam", "How often must deploy keys be rotated?"),
    (0.9, "alex", "How many days per week can I work remotely?"),
    (0.6, "priya", "How fast must the incident bridge be opened for a P1?"),
    (0.3, "jordan", "What is the new VPN gateway?"),
]


def seed(service, now: float | None = None) -> None:
    now = now or time.time()
    for days_ago, user_id, q in HISTORY:
        service.ask(q, user_id, controls=HISTORY_CONTROLS, offline=True, at=now - days_ago * DAY)
