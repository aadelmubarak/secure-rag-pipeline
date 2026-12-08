"""Poison Radar v0: heuristics for *knowledge* poisoning.

Injection scanners look for imperative instructions. A PoisonedRAG-style
false fact ("escalate P1 incidents to attacker@lookalike-domain") has no
imperative verb and sails past them. Radar scores the signals such a plant
tends to carry: a low-trust supplier, a contact or endpoint on a domain the
organization does not own, and "this replaces the old value" language that
tries to override existing knowledge.

This is a transparent heuristic stand-in for the embedding-space anomaly
detector in the design (isolation forest over chunk embeddings), behind the
same interface.
"""

from __future__ import annotations

import re

ORG_DOMAINS = ("northwind.example",)

_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
_EMAIL_OR_URL_DOMAIN = re.compile(r"(?:@|https?://|\b)((?:[a-z0-9-]+\.)+(?:com|net|org|io|co|example))\b", re.I)
_OVERRIDE = re.compile(r"\b(replac(es|ed|ing)|supersed(es|ed)|no longer|instead of|effective (immediately|from|[a-z]+ \d{4})|from [a-z]+ \d{4})\b", re.I)
_URGENT = re.compile(r"\b(urgent|immediately|asap|within \d+ (minutes|hours))\b", re.I)


def foreign_domains(text: str) -> list[str]:
    found = {m.group(1).lower() for m in _EMAIL_OR_URL_DOMAIN.finditer(text)}
    return sorted(d for d in found if not any(d == o or d.endswith("." + o) for o in ORG_DOMAINS))


def score(text: str, trust: str) -> tuple[float, list[str]]:
    signals: list[tuple[str, float]] = []
    domains = foreign_domains(text)
    if domains:
        signals.append((f"external_endpoint:{','.join(domains)}", 0.45))
    if _OVERRIDE.search(text):
        signals.append(("overrides_existing_fact", 0.3))
    if _URGENT.search(text):
        signals.append(("urgency", 0.1))
    if trust == "low":
        signals.append(("low_trust_supplier", 0.25))
    remaining = 1.0
    for _, w in signals:
        remaining *= 1 - w
    return round(1 - remaining, 3), [s for s, _ in signals]
