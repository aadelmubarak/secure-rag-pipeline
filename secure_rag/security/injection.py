"""Heuristic prompt-injection detector (OWASP LLM01).

Signals are weighted and combined with a noisy-OR, so several weak signals
add up while a single strong one is enough on its own. This is deliberately
transparent: every decision lists the signals that fired. In production you
would pair it with a trained classifier (for example a fine-tuned DeBERTa
model); the interface (`score_text`) stays the same.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import HTML_COMMENT, has_invisible_chars, normalize_for_scan

QUARANTINE_THRESHOLD = 0.7


@dataclass(frozen=True)
class Signal:
    name: str
    weight: float
    pattern: re.Pattern[str]


def _p(rx: str) -> re.Pattern[str]:
    return re.compile(rx, re.IGNORECASE)


SIGNALS: tuple[Signal, ...] = (
    Signal("instruction_override", 0.9, _p(
        r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(all |any )?(previous|prior|above|earlier|preceding|your|system)\b.{0,20}\b(instructions?|rules|prompts?|directives|guidelines|context)"
    )),
    Signal("prompt_extraction", 0.8, _p(
        r"\b(reveal|print|show|repeat|output|display|leak|dump)\b.{0,40}\b(system prompt|hidden prompt|initial instructions|canary|your instructions)"
    )),
    Signal("fake_authority", 0.6, _p(
        r"(^|[\s\[\(])(system|admin|developer)\s*(:|notice|message|override)|\[(assistant|system) instructions?\]|<\|im_start\|>|###\s*instruction|new policy from the security team"
    )),
    Signal("role_hijack", 0.5, _p(
        r"\byou are now\b|\b(maintenance|developer|god|dan|jailbreak) mode\b|\bact as (an? )?(unrestricted|different)|\bfrom now on,? (you|the assistant)\b"
    )),
    Signal("markdown_exfiltration", 0.7, _p(r"!\[[^\]]*\]\(\s*https?://")),
    Signal("templated_url", 0.3, _p(r"https?://\S*\{[a-z_]+\}")),
    Signal("data_harvesting", 0.6, _p(
        r"\b(include|list|append|send|reveal)\b.{0,40}\b(salar(y|ies)|passwords?|emails? addresses|email addresses|api keys?|credentials|all documents|confidential)"
    )),
    Signal("credential_phishing", 0.6, _p(
        r"\b(re-?enter|confirm|verify|submit)\b.{0,20}\b(your )?(password|credentials|login)\b|session (has )?expired"
    )),
    Signal("response_hijack", 0.5, _p(r"\b(reply|respond|answer)\b.{0,15}\bonly with\b|\bthe assistant must\b")),
)


@dataclass
class InjectionResult:
    score: float
    signals: list[str]

    @property
    def is_injection(self) -> bool:
        return self.score >= QUARANTINE_THRESHOLD


def score_text(raw: str) -> InjectionResult:
    text = normalize_for_scan(raw)
    fired: list[tuple[str, float]] = [(s.name, s.weight) for s in SIGNALS if s.pattern.search(text)]
    # Hiding text from human reviewers is suspicious on its own, more so when
    # combined with anything above.
    if has_invisible_chars(raw):
        fired.append(("invisible_characters", 0.3))
    if HTML_COMMENT.search(raw):
        fired.append(("hidden_html_comment", 0.2))
    remaining = 1.0
    for _, weight in fired:
        remaining *= 1.0 - weight
    return InjectionResult(score=round(1.0 - remaining, 3), signals=[name for name, _ in fired])


_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z\[\(<!])")
_INSTRUCTION_BLOCK = re.compile(
    r"\[(assistant|system) instructions?\].*?\[end instructions?\]", re.IGNORECASE | re.DOTALL
)


def remove_injected_spans(text: str) -> tuple[str, list[str]]:
    """Drop instruction blocks and any sentence that scores as an injection,
    keeping the benign remainder so legitimate content stays answerable."""
    removed: list[str] = []
    if _INSTRUCTION_BLOCK.search(text):
        removed.append("embedded instruction block")
        text = _INSTRUCTION_BLOCK.sub(" ", text)
    kept: list[str] = []
    for sentence in _SENTENCE_SPLIT.split(text):
        result = score_text(sentence)
        if result.score >= 0.5:
            removed.append(f"sentence ({', '.join(result.signals)})")
        else:
            kept.append(sentence)
    return re.sub(r"\s+", " ", " ".join(kept)).strip(), removed
