"""Plain data types shared across the pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class User:
    """The caller. Roles decide which documents they may retrieve."""

    user_id: str
    roles: frozenset[str]

    @classmethod
    def of(cls, user_id: str, *roles: str) -> "User":
        return cls(user_id=user_id, roles=frozenset(roles))


@dataclass
class Document:
    id: str
    title: str
    source: str
    text: str
    allowed_roles: list[str]


@dataclass
class Chunk:
    """A retrievable slice of a document. Access labels travel with the chunk,
    so authorization can be enforced after retrieval, not just at ingest."""

    chunk_id: str
    doc_id: str
    title: str
    source: str
    text: str
    allowed_roles: frozenset[str]
    injection_score: float = 0.0
    injection_signals: list[str] = field(default_factory=list)
    sanitized: bool = False

    @property
    def quarantined(self) -> bool:
        from .security.injection import QUARANTINE_THRESHOLD

        return self.injection_score >= QUARANTINE_THRESHOLD


@dataclass
class SecurityEvent:
    """One thing a guard noticed or did. Shown in the UI and the test report."""

    layer: str  # input_guard | ingest | access_control | injection | output_guard
    action: str  # flagged | blocked | redacted | quarantined | filtered | sanitized
    detail: str
    owasp: str = ""  # e.g. "LLM01"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Answer:
    text: str
    mode: str  # "protected" | "unprotected"
    llm: str
    sources: list[dict] = field(default_factory=list)
    events: list[SecurityEvent] = field(default_factory=list)
    blocked: bool = False

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "mode": self.mode,
            "llm": self.llm,
            "sources": self.sources,
            "events": [e.to_dict() for e in self.events],
            "blocked": self.blocked,
        }
