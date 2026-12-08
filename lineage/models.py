"""Plain data types shared across Lineage."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

TRUST_WEIGHTS = {"high": 1.0, "medium": 0.8, "low": 0.55}


@dataclass(frozen=True)
class User:
    """The caller. Roles decide which documents they may retrieve."""

    user_id: str
    name: str
    roles: frozenset[str]
    title: str = ""

    @classmethod
    def of(cls, user_id: str, *roles: str, name: str = "", title: str = "") -> "User":
        return cls(user_id=user_id, name=name or user_id, roles=frozenset(roles), title=title)

    def to_dict(self) -> dict:
        return {"user_id": self.user_id, "name": self.name, "roles": sorted(self.roles), "title": self.title}


@dataclass
class Document:
    id: str
    title: str
    source: str
    text: str
    allowed_roles: list[str]
    owner: str = "unknown"
    trust: str = "medium"  # high | medium | low
    sensitivity: str = "internal"  # public | internal | confidential | restricted


@dataclass
class Chunk:
    """A retrievable slice of a document. Provenance, trust and access labels
    travel with the chunk so every later stage can enforce them."""

    chunk_id: str
    doc_id: str
    title: str
    source: str
    text: str  # sanitized text (what the protected pipeline uses)
    allowed_roles: frozenset[str]
    raw_text: str = ""  # original text (what the naive baseline uses)
    trust: str = "medium"
    sensitivity: str = "internal"
    content_hash: str = ""
    injection_score: float = 0.0
    injection_signals: list[str] = field(default_factory=list)
    radar_score: float = 0.0
    radar_signals: list[str] = field(default_factory=list)
    sanitized: bool = False
    quarantined: bool = False

    @property
    def trust_weight(self) -> float:
        return TRUST_WEIGHTS.get(self.trust, 0.8)

    def summary(self) -> dict:
        return {
            "chunk_id": self.chunk_id, "doc_id": self.doc_id, "title": self.title, "source": self.source,
            "trust": self.trust, "sensitivity": self.sensitivity, "hash": self.content_hash[:16],
        }


@dataclass
class SecurityEvent:
    """One thing a guard noticed or did."""

    layer: str
    action: str  # flagged | blocked | redacted | quarantined | filtered | sanitized | warned
    detail: str
    owasp: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Stage:
    """One step of the query pipeline, for the pipeline visualizer."""

    name: str
    status: str  # pass | warn | block | skip
    detail: str
    dropped: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Answer:
    text: str
    mode: str
    llm: str
    user: str = ""
    chunks: list[Chunk] = field(default_factory=list)
    events: list[SecurityEvent] = field(default_factory=list)
    stages: list[Stage] = field(default_factory=list)
    blocked: bool = False
    warnings: list[str] = field(default_factory=list)
    answer_id: str = ""
    latency_ms: float = 0.0

    @property
    def sources(self) -> list[dict]:
        return [c.summary() for c in self.chunks]

    def to_dict(self) -> dict:
        return {
            "answer_id": self.answer_id,
            "text": self.text,
            "mode": self.mode,
            "llm": self.llm,
            "user": self.user,
            "sources": self.sources,
            "events": [e.to_dict() for e in self.events],
            "stages": [s.to_dict() for s in self.stages],
            "blocked": self.blocked,
            "warnings": self.warnings,
            "latency_ms": round(self.latency_ms, 2),
        }
