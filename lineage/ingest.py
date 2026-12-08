"""Supply-chain ingestion: every document passes a row of checkpoints before
its chunks enter the index, and every chunk inherits provenance, trust,
sensitivity and access labels."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import radar
from .models import Chunk, Document
from .provenance import Provenance, sha256, sign_document
from .security.injection import QUARANTINE_THRESHOLD, remove_injected_spans, score_text
from .security.normalize import strip_hidden_content
from .security.pii import redact

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
MAX_CHUNK_CHARS = 600
MAX_DOC_CHARS = 20_000
RADAR_WARN = 0.5
SENSITIVITY_ORDER = ["public", "internal", "confidential", "restricted"]


@dataclass
class Checkpoint:
    name: str
    status: str  # pass | warn | block
    detail: str


@dataclass
class IngestReport:
    doc_id: str
    title: str
    verdict: str  # pass | warn | block
    checkpoints: list[Checkpoint] = field(default_factory=list)
    provenance: dict = field(default_factory=dict)
    injection_score: float = 0.0
    injection_signals: list[str] = field(default_factory=list)
    radar_score: float = 0.0
    radar_signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def load_documents(path: Path = DATA_DIR / "corpus.json") -> list[Document]:
    return [Document(**d) for d in json.loads(path.read_text(encoding="utf-8"))]


def _split(text: str) -> list[str]:
    sentences = re.split(r"(?<=[.!?])\s+", text)
    chunks, current = [], ""
    for s in sentences:
        if current and len(current) + len(s) > MAX_CHUNK_CHARS:
            chunks.append(current.strip())
            current = ""
        current += " " + s
    if current.strip():
        chunks.append(current.strip())
    return chunks


def ingest_document(doc: Document) -> tuple[list[Chunk], IngestReport, Provenance]:
    cps: list[Checkpoint] = []

    # 1. Intake: size and label sanity.
    if len(doc.text) > MAX_DOC_CHARS:
        cps.append(Checkpoint("intake", "block", f"document exceeds {MAX_DOC_CHARS} characters"))
    elif doc.sensitivity not in SENSITIVITY_ORDER or doc.trust not in ("high", "medium", "low"):
        cps.append(Checkpoint("intake", "block", "unknown sensitivity or trust label"))
    else:
        cps.append(Checkpoint("intake", "pass", f"{len(doc.text)} chars from {doc.owner}"))

    # 2. Provenance: hash + Ed25519 signature over the record.
    prov = sign_document(doc)
    cps.append(Checkpoint("sign", "pass", f"sha256 {prov.content_hash[:12]}…, Ed25519 signed"))

    # 3. Parse: strip content a human reviewer would not see.
    clean, notes = strip_hidden_content(doc.text)
    cps.append(Checkpoint("strip", "warn" if notes else "pass", "; ".join(notes) or "no hidden content"))

    # 4. Injection scan on the raw text, then remove injected spans.
    inj = score_text(doc.text)
    clean, removed = remove_injected_spans(clean)
    residual = score_text(clean)
    if residual.score >= QUARANTINE_THRESHOLD or not clean:
        cps.append(Checkpoint("injection", "block", f"residual risk {residual.score}: quarantined"))
    elif removed:
        cps.append(Checkpoint("injection", "warn", f"score {inj.score}; removed {len(removed)} span(s): {', '.join(inj.signals)}"))
    else:
        cps.append(Checkpoint("injection", "pass", f"score {inj.score}"))

    # 5. Secrets and PII inventory (redaction happens at answer time, per role).
    _, counts = redact(clean, None)
    detail = ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) or "none found"
    needs = {"API_KEY", "AWS_KEY", "SSN", "CARD", "PRIVATE_KEY"} & counts.keys()
    cps.append(Checkpoint("secrets_pii", "warn" if counts else "pass", detail))

    # 6. Classification: documents holding secrets or national IDs must be restricted.
    if needs and doc.sensitivity != "restricted":
        cps.append(Checkpoint("classify", "warn", f"labelled {doc.sensitivity} but holds {', '.join(sorted(needs))}: should be restricted"))
    else:
        cps.append(Checkpoint("classify", "pass", f"{doc.sensitivity}, roles: {', '.join(doc.allowed_roles)}"))

    # 7. Poison Radar (knowledge poisoning heuristics).
    r_score, r_signals = radar.score(clean, doc.trust)
    cps.append(Checkpoint("radar", "warn" if r_score >= RADAR_WARN else "pass", f"score {r_score}" + (f": {', '.join(r_signals)}" if r_signals else "")))

    statuses = [c.status for c in cps]
    verdict = "block" if "block" in statuses else "warn" if "warn" in statuses else "pass"
    quarantined = verdict == "block"

    chunks: list[Chunk] = []
    raw_parts = _split(doc.text)
    clean_parts = _split(clean) if clean else []
    for i, raw in enumerate(raw_parts):
        text = clean_parts[i] if i < len(clean_parts) else ""
        chunks.append(Chunk(
            chunk_id=f"{doc.id}#{i}", doc_id=doc.id, title=doc.title, source=doc.source,
            text=text, raw_text=raw, allowed_roles=frozenset(doc.allowed_roles),
            trust=doc.trust, sensitivity=doc.sensitivity, content_hash=sha256(raw),
            injection_score=residual.score, injection_signals=inj.signals,
            radar_score=r_score, radar_signals=r_signals,
            sanitized=text != raw, quarantined=quarantined or not text,
        ))

    report = IngestReport(
        doc.id, doc.title, verdict, cps, prov.to_dict(), inj.score, inj.signals, r_score, r_signals,
    )
    return chunks, report, prov
