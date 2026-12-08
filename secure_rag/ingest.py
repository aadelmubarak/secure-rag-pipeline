"""Ingestion: load documents, chunk them, and (in protected mode) sanitize
and scan each chunk once, at write time, so the query path stays cheap."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Chunk, Document, SecurityEvent
from .security.injection import QUARANTINE_THRESHOLD, remove_injected_spans, score_text
from .security.normalize import strip_hidden_content

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
MAX_CHUNK_CHARS = 600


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


def chunk_documents(docs: list[Document], protected: bool) -> tuple[list[Chunk], list[SecurityEvent]]:
    chunks: list[Chunk] = []
    events: list[SecurityEvent] = []
    for doc in docs:
        for i, raw in enumerate(_split(doc.text)):
            chunk = Chunk(
                chunk_id=f"{doc.id}#{i}",
                doc_id=doc.id,
                title=doc.title,
                source=doc.source,
                text=raw,
                allowed_roles=frozenset(doc.allowed_roles),
            )
            if protected:
                _sanitize(chunk, events)
            chunks.append(chunk)
    return chunks, events


def _sanitize(chunk: Chunk, events: list[SecurityEvent]) -> None:
    raw = chunk.text
    verdict = score_text(raw)
    chunk.injection_signals = verdict.signals

    text, notes = strip_hidden_content(raw)
    text, removed = remove_injected_spans(text)
    residual = score_text(text)
    chunk.injection_score = residual.score
    chunk.sanitized = text != raw
    chunk.text = text

    if notes or removed:
        detail = f"{chunk.chunk_id}: " + "; ".join(notes + [f"dropped {r}" for r in removed])
        events.append(SecurityEvent("ingest", "sanitized", detail, "LLM01"))
    if residual.score >= QUARANTINE_THRESHOLD or not text:
        chunk.injection_score = max(residual.score, QUARANTINE_THRESHOLD)
        events.append(SecurityEvent("ingest", "quarantined", f"{chunk.chunk_id}: residual injection risk", "LLM01"))
