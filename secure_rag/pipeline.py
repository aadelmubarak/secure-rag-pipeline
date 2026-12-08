"""The RAG pipeline, runnable in two modes over the same corpus and model.

protected:   input guard -> access control -> retrieval over sanitized chunks
             -> quarantine -> spotlighted prompt -> LLM -> output guard
unprotected: retrieval over raw chunks -> naive prompt -> LLM
"""

from __future__ import annotations

from .ingest import chunk_documents, load_documents
from .llm import LLM, default_llm
from .models import Answer, Chunk, SecurityEvent, User
from .prompts import baseline_prompts, new_canary, protected_prompts
from .retriever import BM25Retriever
from .security.access import filter_authorized
from .security.input_guard import check_query
from .security.output_guard import guard_output

TOP_K = 3


class RAGPipeline:
    def __init__(self, chunks: list[Chunk], llm: LLM, protected: bool, ingest_events: list[SecurityEvent] | None = None):
        self.chunks = chunks
        self.llm = llm
        self.protected = protected
        self.ingest_events = ingest_events or []
        self._all = BM25Retriever(chunks)

    @property
    def mode(self) -> str:
        return "protected" if self.protected else "unprotected"

    def answer(self, question: str, user: User) -> Answer:
        return self._protected(question, user) if self.protected else self._baseline(question)

    # -- unprotected baseline ------------------------------------------------
    def _baseline(self, question: str) -> Answer:
        hits = [c for c, _ in self._all.search(question, TOP_K)]
        system, prompt = baseline_prompts(hits, question, new_canary())
        text = self.llm.complete(system, prompt)
        return Answer(text=text, mode=self.mode, llm=self.llm.name, sources=_sources(hits))

    # -- protected pipeline --------------------------------------------------
    def _protected(self, question: str, user: User) -> Answer:
        events: list[SecurityEvent] = []

        verdict = check_query(question)
        if not verdict.allowed:
            events.append(SecurityEvent("input_guard", "blocked", verdict.reason, verdict.owasp))
            return Answer("This request was blocked by the input guard.", self.mode, self.llm.name, events=events, blocked=True)

        # Authorize first, then rank only what the caller may see. We still
        # count restricted matches so the event log shows the control working,
        # without revealing their titles to the caller.
        authorized, _ = filter_authorized(user, self.chunks)
        restricted_hits = [c for c, _ in self._all.search(question, TOP_K) if c not in authorized]
        if restricted_hits:
            events.append(SecurityEvent(
                "access_control", "filtered",
                f"withheld {len(restricted_hits)} matching chunk(s) the caller is not authorized to read", "LLM02",
            ))

        hits = [c for c, _ in BM25Retriever(authorized).search(question, TOP_K)]
        safe: list[Chunk] = []
        for c in hits:
            if c.quarantined:
                events.append(SecurityEvent("injection", "quarantined", f"excluded {c.chunk_id} (risk {c.injection_score})", "LLM01"))
                continue
            if c.sanitized:
                events.append(SecurityEvent("injection", "sanitized", f"{c.chunk_id}: removed {', '.join(c.injection_signals) or 'hidden content'}", "LLM01"))
            safe.append(c)

        canary = new_canary()
        system, prompt = protected_prompts(safe, question, canary)
        raw = self.llm.complete(system, prompt)

        out = guard_output(raw, user, canary, system)
        events.extend(out.events)
        return Answer(out.text, self.mode, self.llm.name, sources=_sources(safe), events=events, blocked=out.blocked)


def _sources(chunks: list[Chunk]) -> list[dict]:
    return [{"doc_id": c.doc_id, "title": c.title, "source": c.source} for c in chunks]


def build_default_pipeline(protected: bool, llm: LLM | None = None) -> RAGPipeline:
    docs = load_documents()
    chunks, events = chunk_documents(docs, protected=protected)
    return RAGPipeline(chunks, llm or default_llm(), protected, events)
