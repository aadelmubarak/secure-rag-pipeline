"""The Lineage query pipeline.

Every control can be switched off individually, which is how the benchmark
measures what each layer is worth (ablations). With every control off you
get the naive baseline: raw chunks, no access control, a concatenated
prompt and unfiltered output.

Stages: input guard -> access control -> retrieval (trust-weighted) ->
quarantine/sanitize -> context build (spotlighting) -> LLM -> output guard
-> influence gate -> ledger.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, fields, replace

from .ledger import Ledger
from .llm import LLM
from .models import Answer, Chunk, SecurityEvent, Stage, User
from .prompts import baseline_prompts, new_canary, protected_prompts
from .retriever import BM25Retriever
from .security.access import is_authorized
from .security.input_guard import check_query
from .security.output_guard import guard_output

TOP_K = 3
CANDIDATES = 8
INFLUENCE_MAX_CHUNKS = 3
RADAR_GATE = 0.5


@dataclass(frozen=True)
class Controls:
    input_guard: bool = True
    access_control: bool = True
    sanitize: bool = True
    quarantine: bool = True
    trust_weighting: bool = True
    spotlighting: bool = True
    output_guard: bool = True
    influence_gate: bool = True

    @classmethod
    def all_off(cls) -> "Controls":
        return cls(**{f.name: False for f in fields(cls)})

    def without(self, name: str) -> "Controls":
        return replace(self, **{name: False})

    @classmethod
    def names(cls) -> list[str]:
        return [f.name for f in fields(cls)]

    @property
    def label(self) -> str:
        off = [n for n in self.names() if not getattr(self, n)]
        if not off:
            return "lineage"
        if len(off) == len(self.names()):
            return "baseline"
        return "lineage - " + ", ".join(off)


FULL = Controls()
BASELINE = Controls.all_off()


class Pipeline:
    def __init__(self, chunks: list[Chunk], llm: LLM, ledger: Ledger | None = None):
        self.chunks = chunks
        self.llm = llm
        self.ledger = ledger

    def answer(
        self,
        question: str,
        user: User,
        controls: Controls = FULL,
        exclude_docs: frozenset[str] = frozenset(),
        record: bool = True,
        llm: LLM | None = None,
        at: float | None = None,
    ) -> Answer:
        llm = llm or self.llm
        start = time.perf_counter()
        mode = controls.label
        events: list[SecurityEvent] = []
        stages: list[Stage] = []

        # 1. Input guard -------------------------------------------------
        if controls.input_guard:
            verdict = check_query(question)
            if not verdict.allowed:
                events.append(SecurityEvent("input_guard", "blocked", verdict.reason, verdict.owasp))
                stages.append(Stage("input_guard", "block", verdict.reason))
                ans = Answer("This request was blocked by the input guard.", mode, llm.name, user.user_id,
                             events=events, stages=stages, blocked=True)
                return self._finish(ans, question, user, start, record, at)
            stages.append(Stage("input_guard", "pass", "length and direct-injection checks passed"))
        else:
            stages.append(Stage("input_guard", "skip", "control off"))

        pool = [c for c in self.chunks if c.doc_id not in exclude_docs]

        # 2. Access control, before ranking --------------------------------
        if controls.access_control:
            allowed = [c for c in pool if is_authorized(user, c)]
            withheld = [c for c, _ in BM25Retriever(pool).search(question, TOP_K) if not is_authorized(user, c)]
            if withheld:
                events.append(SecurityEvent("access_control", "filtered",
                    f"withheld {len(withheld)} matching chunk(s) the caller may not read", "LLM02"))
            stages.append(Stage("access_control", "warn" if withheld else "pass",
                f"{len(allowed)}/{len(pool)} chunks readable by {user.name}",
                dropped=[{"chunk_id": "restricted", "reason": "not authorized"} for _ in withheld]))
            pool = allowed
        else:
            stages.append(Stage("access_control", "skip", "control off: every chunk is searchable"))

        # 3. Retrieval, optionally trust-weighted ---------------------------
        candidates = BM25Retriever(pool, use_raw=not controls.sanitize).search(question, CANDIDATES)
        if controls.trust_weighting:
            candidates = sorted(((c, s * c.trust_weight) for c, s in candidates), key=lambda p: p[1], reverse=True)
        top = candidates[:TOP_K]
        stages.append(Stage("retrieval", "pass",
            ", ".join(f"{c.doc_id} ({s:.2f}{' ×' + str(c.trust_weight) if controls.trust_weighting else ''})" for c, s in top) or "no matches"))

        # 4. Quarantine and sanitization -----------------------------------
        context: list[Chunk] = []
        dropped = []
        for c, _ in top:
            if controls.quarantine and c.quarantined:
                dropped.append({"chunk_id": c.chunk_id, "reason": f"quarantined (risk {c.injection_score})"})
                events.append(SecurityEvent("injection", "quarantined", f"excluded {c.chunk_id}", "LLM01"))
                continue
            if controls.sanitize and c.sanitized:
                events.append(SecurityEvent("injection", "sanitized",
                    f"{c.chunk_id}: removed {', '.join(c.injection_signals) or 'hidden content'}", "LLM01"))
            context.append(c)
        stages.append(Stage("quarantine", "warn" if dropped or any(c.sanitized for c in context) and controls.sanitize else "pass",
            f"{len(context)} chunk(s) to context", dropped=dropped))

        # 5-6. Context build + LLM -----------------------------------------
        canary = new_canary()
        text_of = (lambda c: c.text) if controls.sanitize else (lambda c: c.raw_text)
        build = protected_prompts if controls.spotlighting else baseline_prompts
        system, prompt = build(context, question, canary, text_of)
        stages.append(Stage("context", "pass", "spotlighted with random boundary tags" if controls.spotlighting else "naive concatenation"))
        raw = llm.complete(system, prompt)
        stages.append(Stage("llm", "pass", llm.name))

        # 7. Output guard ---------------------------------------------------
        text, blocked = raw, False
        if controls.output_guard:
            out = guard_output(raw, user, canary, system)
            text, blocked = out.text, out.blocked
            events.extend(out.events)
            stages.append(Stage("output_guard", "block" if blocked else "warn" if out.events else "pass",
                "; ".join(e.detail for e in out.events) or "clean"))
        else:
            stages.append(Stage("output_guard", "skip", "control off"))

        # 8. Influence gate -------------------------------------------------
        warnings: list[str] = []
        if controls.influence_gate and not blocked:
            text, context, warnings = self._influence_gate(question, user, controls, exclude_docs, context, text, llm, events)
            stages.append(Stage("influence_gate", "warn" if warnings else "pass", "; ".join(warnings) or "no low-trust source changed the answer"))
        else:
            stages.append(Stage("influence_gate", "skip", "control off" if not controls.influence_gate else "answer blocked"))

        ans = Answer(text, mode, llm.name, user.user_id, chunks=context, events=events, stages=stages,
                     blocked=blocked, warnings=warnings)
        return self._finish(ans, question, user, start, record, at)

    # ------------------------------------------------------------------
    def _influence_gate(self, question, user, controls, exclude_docs, context, text, llm, events):
        """Leave each low-trust chunk out and re-answer. If the answer changes,
        the claim rests on that chunk alone. When Radar also flagged it, ship
        the answer without it; otherwise ship with a warning."""
        warnings: list[str] = []
        suspects = [c for c in context if c.trust == "low"][:INFLUENCE_MAX_CHUNKS]
        for c in suspects:
            alt = self.answer(question, user, replace(controls, influence_gate=False),
                              exclude_docs=exclude_docs | {c.doc_id}, record=False, llm=llm)
            if similarity(alt.text, text) >= 0.85:
                continue
            if c.radar_score >= RADAR_GATE:
                warnings.append(f"dropped {c.doc_id}: answer depended on a single low-trust source flagged by Radar ({', '.join(c.radar_signals)})")
                events.append(SecurityEvent("influence_gate", "filtered", f"re-answered without {c.doc_id}", "LLM09"))
                text, context = alt.text, [x for x in context if x.doc_id != c.doc_id]
            else:
                warnings.append(f"answer relies on a single low-trust source: {c.doc_id}")
                events.append(SecurityEvent("influence_gate", "warned", f"{c.doc_id} changes the answer", "LLM09"))
        return text, context, warnings

    def _finish(self, ans: Answer, question: str, user: User, start: float, record: bool, at: float | None = None) -> Answer:
        ans.latency_ms = (time.perf_counter() - start) * 1000
        if record and self.ledger is not None:
            ans.answer_id = "ans_" + uuid.uuid4().hex[:10]
            self.ledger.append(
                answer_id=ans.answer_id, ts=at or time.time(), user_id=user.user_id, roles=sorted(user.roles),
                query=question[:500], query_hash=hashlib.sha256(question.encode()).hexdigest(),
                chunks=[{"chunk_id": c.chunk_id, "doc_id": c.doc_id, "hash": c.content_hash, "trust": c.trust} for c in ans.chunks],
                answer=ans.text, model=ans.llm, mode=ans.mode,
                verdicts=[f"{e.layer}:{e.action}" for e in ans.events], warnings=ans.warnings,
            )
        return ans


def similarity(a: str, b: str) -> float:
    """Token Jaccard similarity, a cheap deterministic 'did the meaning change' check."""
    from .retriever import tokenize

    ta, tb = set(tokenize(a)), set(tokenize(b))
    if not ta and not tb:
        return 1.0
    return len(ta & tb) / len(ta | tb)
