"""Application state: corpus, index, ledger, revocations and recall history.

Held in memory. On a serverless host each instance starts from the same
seeded state, so the demo is consistent; production would back this with
Postgres (documents, chunks, ACLs, append-only ledger).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from .ingest import IngestReport, ingest_document, load_documents
from .ledger import Ledger
from .llm import LLM, GullibleMockLLM, default_llm
from .models import Answer, Chunk, Document, SecurityEvent
from .pipeline import BASELINE, FULL, Controls, Pipeline
from .provenance import Provenance, verify
from .recall import RecallReport, run_recall
from .directory import USERS


@dataclass
class Incident:
    ts: float
    kind: str
    detail: str
    owasp: str = ""
    user_id: str = ""


class LineageService:
    def __init__(self, llm: LLM | None = None, seed_history: bool = True):
        self.mock = GullibleMockLLM()
        self.llm = llm or default_llm()
        self.llms: dict[str, LLM] = {self.mock.name: self.mock, self.llm.name: self.llm}
        self.docs: dict[str, Document] = {}
        self.provenance: dict[str, Provenance] = {}
        self.reports: dict[str, IngestReport] = {}
        self.chunks: list[Chunk] = []
        self.ledger = Ledger()
        self.revoked: dict[str, str] = {}  # doc_id -> reason
        self.recalls: list[RecallReport] = []
        self.incidents: list[Incident] = []
        self._lock = threading.Lock()
        ingested_at = time.time() - 8 * 86_400  # the seeded corpus predates the seeded history
        for doc in load_documents():
            self.add_document(doc, at=ingested_at)
        self.pipeline = Pipeline(self.chunks, self.llm, self.ledger)
        if seed_history:
            from .simulation import seed

            seed(self)

    # -- knowledge vault ---------------------------------------------------
    def add_document(self, doc: Document, at: float | None = None) -> IngestReport:
        chunks, report, prov = ingest_document(doc)
        with self._lock:
            self.docs[doc.id] = doc
            self.provenance[doc.id] = prov
            self.reports[doc.id] = report
            self.chunks[:] = [c for c in self.chunks if c.doc_id != doc.id] + chunks
        if report.verdict != "pass":
            flagged = [c for c in report.checkpoints if c.status != "pass"]
            names = {c.name for c in flagged}
            owasp = "LLM01" if names & {"injection", "strip"} else "LLM04" if "radar" in names else "LLM02"
            self.incidents.append(Incident(at or time.time(), f"ingest_{report.verdict}",
                f"{doc.id}: " + "; ".join(f"{c.name} {c.status}" for c in flagged), owasp))
        return report

    def verify_document(self, doc_id: str) -> bool:
        return verify(self.docs[doc_id], self.provenance[doc_id])

    # -- query path ----------------------------------------------------------
    def ask(self, question: str, user_id: str, controls: Controls = FULL, offline: bool = False,
            at: float | None = None, record: bool = True) -> Answer:
        user = USERS[user_id]
        llm = self.mock if offline else self.llm
        ans = self.pipeline.answer(question, user, controls, exclude_docs=frozenset(self.revoked), llm=llm, at=at,
                                   record=record)
        for e in ans.events:
            if e.action in ("blocked", "filtered", "quarantined", "warned"):
                self.incidents.append(Incident(at or time.time(), f"{e.layer}_{e.action}", e.detail, e.owasp, user_id))
        return ans

    def compare(self, question: str, user_id: str) -> dict[str, Answer]:
        """Same question through the naive baseline and through Lineage (not recorded twice)."""
        user = USERS[user_id]
        base = self.pipeline.answer(question, user, BASELINE, exclude_docs=frozenset(self.revoked), record=False)
        return {"baseline": base, "lineage": self.ask(question, user_id)}

    # -- knowledge recall ---------------------------------------------------
    def revoke(self, doc_id: str, reason: str) -> RecallReport:
        doc = self.docs[doc_id]
        report = run_recall(doc, reason, self.ledger, self.pipeline, USERS, self.llms, frozenset(self.revoked))
        self.revoked[doc_id] = reason
        self.recalls.insert(0, report)
        self.incidents.append(Incident(time.time(), "knowledge_recall",
            f"{doc_id} revoked: {len(report.affected)} answers, {len(report.users)} users, {report.changed_count} changed", "LLM04"))
        return report

    def restore(self, doc_id: str) -> None:
        self.revoked.pop(doc_id, None)

    def add_event(self, e: SecurityEvent, user_id: str = "") -> None:
        self.incidents.append(Incident(time.time(), f"{e.layer}_{e.action}", e.detail, e.owasp, user_id))
