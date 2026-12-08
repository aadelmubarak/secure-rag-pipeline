"""Knowledge Recall.

When a document is revoked (an analyst marks it malicious, the red team
confirms a plant, or Radar plus the influence gate cross a threshold):

1. Blast radius: walk the ledger from the document's chunk hashes to every
   answer that used them, then to users, roles and the exposure window.
2. Counterfactual: re-run each affected query as the original user, with the
   same permissions and model, with the revoked document excluded.
3. Diff: answers whose meaning did not change are marked unaffected, which
   keeps alert fatigue down.
4. Permission-safe notices: each user's notice cites only documents that user
   may read. Analysts see the full picture.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

from .ledger import Ledger
from .llm import LLM
from .models import Document, User
from .pipeline import FULL, Pipeline, similarity
from .security.access import is_authorized

CHANGED_BELOW = 0.85


@dataclass
class AffectedAnswer:
    answer_id: str
    user_id: str
    query: str
    ts: float
    old_answer: str
    new_answer: str
    similarity: float
    changed: bool


@dataclass
class Notice:
    user_id: str
    message: str
    answer_ids: list[str]


@dataclass
class RecallReport:
    doc_id: str
    doc_title: str
    reason: str
    revoked_at: float
    affected: list[AffectedAnswer] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    first_exposure: float | None = None
    last_exposure: float | None = None
    changed_count: int = 0
    notices: list[Notice] = field(default_factory=list)
    time_to_contain_ms: float = 0.0
    ledger_verified: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


def run_recall(
    doc: Document,
    reason: str,
    ledger: Ledger,
    pipeline: Pipeline,
    users: dict[str, User],
    llms: dict[str, LLM],
    revoked: frozenset[str],
) -> RecallReport:
    start = time.perf_counter()
    ok, _ = ledger.verify()
    hashes = {c.content_hash for c in pipeline.chunks if c.doc_id == doc.id}
    records = ledger.using_hashes(hashes)

    report = RecallReport(doc.id, doc.title, reason, time.time(), ledger_verified=ok)
    for rec in records:
        user = users.get(rec.user_id) or User(rec.user_id, rec.user_id, frozenset(rec.roles))
        llm = llms.get(rec.model) or pipeline.llm
        new = pipeline.answer(rec.query, user, FULL, exclude_docs=revoked | {doc.id}, record=False, llm=llm)
        sim = similarity(rec.answer, new.text)
        report.affected.append(AffectedAnswer(rec.answer_id, rec.user_id, rec.query, rec.ts, rec.answer, new.text,
                                              round(sim, 3), sim < CHANGED_BELOW))

    if records:
        report.users = sorted({r.user_id for r in records})
        report.roles = sorted({role for r in records for role in r.roles})
        report.first_exposure = min(r.ts for r in records)
        report.last_exposure = max(r.ts for r in records)
    report.changed_count = sum(a.changed for a in report.affected)

    doc_chunks = [c for c in pipeline.chunks if c.doc_id == doc.id]
    for uid in report.users:
        mine = [a for a in report.affected if a.user_id == uid and a.changed]
        if not mine:
            continue
        user = users.get(uid)
        can_see = bool(user and doc_chunks and is_authorized(user, doc_chunks[0]))
        source = f'"{doc.title}"' if can_see else "a source document"
        lines = [f"{len(mine)} answer(s) you received used {source}, which has been revoked ({reason}). Corrected answers:"]
        for a in mine:
            lines.append(f'- "{a.query}" -> {a.new_answer}')
        report.notices.append(Notice(uid, "\n".join(lines), [a.answer_id for a in mine]))

    report.time_to_contain_ms = round((time.perf_counter() - start) * 1000, 2)
    return report
