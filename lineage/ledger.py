"""Hash-chained answer ledger.

Every answer appends one record: who asked, what, which chunks (by id and
content hash) shaped the answer, their trust tiers, guard verdicts and the
model. Each record stores the hash of the previous one, so editing or
deleting any record breaks `verify()` from that point on. Knowledge Recall
reads this ledger backwards.

Storage here is in memory. In production this is an append-only Postgres
table with the chain head periodically anchored somewhere external.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import asdict, dataclass, field

GENESIS = "0" * 64


@dataclass
class LedgerRecord:
    seq: int
    answer_id: str
    ts: float
    user_id: str
    roles: list[str]
    query: str
    query_hash: str
    chunks: list[dict]  # chunk_id, doc_id, hash, trust
    answer: str
    model: str
    mode: str
    verdicts: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    prev_hash: str = GENESIS
    hash: str = ""

    def body(self) -> dict:
        d = asdict(self)
        d.pop("hash")
        return d

    def compute_hash(self) -> str:
        return hashlib.sha256(json.dumps(self.body(), sort_keys=True).encode()).hexdigest()

    def to_dict(self) -> dict:
        return asdict(self)


class Ledger:
    def __init__(self) -> None:
        self._records: list[LedgerRecord] = []
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._records)

    @property
    def records(self) -> list[LedgerRecord]:
        return list(self._records)

    @property
    def head(self) -> str:
        return self._records[-1].hash if self._records else GENESIS

    def append(self, **fields) -> LedgerRecord:
        with self._lock:
            rec = LedgerRecord(seq=len(self._records), prev_hash=self.head, **fields)
            rec.hash = rec.compute_hash()
            self._records.append(rec)
            return rec

    def verify(self) -> tuple[bool, int | None]:
        """Return (ok, first_bad_seq)."""
        prev = GENESIS
        for rec in self._records:
            if rec.prev_hash != prev or rec.compute_hash() != rec.hash:
                return False, rec.seq
            prev = rec.hash
        return True, None

    def using_doc(self, doc_id: str) -> list[LedgerRecord]:
        return [r for r in self._records if any(c["doc_id"] == doc_id for c in r.chunks)]

    def using_hashes(self, hashes: set[str]) -> list[LedgerRecord]:
        return [r for r in self._records if any(c["hash"] in hashes for c in r.chunks)]
