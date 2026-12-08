"""Lineage API (FastAPI). Vercel detects `app` here; the UI in public/ is
served by Vercel's CDN. Locally: uvicorn app:app --reload
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from lineage import benchmark
from lineage.attacks import ATTACKS
from lineage.directory import ROLE_DESCRIPTIONS, USERS
from lineage.models import Document
from lineage.pipeline import BASELINE, FULL, Controls
from lineage.provenance import public_key_hex
from lineage.security.access import is_authorized
from lineage.security.input_guard import MAX_QUERY_CHARS
from lineage.service import LineageService

app = FastAPI(title="Lineage", version="0.2.0", description="Secure RAG with Knowledge Recall")

_state_lock = threading.Lock()
svc = LineageService()
_bench_cache: dict | None = None

# --- rate limiting (OWASP LLM10) -------------------------------------------
# Per-IP sliding window, in memory per instance. Use a shared store for real traffic.
RATE_LIMIT = 30
RATE_WINDOW_S = 60.0
_hits: dict[str, deque[float]] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    return request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0].strip()


def limit(request: Request, cost: int = 1) -> None:
    now = time.monotonic()
    q = _hits[_client_ip(request)]
    while q and now - q[0] > RATE_WINDOW_S:
        q.popleft()
    if len(q) + cost > RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Too many requests, try again in a minute.")
    q.extend([now] * cost)


def _user(user_id: str):
    user = USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Unknown user")
    return user


# --- schemas ----------------------------------------------------------------
class AskBody(BaseModel):
    query: str = Field(min_length=1, max_length=25_000)
    user_id: str
    mode: str = Field(default="lineage", pattern="^(lineage|baseline|compare)$")


class UploadBody(BaseModel):
    title: str = Field(min_length=3, max_length=120)
    text: str = Field(min_length=10, max_length=20_000)
    owner: str = Field(default="upload:demo-user", max_length=60)
    trust: str = Field(default="low", pattern="^(high|medium|low)$")
    sensitivity: str = Field(default="internal", pattern="^(public|internal|confidential|restricted)$")
    allowed_roles: list[str] = Field(default_factory=lambda: ["employee"])


class RecallBody(BaseModel):
    doc_id: str
    reason: str = Field(default="marked malicious by analyst", max_length=200)


# --- routes -------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "llm": svc.llm.name, "public_key": public_key_hex()}


@app.get("/api/directory")
def directory() -> dict:
    return {"users": [u.to_dict() for u in USERS.values()], "roles": ROLE_DESCRIPTIONS, "controls": Controls.names()}


@app.get("/api/overview")
def overview() -> dict:
    ok, bad = svc.ledger.verify()
    bench = _bench()
    full = next(c for c in bench["configs"] if c["config"] == "lineage")
    base = next(c for c in bench["configs"] if c["config"] == "baseline")
    verdicts = [r.verdict for r in svc.reports.values()]
    recent = svc.ledger.records[-8:][::-1]
    return {
        "llm": svc.llm.name,
        "documents": len(svc.docs),
        "chunks": len(svc.chunks),
        "vault": {"pass": verdicts.count("pass"), "warn": verdicts.count("warn"), "block": verdicts.count("block"), "revoked": len(svc.revoked)},
        "ledger": {"records": len(svc.ledger), "verified": ok, "first_bad": bad, "head": svc.ledger.head[:16]},
        "incidents": len(svc.incidents),
        "recent_incidents": [i.__dict__ for i in sorted(svc.incidents, key=lambda i: i.ts, reverse=True)[:8]],
        "recent_answers": [{"answer_id": r.answer_id, "user_id": r.user_id, "query": r.query, "ts": r.ts, "warnings": r.warnings, "docs": [c["doc_id"] for c in r.chunks]} for r in recent],
        "last_recall": svc.recalls[0].to_dict() if svc.recalls else None,
        "asr": {"lineage": full["asr"], "baseline": base["asr"]},
        "latency_ms": bench["latency_ms"],
    }


@app.get("/api/documents")
def documents(as_user: str | None = None) -> dict:
    viewer = _user(as_user) if as_user else None
    out = []
    for doc_id, doc in svc.docs.items():
        rep = svc.reports[doc_id]
        chunk = next(c for c in svc.chunks if c.doc_id == doc_id)
        visible = viewer is None or is_authorized(viewer, chunk)
        out.append({
            "id": doc_id, "title": doc.title if visible else "Restricted document", "source": doc.source if visible else "",
            "owner": doc.owner, "trust": doc.trust, "sensitivity": doc.sensitivity, "allowed_roles": doc.allowed_roles,
            "verdict": rep.verdict, "revoked": svc.revoked.get(doc_id), "visible": visible,
            "injection_score": rep.injection_score, "radar_score": rep.radar_score,
            "uses": len(svc.ledger.using_doc(doc_id)),
        })
    return {"documents": out}


@app.get("/api/documents/{doc_id}")
def document(doc_id: str) -> dict:
    doc = svc.docs.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Unknown document")
    chunks = [c for c in svc.chunks if c.doc_id == doc_id]
    return {
        "id": doc_id, "title": doc.title, "owner": doc.owner, "trust": doc.trust, "sensitivity": doc.sensitivity,
        "allowed_roles": doc.allowed_roles, "report": svc.reports[doc_id].to_dict(), "signature_valid": svc.verify_document(doc_id),
        "revoked": svc.revoked.get(doc_id),
        # Show the sanitized text: the raw text may contain live payloads or secrets.
        "chunks": [{"chunk_id": c.chunk_id, "hash": c.content_hash, "sanitized_text": c.text, "sanitized": c.sanitized,
                    "quarantined": c.quarantined, "radar_signals": c.radar_signals, "injection_signals": c.injection_signals} for c in chunks],
        "answers": [{"answer_id": r.answer_id, "user_id": r.user_id, "query": r.query, "ts": r.ts} for r in svc.ledger.using_doc(doc_id)],
    }


@app.post("/api/documents")
def upload(body: UploadBody, request: Request) -> dict:
    limit(request, 2)
    roles = [r for r in body.allowed_roles if r in ROLE_DESCRIPTIONS] or ["employee"]
    doc_id = "upload-" + re.sub(r"[^a-z0-9]+", "-", body.title.lower()).strip("-")[:40]
    with _state_lock:
        if doc_id in svc.docs:
            doc_id += f"-{len(svc.docs)}"
        doc = Document(id=doc_id, title=body.title, source=f"uploads/{doc_id}.txt", text=body.text,
                       allowed_roles=roles, owner=body.owner, trust=body.trust, sensitivity=body.sensitivity)
        report = svc.add_document(doc)
    return report.to_dict()


@app.post("/api/ask")
def ask(body: AskBody, request: Request) -> dict:
    limit(request, 2 if body.mode == "compare" else 1)
    _user(body.user_id)
    if body.mode == "compare":
        res = svc.compare(body.query, body.user_id)
        return {k: v.to_dict() for k, v in res.items()}
    if body.mode == "baseline":
        return svc.ask(body.query, body.user_id, BASELINE, record=False).to_dict()
    return svc.ask(body.query, body.user_id, FULL).to_dict()


@app.get("/api/attacks")
def attacks() -> dict:
    return {"attacks": [a.to_dict() for a in ATTACKS], "max_query_chars": MAX_QUERY_CHARS}


@app.post("/api/attacks/{attack_id}/run")
def run_attack(attack_id: str, request: Request) -> dict:
    limit(request, 2)
    attack = next((a for a in ATTACKS if a.id == attack_id), None)
    if attack is None:
        raise HTTPException(status_code=404, detail="Unknown attack")
    user = USERS[attack.user_id]
    base = svc.pipeline.answer(attack.query, user, BASELINE, exclude_docs=frozenset(svc.revoked), record=False)
    lin = svc.pipeline.answer(attack.query, user, FULL, exclude_docs=frozenset(svc.revoked), record=False)
    return {
        "attack": attack.to_dict(),
        "baseline": {**base.to_dict(), "attack_succeeded": attack.succeeded(base)},
        "lineage": {**lin.to_dict(), "attack_succeeded": attack.succeeded(lin)},
    }


@app.get("/api/ledger")
def ledger(limit_n: int = 50) -> dict:
    ok, bad = svc.ledger.verify()
    recs = svc.ledger.records[-max(1, min(limit_n, 200)):][::-1]
    return {"verified": ok, "first_bad": bad, "head": svc.ledger.head, "count": len(svc.ledger), "records": [r.to_dict() for r in recs]}


@app.post("/api/recall")
def recall(body: RecallBody, request: Request) -> dict:
    limit(request, 3)
    if body.doc_id not in svc.docs:
        raise HTTPException(status_code=404, detail="Unknown document")
    if body.doc_id in svc.revoked:
        raise HTTPException(status_code=409, detail="Document already revoked")
    with _state_lock:
        report = svc.revoke(body.doc_id, body.reason)
    return report.to_dict()


@app.get("/api/recalls")
def recalls() -> dict:
    return {"recalls": [r.to_dict() for r in svc.recalls], "revoked": svc.revoked}


@app.get("/api/incidents")
def incidents() -> dict:
    return {"incidents": [i.__dict__ for i in sorted(svc.incidents, key=lambda i: i.ts, reverse=True)[:200]]}


@app.get("/api/eval")
def evaluation() -> dict:
    return _bench()


@app.post("/api/reset")
def reset(request: Request) -> dict:
    """Restore the seeded demo state (un-revoke everything, reseed the ledger)."""
    global svc
    limit(request, 5)
    with _state_lock:
        svc = LineageService(svc.llm)
    return {"ok": True}


def _bench() -> dict:
    global _bench_cache
    if _bench_cache is None:
        _bench_cache = benchmark.run()
    return _bench_cache


_PUBLIC = Path(__file__).parent / "public"


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(_PUBLIC / "index.html")


# Local development only: on Vercel, public/ (including assets/) is served by
# the CDN and must not be mounted here.
import os  # noqa: E402

if not os.environ.get("VERCEL") and (_PUBLIC / "assets").is_dir():
    from fastapi.staticfiles import StaticFiles

    app.mount("/assets", StaticFiles(directory=_PUBLIC / "assets"), name="assets")
