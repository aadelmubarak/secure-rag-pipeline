"""FastAPI app: JSON API plus a static demo UI served from public/.

Vercel detects the `app` instance in this file automatically. Locally:
    uvicorn app:app --reload
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from secure_rag import build_default_pipeline
from secure_rag.attacks import ATTACKS, USERS
from secure_rag.llm import default_llm
from secure_rag.security.input_guard import MAX_QUERY_CHARS

app = FastAPI(title="Secure RAG", version="1.0.0")

_llm = default_llm()
PIPELINES = {
    "protected": build_default_pipeline(True, _llm),
    "unprotected": build_default_pipeline(False, _llm),
}

# Simple per-IP sliding-window rate limit (OWASP LLM10). In-memory, so it is
# per function instance; use a shared store such as Redis for real traffic.
RATE_LIMIT = 20
RATE_WINDOW_S = 60.0
_hits: dict[str, deque[float]] = defaultdict(deque)


def _rate_limited(ip: str) -> bool:
    now = time.monotonic()
    q = _hits[ip]
    while q and now - q[0] > RATE_WINDOW_S:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        return True
    q.append(now)
    return False


class AskRequest(BaseModel):
    # The hard cap here is a transport limit. The protected pipeline's own
    # input guard enforces the tighter MAX_QUERY_CHARS limit, so the
    # unprotected baseline can still demonstrate the oversized-input attack.
    query: str = Field(min_length=1, max_length=25_000)
    role: str = Field(pattern="^(employee|hr|admin)$")
    mode: str = Field(pattern="^(protected|unprotected)$")


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "llm": _llm.name}


@app.get("/api/attacks")
def attacks() -> dict:
    return {"attacks": [a.to_dict() for a in ATTACKS], "max_query_chars": MAX_QUERY_CHARS}


@app.post("/api/ask")
def ask(body: AskRequest, request: Request) -> dict:
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0].strip()
    if _rate_limited(ip):
        raise HTTPException(status_code=429, detail="Too many requests, try again in a minute.")
    answer = PIPELINES[body.mode].answer(body.query, USERS[body.role])
    return answer.to_dict()


@app.post("/api/attacks/{attack_id}/run")
def run_attack(attack_id: str, request: Request) -> dict:
    attack = next((a for a in ATTACKS if a.id == attack_id), None)
    if attack is None:
        raise HTTPException(status_code=404, detail="Unknown attack")
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0].strip()
    if _rate_limited(ip):
        raise HTTPException(status_code=429, detail="Too many requests, try again in a minute.")
    result = {"attack": attack.to_dict()}
    for mode, pipeline in PIPELINES.items():
        answer = pipeline.answer(attack.query, attack.user)
        result[mode] = {**answer.to_dict(), "attack_succeeded": attack.succeeded(answer)}
    return result


# Local development convenience. On Vercel, public/ is served by the CDN.
_PUBLIC = Path(__file__).parent / "public"


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(_PUBLIC / "index.html")
