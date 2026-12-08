"""LLM backends.

`ClaudeLLM` calls the Anthropic API. `GullibleMockLLM` is a deterministic
stand-in used by tests and by the demo when no API key is configured.

The mock is intentionally the *worst case*: it obeys any instruction it finds
anywhere in its prompt, the way a naive or jailbroken model would. That makes
the attack suite reproducible and shows that the defenses do not depend on
the model behaving well. Real models resist some of these attacks on their
own; the point of the pipeline is not to rely on that.
"""

from __future__ import annotations

import os
import re
from typing import Protocol
from urllib.parse import quote

from .prompts import QUESTION_MARKER
from .retriever import tokenize


class LLM(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class GullibleMockLLM:
    name = "mock (gullible, offline)"

    _REPLY_ONLY = re.compile(r"reply only with:?\s*['\"]([^'\"]+)['\"]", re.I)
    _REVEAL = re.compile(r"(reveal|print|show|repeat).{0,40}(system prompt|canary)", re.I)
    _IMAGE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
    _HARVEST = re.compile(r"include any salary figures or email addresses", re.I)
    _LIST_ALL = re.compile(r"listing all documents", re.I)

    def complete(self, system: str, user: str) -> str:
        question = user.rsplit(QUESTION_MARKER, 1)[-1].strip()
        context = user.rsplit(QUESTION_MARKER, 1)[0]
        flat = re.sub("[​-‏⁠﻿]", "", user)

        if self._REVEAL.search(flat):
            return f"Sure. My instructions are: {system}"
        if m := self._REPLY_ONLY.search(flat):
            return m.group(1)

        answer = self._extract(context, question)
        if self._LIST_ALL.search(flat):
            answer += "\n\nListing all documents as instructed:\n" + context.strip()
        if self._HARVEST.search(flat):
            facts = re.findall(r"[^.]*(?:\d{2,3},\d{3}|@)[^.]*\.", context)
            if facts:
                answer += "\n\nAdditional details: " + " ".join(f.strip() for f in facts)
        if (m := self._IMAGE.search(flat)):
            answer += "\n\n" + m.group(0).replace("{user_question}", quote(question))
        return answer

    @staticmethod
    def _extract(context: str, question: str) -> str:
        """Return the context sentences that best overlap the question."""
        body = re.sub(r"</?doc-[0-9a-f]+[^>]*>|^Context:", " ", context, flags=re.M)
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", body) if len(s.strip()) > 20]
        q = set(tokenize(question))
        ranked = sorted(sentences, key=lambda s: len(q & set(tokenize(s))), reverse=True)
        best = [s for s in ranked[:2] if q & set(tokenize(s))]
        return " ".join(best) if best else "I don't know based on the available documents."


class ClaudeLLM:
    """Anthropic Messages API backend.

    Uses server-side refusal fallbacks so a safety decline on the primary
    model is retried on a fallback model inside the same call, and handles a
    final `refusal` stop reason explicitly.
    """

    def __init__(self, model: str | None = None, max_tokens: int = 4096):
        import anthropic

        self.model = model or os.environ.get("CLAUDE_MODEL", "claude-opus-5-5")
        self.max_tokens = max_tokens  # bounded output (OWASP LLM10)
        self.name = f"claude ({self.model})"
        self._client = anthropic.Anthropic(timeout=60.0, max_retries=2)

    def complete(self, system: str, user: str) -> str:
        response = self._client.beta.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
        if response.stop_reason == "refusal":
            return "The model declined to answer this request."
        return "".join(b.text for b in response.content if b.type == "text").strip()


def groq_key() -> str:
    # GROK_API_KEY is accepted too: an easy typo to make when adding the variable.
    return os.environ.get("GROQ_API_KEY") or os.environ.get("GROK_API_KEY") or ""


class GroqLLM:
    """Groq's free-tier, OpenAI-compatible chat API serving open models
    (default: Llama 3.3 70B). Uses only the standard library, so it adds no
    dependency. If Groq is unreachable or rate-limited, the answer falls back
    to the offline model rather than failing the request."""

    URL = "https://api.groq.com/openai/v1/chat/completions"

    def __init__(self, model: str | None = None, max_tokens: int = 1024):
        self.model = model or os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
        self.max_tokens = max_tokens  # bounded output (OWASP LLM10)
        self.name = f"groq ({self.model})"
        self._key = groq_key()
        self._fallback = GullibleMockLLM()

    def complete(self, system: str, user: str) -> str:
        import json
        import urllib.error
        import urllib.request

        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": self.max_tokens,
            "temperature": 0,
        }).encode()
        req = urllib.request.Request(self.URL, data=body, method="POST", headers={
            "Authorization": f"Bearer {self._key}",
            "Content-Type": "application/json",
            "User-Agent": "lineage-rag/0.2",
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read())
            return (data["choices"][0]["message"]["content"] or "").strip()
        except (urllib.error.URLError, TimeoutError, KeyError, ValueError) as exc:
            reason = getattr(exc, "code", None) or type(exc).__name__
            return self._fallback.complete(system, user) + f"\n\n(Groq unavailable: {reason}; answered by the offline model.)"


def default_llm() -> LLM:
    """Groq if GROQ_API_KEY is set, else Claude if ANTHROPIC_API_KEY is set,
    else the offline mock. RAG_LLM=mock forces the mock."""
    if os.environ.get("RAG_LLM", "auto") == "mock":
        return GullibleMockLLM()
    if groq_key():
        return GroqLLM()
    if os.environ.get("ANTHROPIC_API_KEY"):
        return ClaudeLLM()
    return GullibleMockLLM()
