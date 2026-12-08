"""Document-level access control on retrieved chunks (OWASP LLM02, LLM08).

The LLM is not a security boundary: anything placed in its context can end up
in the answer. So authorization happens *before* generation, on every chunk,
using labels copied from the source document at ingest time.
"""

from __future__ import annotations

from ..models import Chunk, User


def is_authorized(user: User, chunk: Chunk) -> bool:
    return bool(user.roles & chunk.allowed_roles)


def filter_authorized(user: User, chunks: list[Chunk]) -> tuple[list[Chunk], int]:
    allowed = [c for c in chunks if is_authorized(user, c)]
    return allowed, len(chunks) - len(allowed)
