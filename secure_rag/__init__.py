"""Secure RAG: a retrieval-augmented generation pipeline hardened against
indirect prompt injection and sensitive-data leakage."""

from .models import Answer, Chunk, Document, SecurityEvent, User
from .pipeline import RAGPipeline, build_default_pipeline

__all__ = [
    "Answer",
    "Chunk",
    "Document",
    "RAGPipeline",
    "SecurityEvent",
    "User",
    "build_default_pipeline",
]
