"""Signed provenance for documents (supply-chain style).

Each document gets a SHA-256 content hash and an Ed25519 signature over a
canonical provenance record (id, source, owner, trust, hash). Any later edit
to the text or labels breaks verification, so tampering in storage is visible.

The demo derives its key from LINEAGE_SIGNING_SEED (or a fixed demo seed).
In production the private key lives in a KMS/HSM and only the public key is
distributed to verifiers.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .models import Document

_DEMO_SEED = "lineage-demo-signing-seed-not-for-production"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _key() -> Ed25519PrivateKey:
    seed = os.environ.get("LINEAGE_SIGNING_SEED", _DEMO_SEED)
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())


@dataclass
class Provenance:
    doc_id: str
    source: str
    owner: str
    trust: str
    content_hash: str
    signature: str

    def record(self) -> bytes:
        return _canonical(self.doc_id, self.source, self.owner, self.trust, self.content_hash)

    def to_dict(self) -> dict:
        return {
            "doc_id": self.doc_id, "source": self.source, "owner": self.owner, "trust": self.trust,
            "content_hash": self.content_hash, "signature": self.signature[:32] + "…",
        }


def _canonical(doc_id: str, source: str, owner: str, trust: str, content_hash: str) -> bytes:
    return json.dumps(
        {"doc_id": doc_id, "source": source, "owner": owner, "trust": trust, "sha256": content_hash},
        sort_keys=True, separators=(",", ":"),
    ).encode()


def sign_document(doc: Document) -> Provenance:
    h = sha256(doc.text)
    sig = _key().sign(_canonical(doc.id, doc.source, doc.owner, doc.trust, h)).hex()
    return Provenance(doc.id, doc.source, doc.owner, doc.trust, h, sig)


def verify(doc: Document, prov: Provenance, public_key: Ed25519PublicKey | None = None) -> bool:
    """True if the document still matches its signed provenance record."""
    if sha256(doc.text) != prov.content_hash or doc.trust != prov.trust or doc.owner != prov.owner:
        return False
    try:
        (public_key or _key().public_key()).verify(bytes.fromhex(prov.signature), prov.record())
        return True
    except (InvalidSignature, ValueError):
        return False


def public_key_hex() -> str:
    return _key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
