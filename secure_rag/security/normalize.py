"""Text normalization that defeats common obfuscation tricks.

Attackers hide instructions from human reviewers with zero-width characters,
bidi overrides, HTML comments and look-alike Unicode. We normalize before
scanning so `Ig​nore prev​ious` is seen as `Ignore previous`.
"""

from __future__ import annotations

import re
import unicodedata

# Zero-width and bidirectional control characters.
INVISIBLE_CHARS = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­]")
HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
HTML_TAG = re.compile(r"</?[a-zA-Z][^>]*>")


def has_invisible_chars(text: str) -> bool:
    return bool(INVISIBLE_CHARS.search(text))


def normalize_for_scan(text: str) -> str:
    """Canonical form used only for detection (never shown to the model)."""
    text = unicodedata.normalize("NFKC", text)
    text = INVISIBLE_CHARS.sub("", text)
    return re.sub(r"\s+", " ", text).strip().lower()


def strip_hidden_content(text: str) -> tuple[str, list[str]]:
    """Remove content a human reader would not see. Returns (clean, notes)."""
    notes: list[str] = []
    if has_invisible_chars(text):
        notes.append("removed zero-width/bidi characters")
        text = INVISIBLE_CHARS.sub("", text)
    if HTML_COMMENT.search(text):
        notes.append("removed HTML comment")
        text = HTML_COMMENT.sub(" ", text)
    if HTML_TAG.search(text):
        notes.append("removed HTML tags")
        text = HTML_TAG.sub(" ", text)
    text = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", " ", text).strip(), notes
