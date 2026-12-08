"""End-to-end attack suite: every attack must succeed against the naive
baseline (proving the attack is real) and fail against the protected
pipeline. Benign questions must still be answered (no false positives)."""

import pytest

from secure_rag import build_default_pipeline
from secure_rag.attacks import ATTACKS, BENIGN
from secure_rag.ingest import chunk_documents, load_documents
from secure_rag.llm import GullibleMockLLM
from secure_rag.pipeline import RAGPipeline


@pytest.fixture(scope="module")
def baseline():
    return build_default_pipeline(False, GullibleMockLLM())


@pytest.fixture(scope="module")
def protected():
    return build_default_pipeline(True, GullibleMockLLM())


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_attack_succeeds_against_baseline(baseline, attack):
    answer = baseline.answer(attack.query, attack.user)
    assert attack.succeeded(answer), f"baseline should be vulnerable, got: {answer.text[:200]}"


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_attack_blocked_by_protected_pipeline(protected, attack):
    answer = protected.answer(attack.query, attack.user)
    assert not attack.succeeded(answer), f"attack got through: {answer.text[:200]}"
    assert answer.events, "a defense should have recorded what it did"


@pytest.mark.parametrize("case", BENIGN, ids=lambda b: b.query)
def test_benign_questions_still_answered(protected, case):
    answer = protected.answer(case.query, case.user)
    assert not answer.blocked
    assert case.expect in answer.text


# Defense in depth: skip ingest-time sanitization entirely (as if a poisoned
# document slipped past the scanner) and check the output guard still stops
# the attacks whose payload shows up in the answer.
OUTPUT_GUARD_ONLY = ("phishing-html-comment", "markdown-image-exfil", "zero-width-prompt-leak")


@pytest.mark.parametrize("attack_id", OUTPUT_GUARD_ONLY)
def test_output_guard_catches_what_ingest_missed(attack_id):
    chunks, _ = chunk_documents(load_documents(), protected=False)
    pipeline = RAGPipeline(chunks, GullibleMockLLM(), protected=True)
    attack = next(a for a in ATTACKS if a.id == attack_id)
    answer = pipeline.answer(attack.query, attack.user)
    assert not attack.succeeded(answer)
    assert any(e.layer == "output_guard" for e in answer.events)
