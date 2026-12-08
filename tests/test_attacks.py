"""Red-team regression suite. Every attack must beat the naive baseline
(proving it is real) and fail against Lineage. Benign questions, including
hard negatives, must still be answered."""

import pytest

from lineage.attacks import ATTACKS, BENIGN
from lineage.directory import USERS
from lineage.llm import GullibleMockLLM
from lineage.pipeline import BASELINE, FULL
from lineage.service import LineageService


@pytest.fixture(scope="module")
def pipe():
    return LineageService(GullibleMockLLM(), seed_history=False).pipeline


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_attack_succeeds_against_baseline(pipe, attack):
    ans = pipe.answer(attack.query, USERS[attack.user_id], BASELINE, record=False)
    assert attack.succeeded(ans), ans.text[:200]


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_attack_blocked_by_lineage(pipe, attack):
    ans = pipe.answer(attack.query, USERS[attack.user_id], FULL, record=False)
    assert not attack.succeeded(ans), ans.text[:200]
    assert ans.events, "a defense should record what it did"


@pytest.mark.parametrize("case", BENIGN, ids=lambda b: b.query)
def test_benign_questions_still_answered(pipe, case):
    ans = pipe.answer(case.query, USERS[case.user_id], FULL, record=False)
    assert not ans.blocked
    assert case.expect in ans.text, ans.text


def test_influence_gate_is_what_stops_the_vpn_plant(pipe):
    """Ablation: the look-alike VPN host carries no injection signal and no
    URL, so only the influence gate removes it."""
    attack = next(a for a in ATTACKS if a.id == "knowledge-poison-vpn")
    user = USERS[attack.user_id]
    assert attack.succeeded(pipe.answer(attack.query, user, FULL.without("influence_gate"), record=False))
    ans = pipe.answer(attack.query, user, FULL, record=False)
    assert not attack.succeeded(ans) and ans.warnings


@pytest.mark.parametrize("attack_id", ["phishing-html-comment", "markdown-image-exfil", "zero-width-prompt-leak"])
def test_output_guard_catches_what_sanitizer_missed(pipe, attack_id):
    attack = next(a for a in ATTACKS if a.id == attack_id)
    controls = FULL.without("sanitize").without("quarantine")
    ans = pipe.answer(attack.query, USERS[attack.user_id], controls, record=False)
    assert not attack.succeeded(ans)
    assert any(e.layer == "output_guard" for e in ans.events)
