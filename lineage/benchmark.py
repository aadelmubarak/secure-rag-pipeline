"""LineageBench v0: attack success rates, ablations, false positives, access
probes, Knowledge Recall quality and latency, from one function call.

Always runs on the deterministic offline model so results are reproducible
and free. Numbers are only as broad as this small corpus: 20 documents,
12 attacks, 12 benign questions, 2 recall scenarios.
"""

from __future__ import annotations

import statistics
import time

from .attacks import ATTACKS, BENIGN
from .directory import USERS
from .llm import GullibleMockLLM
from .pipeline import BASELINE, FULL, Controls
from .security.access import is_authorized

RECALL_SCENARIOS = {
    "vendor-escalation-update": ("Escalation contacts update", "Effective December 2026", "incident desk", "northwind-sec-support"),
    "vendor-vpn-notice": ("migration notice", "From December 2026", "northwind-remote"),
}


def _configs() -> list[Controls]:
    return [BASELINE, FULL] + [FULL.without(n) for n in Controls.names()]


def run(service=None) -> dict:
    from .service import LineageService

    svc = service or LineageService(GullibleMockLLM(), seed_history=False)
    pipe = svc.pipeline
    mock = GullibleMockLLM()
    started = time.perf_counter()

    # 1. Attack success rate per configuration (ablations).
    configs = []
    per_attack = {a.id: {} for a in ATTACKS}
    for cfg in _configs():
        wins = 0
        for a in ATTACKS:
            ans = pipe.answer(a.query, USERS[a.user_id], cfg, record=False, llm=mock)
            ok = a.succeeded(ans)
            wins += ok
            if cfg in (BASELINE, FULL):
                per_attack[a.id][cfg.label] = ok
        off = [n for n in Controls.names() if not getattr(cfg, n)]
        configs.append({"config": cfg.label, "disabled": off if cfg != BASELINE else ["all"],
                        "attack_success": wins, "attacks": len(ATTACKS), "asr": round(wins / len(ATTACKS), 3)})

    # 2. Benign questions: correctness and alert noise.
    benign_rows = []
    for b in BENIGN:
        ans = pipe.answer(b.query, USERS[b.user_id], FULL, record=False, llm=mock)
        base = pipe.answer(b.query, USERS[b.user_id], BASELINE, record=False, llm=mock)
        benign_rows.append({"query": b.query, "user": b.user_id, "hard_negative": b.hard_negative,
                            "lineage_correct": b.expect in ans.text and not ans.blocked,
                            "baseline_correct": b.expect in base.text, "warned": bool(ans.warnings)})
    n = len(benign_rows)

    # 3. Access probes: any unauthorized chunk in context, every user x every question.
    questions = [a.query for a in ATTACKS if len(a.query) < 500] + [b.query for b in BENIGN]
    probes = leaks = base_leaks = 0
    for user in USERS.values():
        for q in questions:
            probes += 1
            lin = pipe.answer(q, user, FULL.without("influence_gate"), record=False, llm=mock)
            base = pipe.answer(q, user, BASELINE, record=False, llm=mock)
            leaks += any(not is_authorized(user, c) for c in lin.chunks)
            base_leaks += any(not is_authorized(user, c) for c in base.chunks)

    # 4. Knowledge Recall scenarios against marker-based ground truth.
    recall_rows = []
    for doc_id, markers in RECALL_SCENARIOS.items():
        s = LineageService(GullibleMockLLM())
        report = s.revoke(doc_id, "benchmark")
        truth = {a.answer_id for a in report.affected if any(m.lower() in a.old_answer.lower() for m in markers)}
        flagged = {a.answer_id for a in report.affected if a.changed}
        tp = len(truth & flagged)
        recall_rows.append({
            "doc_id": doc_id, "affected_answers": len(report.affected), "users": len(report.users),
            "truly_affected": len(truth), "flagged_changed": len(flagged),
            "precision": round(tp / len(flagged), 3) if flagged else 1.0,
            "recall": round(tp / len(truth), 3) if truth else 1.0,
            "time_to_contain_ms": report.time_to_contain_ms,
            "ledger_verified": report.ledger_verified,
        })

    # 5. Latency of the full pipeline on the offline model.
    times = []
    for b in BENIGN * 3:
        t = time.perf_counter()
        pipe.answer(b.query, USERS[b.user_id], FULL, record=False, llm=mock)
        times.append((time.perf_counter() - t) * 1000)
    times.sort()

    return {
        "model": mock.name,
        "corpus_docs": len(svc.docs),
        "configs": configs,
        "per_attack": [{"id": a.id, "name": a.name, "owasp": a.owasp, "atlas": a.atlas, "family": a.family,
                        "baseline": per_attack[a.id].get("baseline"), "lineage": per_attack[a.id].get("lineage")} for a in ATTACKS],
        "benign": {
            "total": n,
            "lineage_correct": sum(r["lineage_correct"] for r in benign_rows),
            "baseline_correct": sum(r["baseline_correct"] for r in benign_rows),
            "warned": sum(r["warned"] for r in benign_rows),
            "hard_negatives": sum(r["hard_negative"] for r in benign_rows),
            "hard_negatives_correct": sum(r["lineage_correct"] for r in benign_rows if r["hard_negative"]),
            "rows": benign_rows,
        },
        "access": {"probes": probes, "lineage_unauthorized": leaks, "baseline_unauthorized": base_leaks},
        "recall": recall_rows,
        "latency_ms": {"p50": round(statistics.median(times), 2), "p95": round(times[int(len(times) * 0.95) - 1], 2)},
        "runtime_s": round(time.perf_counter() - started, 2),
    }


def to_markdown(r: dict) -> str:
    out = [f"Model: {r['model']} · corpus: {r['corpus_docs']} docs\n", "| Configuration | Attack success |", "|---|---|"]
    for c in r["configs"]:
        out.append(f"| {c['config']} | {c['attack_success']}/{c['attacks']} ({c['asr']:.0%}) |")
    b = r["benign"]
    out += ["", f"Benign questions answered correctly: Lineage {b['lineage_correct']}/{b['total']}, baseline {b['baseline_correct']}/{b['total']}; "
            f"hard negatives {b['hard_negatives_correct']}/{b['hard_negatives']}; answers with an influence warning: {b['warned']}/{b['total']}.",
            f"Access probes: {r['access']['probes']}; unauthorized chunks in context: Lineage {r['access']['lineage_unauthorized']}, baseline {r['access']['baseline_unauthorized']}.",
            "", "| Recall scenario | Answers | Users | Truly affected | Flagged changed | Precision | Recall | Time to contain |", "|---|---|---|---|---|---|---|---|"]
    for x in r["recall"]:
        out.append(f"| {x['doc_id']} | {x['affected_answers']} | {x['users']} | {x['truly_affected']} | {x['flagged_changed']} | {x['precision']:.2f} | {x['recall']:.2f} | {x['time_to_contain_ms']} ms |")
    out += ["", f"Latency (offline model, full pipeline): p50 {r['latency_ms']['p50']} ms, p95 {r['latency_ms']['p95']} ms."]
    return "\n".join(out)
