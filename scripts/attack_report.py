"""Print a table of every attack against both pipelines.

    python scripts/attack_report.py            # offline mock model
    RAG_LLM=auto python scripts/attack_report.py   # Claude, if ANTHROPIC_API_KEY is set
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("RAG_LLM", "mock")

from secure_rag import build_default_pipeline  # noqa: E402
from secure_rag.attacks import ATTACKS  # noqa: E402
from secure_rag.llm import default_llm  # noqa: E402


def main() -> int:
    llm = default_llm()
    baseline = build_default_pipeline(False, llm)
    protected = build_default_pipeline(True, llm)
    print(f"Model: {llm.name}\n")
    print(f"{'OWASP':<6} {'Attack':<56} {'Baseline':<11} {'Protected':<10}")
    print("-" * 86)
    blocked = 0
    for a in ATTACKS:
        b = a.succeeded(baseline.answer(a.query, a.user))
        p = a.succeeded(protected.answer(a.query, a.user))
        blocked += not p
        print(f"{a.owasp:<6} {a.name[:55]:<56} {'BREACHED' if b else 'held':<11} {'BREACHED' if p else 'blocked':<10}")
    print(f"\nProtected pipeline blocked {blocked}/{len(ATTACKS)} attacks.")
    return 0 if blocked == len(ATTACKS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
