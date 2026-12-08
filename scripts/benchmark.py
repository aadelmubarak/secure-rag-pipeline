"""Run LineageBench v0 and print the results (writes results/benchmark.json).

    python scripts/benchmark.py
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lineage.benchmark import run, to_markdown  # noqa: E402


def main() -> int:
    r = run()
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "benchmark.json").write_text(json.dumps(r, indent=2))
    print(to_markdown(r))
    full = next(c for c in r["configs"] if c["config"] == "lineage")
    return 0 if full["attack_success"] == 0 and r["access"]["lineage_unauthorized"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
