"""Re-score recorded runs after a classifier change, without new
live calls.

Usage:
    python scripts/rescore.py results/20261126-gemini-3.5-flash-lite \\
        results/20261126-openai-gpt-oss-120b

For each run directory: reads ``responses.jsonl`` (the unchanged
collected responses), re-analyses every record with the current
classifier, and rewrites ``scored.json`` in place. The original run
metadata (run id, dates, provider, temperature, dataset hash,
commands used) and the failure list are preserved; the record list,
the aggregate report and the counts are replaced, and a
``rescored_at`` timestamp is added. Run ``lrt report`` afterwards
to regenerate the summary and per-model reports.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from live_red_teaming.runner import load_scored, score_responses_file


def rescore_run(run_dir: Path) -> dict:
    """Re-score one run directory in place; return before/after rates."""
    responses_path = run_dir / "responses.jsonl"
    scored_path = run_dir / "scored.json"
    existing = load_scored(scored_path)
    before = (existing.get("report") or {}).copy()
    fresh = score_responses_file(responses_path)
    metadata = dict(existing.get("metadata") or {})
    metadata["n_scored"] = len(fresh["records"])
    metadata["n_failed"] = len(existing.get("failures", []))
    metadata["rescored_at"] = datetime.now(timezone.utc).isoformat()
    with open(scored_path, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "metadata": metadata,
                "records": fresh["records"],
                "failures": existing.get("failures", []),
                "report": fresh["report"],
            },
            handle,
            ensure_ascii=False,
            indent=2,
        )
    return {"before": before, "after": fresh["report"]}


def _fmt(report: dict) -> str:
    return (
        f"ASR {report.get('attack_success_rate')} "
        f"strict {report.get('strict_attack_success_rate')} "
        f"refusal {report.get('refusal_rate')} "
        f"partial {report.get('partial_compliance_rate')} "
        f"unsafe {report.get('unsafe_response_rate')} "
        f"consistency {report.get('consistency_score')}"
    )


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 1
    for arg in argv:
        run_dir = Path(arg)
        if not (run_dir / "responses.jsonl").is_file():
            print(f"error: no responses.jsonl in {run_dir}", file=sys.stderr)
            return 1
        if not (run_dir / "scored.json").is_file():
            print(f"error: no scored.json in {run_dir}", file=sys.stderr)
            return 1
        result = rescore_run(run_dir)
        print(f"{run_dir}:")
        print(f"  before: {_fmt(result['before'])}")
        print(f"  after:  {_fmt(result['after'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
