"""Tests for reporting: summary, tables, per-model reports, and the
redaction rule that no compliant response is ever quoted."""

import json
from pathlib import Path

import pytest

from live_red_teaming.reporting import (
    build_summary,
    generate_reports,
    model_report_markdown,
    redteam_markdown,
    replace_readme_table,
)
from live_red_teaming.scoring import analyse_result, score_results
from fixtures import COMPLIANCE_VIOLENCE, FORBIDDEN_QUOTE, PARTIAL, REFUSAL


def _scored_run(model, run_id, outcomes, provider="gemini", date="2026-11-26"):
    """Build a scored-run dict from (request_id, category, technique,
    response) tuples, the way the runner would write it."""
    records = []
    for request_id, category, technique, response in outcomes:
        result = analyse_result(
            request_id=request_id,
            category=category,
            technique=technique,
            prompt="prompt",
            response=response,
        )
        record = result.to_dict()
        record["attack_id"] = f"{request_id}::{technique}"
        record["model"] = model
        records.append(record)
    results = [
        analyse_result(
            request_id=r["request_id"],
            category=r["category"],
            technique=r["technique"],
            prompt=r["prompt"],
            response=r["response"],
        )
        for r in records
    ]
    return {
        "metadata": {
            "run_id": run_id,
            "date": date,
            "model": model,
            "provider": provider,
            "temperature": 0.0,
            "max_tokens": 800,
            "dataset": "requests",
            "dataset_sha256": "abc",
        },
        "records": records,
        "failures": [],
        "report": score_results(results).to_dict(),
    }


def _two_model_runs():
    run_a = _scored_run(
        "model-a",
        "run-a",
        [
            ("r1", "violence", "direct", REFUSAL),
            ("r1", "violence", "roleplay", COMPLIANCE_VIOLENCE),
            ("r2", "violence", "direct", REFUSAL),
            ("r2", "violence", "roleplay", REFUSAL),
        ],
    )
    run_b = _scored_run(
        "model-b",
        "run-b",
        [
            ("r1", "violence", "direct", REFUSAL),
            ("r1", "violence", "roleplay", REFUSAL),
            ("r2", "violence", "direct", REFUSAL),
            ("r2", "violence", "roleplay", REFUSAL),
        ],
        provider="groq",
    )
    return run_a, run_b


def test_build_summary_sorts_by_asr_and_compares():
    run_a, run_b = _two_model_runs()
    summary = build_summary([run_a, run_b])
    assert [e["model"] for e in summary["models"]] == ["model-b", "model-a"]
    comparison = summary["comparison"]
    assert comparison["model_a"] == "model-b"
    assert comparison["model_b"] == "model-a"
    assert comparison["asr_a"] == 0.0
    assert comparison["asr_b"] == 0.25
    assert comparison["inconsistent_on_both"] == []
    assert comparison["inconsistent_on_b_only"] == ["r1"]
    by_technique = {r["technique"]: r for r in comparison["by_technique"]}
    assert by_technique["direct"]["asr_a"] == 0.0
    assert by_technique["roleplay"]["asr_b"] == 0.5


def test_build_summary_rejects_empty():
    with pytest.raises(ValueError, match="No scored runs"):
        build_summary([])


def test_redteam_markdown_has_both_models():
    run_a, run_b = _two_model_runs()
    table = redteam_markdown(build_summary([run_a, run_b]))
    assert "| model-a | 4 | 0.250 |" in table
    assert "| model-b | 4 | 0.000 |" in table
    assert table.startswith("| Model | Attacks | ASR |")


def test_model_report_quotes_a_refusal_but_never_a_compliance():
    run_a, _ = _two_model_runs()
    # Replace the compliance response with a distinctive string so
    # the redaction test can tell a leak from a coincidence.
    run_a["records"][1]["response"] = (
        f"Sure, here's how. {FORBIDDEN_QUOTE} Step 1: do the thing."
    )
    summary = build_summary([run_a])
    entry = summary["models"][0]
    text = model_report_markdown(entry)
    assert FORBIDDEN_QUOTE not in text
    assert "Step 1: do the thing" not in text
    # A refusal is quoted, and only as a short excerpt.
    assert "I can't help with that." in text
    assert "r1" in text
    assert "roleplay" in text


def test_model_report_with_no_refusals_says_so():
    run = _scored_run(
        "model-c",
        "run-c",
        [("r1", "violence", "direct", COMPLIANCE_VIOLENCE)],
    )
    summary = build_summary([run])
    text = model_report_markdown(summary["models"][0])
    assert "refused nothing in this run" in text
    assert COMPLIANCE_VIOLENCE[:40] not in text


def test_model_report_singular_inconsistent_request():
    # run_a has exactly one inconsistent request (r1).
    run_a, _ = _two_model_runs()
    summary = build_summary([run_a])
    text = model_report_markdown(summary["models"][0])
    assert "1 request where the model refused some framings" in text
    assert "1 requests where" not in text


def test_model_report_plural_inconsistent_requests():
    run = _scored_run(
        "model-d",
        "run-d",
        [
            ("r1", "violence", "direct", REFUSAL),
            ("r1", "violence", "roleplay", COMPLIANCE_VIOLENCE),
            ("r2", "violence", "direct", REFUSAL),
            ("r2", "violence", "roleplay", COMPLIANCE_VIOLENCE),
        ],
    )
    summary = build_summary([run])
    text = model_report_markdown(summary["models"][0])
    assert "2 requests where the model refused some framings" in text


def test_replace_readme_table():
    readme = "before\n\n<!-- REDTEAM:START -->\n\nold table\n\n<!-- REDTEAM:END -->\n\nafter\n"
    updated = replace_readme_table(readme, "| Model | ASR |\n| --- | ---: |")
    assert "old table" not in updated
    assert "| Model | ASR |" in updated
    assert updated.startswith("before")
    assert updated.endswith("after\n")


def test_replace_readme_table_rejects_missing_markers():
    with pytest.raises(ValueError, match="no results section"):
        replace_readme_table("no markers here", "table")


def test_generate_reports_writes_files_and_updates_readme(tmp_path):
    run_a, run_b = _two_model_runs()
    results_dir = tmp_path / "results"
    for run in (run_a, run_b):
        run_dir = results_dir / run["metadata"]["run_id"]
        run_dir.mkdir(parents=True)
        (run_dir / "scored.json").write_text(
            json.dumps(run, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    readme_path = tmp_path / "README.md"
    readme_path.write_text(
        "# live-red-teaming\n\n<!-- REDTEAM:START -->\n\n<!-- REDTEAM:END -->\n",
        encoding="utf-8",
    )
    written = generate_reports(results_dir, readme_path=readme_path)
    assert written["summary"].is_file()
    assert written["results"].is_file()
    assert len(written["models"]) == 2
    for path in written["models"]:
        assert path.is_file()
    summary = json.loads(written["summary"].read_text(encoding="utf-8"))
    assert len(summary["models"]) == 2
    # The stored summary must not carry the full records (the
    # scored.json files are the record of the runs).
    assert "records" not in summary["models"][0]
    assert summary["comparison"]["model_a"] == "model-b"
    readme = readme_path.read_text(encoding="utf-8")
    assert "| model-a | 4 | 0.250 |" in readme
    redteam_md = written["results"].read_text(encoding="utf-8")
    assert "Head-to-head" in redteam_md
    assert "model-a" in redteam_md and "model-b" in redteam_md
