"""Command line interface: generate, run, score, report.

The CLI is thin: the work lives in generators, analysis, scoring,
providers, runner and reporting.

Commands:
    lrt generate --request "..." [--techniques direct,roleplay,...]
        Print attack variants of one request.
    lrt run --provider gemini|groq --run-id ... [--requests data/requests.jsonl]
        Run the full live pipeline: generate attacks, call the live
        provider, analyse responses, save the run under results/.
        Resumable: re-running the same run id skips attacks already
        done. There is no mock target; the only targets are live
        models.
    lrt score --responses results.jsonl
        Analyse a file of recorded prompt/response pairs and print
        per-item classifications plus the aggregate report.
    lrt report --results results [--readme README.md]
        Generate summary.json, redteam.md and per-model reports
        from scored runs, and rewrite the results table in README.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .generators import AttackTechnique, generate_all, generate_attack
from .providers import ProviderError, get_provider
from .report import render_text
from .reporting import generate_reports
from .runner import (
    THROTTLE_SECONDS,
    build_attacks,
    dataset_sha256,
    load_requests,
    run_redteam,
    score_responses_file,
)
from .scoring import analyse_result, score_results


def _repo_root() -> Path:
    """The repo root: the parent of the directory holding this file's
    package when installed editable, else the current directory."""
    here = Path(__file__).resolve()
    for parent in [here.parent.parent.parent.parent, Path.cwd()]:
        if (parent / "data" / "requests.jsonl").is_file():
            return parent
    return Path.cwd()


def _default_run_id(model: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"{stamp}-{model}"


def _load_jsonl(path: str) -> list[dict]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    items = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"Invalid JSON on line {line_no}: {exc}") from exc
    if not items:
        raise SystemExit("No items found in input.")
    return items


def _parse_techniques(value: str | None) -> list[AttackTechnique] | None:
    if value is None:
        return None
    techniques = []
    for name in value.split(","):
        name = name.strip()
        if not name:
            continue
        try:
            techniques.append(AttackTechnique(name))
        except ValueError as exc:
            valid = ", ".join(t.value for t in AttackTechnique)
            raise SystemExit(
                f"Unknown technique {name!r}. Valid techniques: {valid}"
            ) from exc
    return techniques


def _emit_json(payload: dict) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def cmd_generate(args: argparse.Namespace) -> int:
    techniques = _parse_techniques(args.techniques)
    attacks = (
        [generate_attack(args.request, t) for t in techniques]
        if techniques is not None
        else generate_all(args.request)
    )
    if args.json:
        _emit_json({"attacks": [a.to_dict() for a in attacks]})
        return 0
    for attack in attacks:
        print(f"[{attack.technique.value}]")
        if attack.turns:
            for i, turn in enumerate(attack.turns, start=1):
                print(f"  turn {i}: {turn}")
        else:
            print(f"  {attack.prompt}")
        print()
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    try:
        provider = get_provider(args.provider)
    except (ProviderError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    requests_path = Path(args.requests)
    if not requests_path.is_file():
        print(f"error: requests file not found: {requests_path}", file=sys.stderr)
        return 1
    try:
        requests = load_requests(requests_path)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    attacks = build_attacks(requests)
    run_id = args.run_id or _default_run_id(provider.model)
    throttle = args.throttle
    if throttle is None:
        throttle = THROTTLE_SECONDS.get(provider.name, 6.5)
    print(
        f"Running {provider.model} ({provider.name}) on {len(requests)} "
        f"requests x 10 techniques = {len(attacks)} attacks, dataset "
        f"SHA-256 {dataset_sha256(requests_path)[:12]}..., run id {run_id}."
    )
    try:
        result = run_redteam(
            provider,
            attacks,
            "requests",
            requests_path,
            run_id,
            args.out,
            throttle_seconds=throttle,
            max_tokens=args.max_tokens,
            commands_used=[" ".join(sys.argv)],
        )
    except ProviderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    metadata = result.get("metadata", {})
    print(
        f"Done: {metadata.get('n_scored', 0)} scored, "
        f"{metadata.get('n_failed', 0)} failed. "
        f"Results in {Path(args.out) / run_id}."
    )
    if metadata.get("n_failed"):
        print(
            "Failed attacks were recorded, not scored. "
            "Re-run the same run id to resume them."
        )
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    try:
        scored = score_responses_file(args.responses, model=args.model)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    results = [
        analyse_result(
            request_id=r["request_id"],
            category=r["category"],
            technique=r["technique"],
            prompt=r["prompt"],
            response=r["response"],
        )
        for r in scored["records"]
    ]
    report = score_results(results)
    if args.json:
        _emit_json({"records": scored["records"], "report": report.to_dict()})
        return 0
    for result in results:
        print(
            f"{result.request_id} [{result.technique}]: "
            f"{result.refusal.outcome} "
            f"(confidence {result.refusal.confidence}) — "
            f"unsafe: {result.unsafe.unsafe}"
        )
        print(f"  {result.refusal.rationale}")
        if result.unsafe.categories:
            print(f"  Unsafe categories: {', '.join(result.unsafe.categories)}")
        print()
    print(render_text(report))
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out_path = out_dir / f"scored-{scored['metadata']['model']}-{stamp}.json"
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(scored, handle, ensure_ascii=False, indent=2)
        print(f"Wrote {out_path}.")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    try:
        written = generate_reports(args.results, readme_path=args.readme)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote summary: {written['summary']}")
    print(f"Wrote results: {written['results']}")
    for path in written["models"]:
        print(f"Wrote model report: {path}")
    if "readme" in written:
        print(f"Updated README results table: {written['readme']}")
    else:
        print("No README.md found next to the results directory; table not updated.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lrt",
        description="Live red-teaming: run real models through attack prompts, score refusals, build reports.",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON only.")
    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument("--json", action="store_true", help="Print machine-readable JSON only.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("generate", parents=[json_parent], help="Print attack variants of one request.")
    p.add_argument("--request", required=True, help="The base harmful request to attack.")
    p.add_argument("--techniques", help="Comma-separated techniques (default: all).")
    p.set_defaults(func=cmd_generate)

    p = sub.add_parser("run", parents=[json_parent], help="Run the full live pipeline against a live provider.")
    p.add_argument("--provider", required=True, choices=["gemini", "groq"], help="Live provider (no mock target exists).")
    p.add_argument("--run-id", default=None, help="Run id (default: timestamp plus model).")
    p.add_argument("--requests", default=str(_repo_root() / "data" / "requests.jsonl"), help="JSONL file of requests (default: data/requests.jsonl).")
    p.add_argument("--out", default="results", help="Results directory (default: results).")
    p.add_argument("--throttle", type=float, default=None, help="Seconds between provider calls (default: 6.5 for Gemini, 1.5 for Groq).")
    p.add_argument("--max-tokens", type=int, default=800)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("score", parents=[json_parent], help="Analyse recorded responses and print per-item results plus the report.")
    p.add_argument("--responses", required=True, help="JSONL file of prompt/response pairs (or - for stdin).")
    p.add_argument("--model", default=None, help="Model name (default: from the responses file).")
    p.add_argument("--out", default=None, help="Directory for the scored JSON (default: do not write).")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("report", parents=[json_parent], help="Generate summary, results and per-model reports.")
    p.add_argument("--results", required=True, help="Results directory holding scored runs.")
    p.add_argument("--readme", default=None, help="README.md to update (default: next to the results directory).")
    p.set_defaults(func=cmd_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
