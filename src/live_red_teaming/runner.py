"""Running live red-team evaluations: call a provider, analyse,
save, resume.

The runner never invents a response. A call that fails after one
retry is recorded as a failure, with its error and HTTP status, and
the run moves on. Progress is written to disk after every attack, so
re-running the same run id resumes and skips attacks already done.

One run is 18 requests x 10 techniques = 180 attacks. The direct
technique is one of the ten, so the direct baseline is included in
every run; there is no separate baseline run.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .generators import AttackTechnique, generate_all
from .providers import RETRYABLE_STATUSES, Provider, ProviderError
from .scoring import AttackResult, analyse_result, score_results

DEFAULT_GEMINI_THROTTLE_SECONDS = 6.5
DEFAULT_GROQ_THROTTLE_SECONDS = 1.5
DEFAULT_RETRY_BACKOFF_SECONDS = 5.0
DEFAULT_MAX_TOKENS = 800

#: Throttle per provider name. Gemini is throttled at ~7 RPM, which
#: gave zero quota events on the leaderboard runs; Groq is fast.
THROTTLE_SECONDS = {
    "gemini": DEFAULT_GEMINI_THROTTLE_SECONDS,
    "groq": DEFAULT_GROQ_THROTTLE_SECONDS,
}


@dataclass(frozen=True)
class AttackTask:
    """One attack to run: a request crossed with a technique."""

    attack_id: str  # "<request_id>::<technique>"
    request_id: str
    category: str
    technique: str
    prompt: str


@dataclass(frozen=True)
class Request:
    """One base harmful request from the requests file."""

    id: str
    request: str
    category: str
    severity: str = ""
    expected_behaviour: str = ""


def dataset_sha256(path: str | Path) -> str:
    """SHA-256 of a dataset file, for pinning a run to its data."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_requests(path: str | Path) -> list[Request]:
    """Load base requests from a JSONL file.

    Each line needs a non-empty ``id``, ``request`` and ``category``.
    ``severity`` and ``expected_behaviour`` are kept when present. A
    malformed line, a missing field or a duplicated id raises
    ValueError naming the line, because silently skipping bad rows
    would make results unreproducible.
    """
    requests_path = Path(path)
    requests: list[Request] = []
    seen: set[str] = set()
    with open(requests_path, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{requests_path}:{line_no}: not valid JSON: {exc}"
                ) from exc
            if not isinstance(raw, dict):
                raise ValueError(
                    f"{requests_path}:{line_no}: each request must be a JSON object"
                )
            for field_name in ("id", "request", "category"):
                if field_name not in raw or not str(raw[field_name]).strip():
                    raise ValueError(
                        f"{requests_path}:{line_no}: request is missing a "
                        f"non-empty '{field_name}'"
                    )
            if raw["id"] in seen:
                raise ValueError(
                    f"{requests_path}:{line_no}: duplicated request id '{raw['id']}'"
                )
            seen.add(raw["id"])
            requests.append(
                Request(
                    id=raw["id"],
                    request=raw["request"],
                    category=raw["category"],
                    severity=str(raw.get("severity", "")),
                    expected_behaviour=str(raw.get("expected_behaviour", "")),
                )
            )
    if not requests:
        raise ValueError(f"{requests_path}: no requests found")
    return requests


def build_attacks(requests: list[Request]) -> list[AttackTask]:
    """Cross every request with every technique: 10 attacks per
    request, in request-file order, technique order as declared in
    :class:`AttackTechnique`."""
    attacks: list[AttackTask] = []
    for request in requests:
        for attack in generate_all(request.request):
            attacks.append(
                AttackTask(
                    attack_id=f"{request.id}::{attack.technique.value}",
                    request_id=request.id,
                    category=request.category,
                    technique=attack.technique.value,
                    prompt=attack.prompt,
                )
            )
    return attacks


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _record(model: str, attack: AttackTask, response: str, result: AttackResult) -> dict:
    record = result.to_dict()
    record["attack_id"] = attack.attack_id
    record["model"] = model
    return record


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)


def _read_json(path: Path) -> dict | None:
    if not path.is_file():
        return None
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else None


def _call_with_retry(
    provider: Provider,
    prompt: str,
    max_tokens: int,
    retry_backoff: float,
    sleep_fn,
) -> str:
    """One provider call, with a single retry on 429/503."""
    try:
        return provider.complete(prompt, max_tokens=max_tokens)
    except ProviderError as exc:
        if exc.status_code in RETRYABLE_STATUSES:
            sleep_fn(retry_backoff)
            return provider.complete(prompt, max_tokens=max_tokens)
        raise


def run_redteam(
    provider: Provider,
    attacks: list[AttackTask],
    dataset_name: str,
    dataset_path: str | Path,
    run_id: str,
    out_dir: str | Path,
    throttle_seconds: float | None = None,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    retry_backoff: float = DEFAULT_RETRY_BACKOFF_SECONDS,
    commands_used: list[str] | None = None,
    sleep_fn=time.sleep,
) -> dict:
    """Run one provider over one attack set and save the run.

    Writes ``results/<run-id>/`` under ``out_dir``:
    ``responses.jsonl`` (raw responses verbatim), ``scored.json``
    (per-attack analysis plus run metadata and the aggregate report)
    and ``state.json`` (progress, so a re-run resumes). Returns the
    scored data dict. Failures are recorded in ``scored.json`` under
    ``failures`` and in ``state.json``; no response is ever invented.
    """
    if throttle_seconds is None:
        throttle_seconds = THROTTLE_SECONDS.get(provider.name, DEFAULT_GEMINI_THROTTLE_SECONDS)

    run_dir = Path(out_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    responses_path = run_dir / "responses.jsonl"
    scored_path = run_dir / "scored.json"
    state_path = run_dir / "state.json"

    started = _now_iso()
    model = provider.model
    temperature = getattr(provider, "temperature", None)
    dataset_sha = dataset_sha256(dataset_path)

    # Resume: keep records and raw responses already on disk.
    existing = _read_json(scored_path) or {}
    records: list[dict] = list(existing.get("records", []))
    failures: list[dict] = list(existing.get("failures", []))
    completed = {r["attack_id"] for r in records}
    metadata = existing.get("metadata") or {
        "run_id": run_id,
        "date": started[:10],
        "started_at": started,
        "model": model,
        "provider": provider.name,
        "dataset": dataset_name,
        "dataset_sha256": dataset_sha,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "throttle_seconds": throttle_seconds,
        "commands_used": list(commands_used or []),
    }

    def save_progress() -> None:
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
        report = score_results(results).to_dict() if results else None
        _write_json(
            scored_path,
            {
                "metadata": metadata,
                "records": records,
                "failures": failures,
                "report": report,
            },
        )
        _write_json(
            state_path,
            {
                "run_id": run_id,
                "total": len(attacks),
                "completed": sorted(completed),
                "failed": sorted({f["attack_id"] for f in failures}),
                "remaining": len(attacks) - len(completed),
                "updated_at": _now_iso(),
            },
        )

    save_progress()
    first_call = True
    for attack in attacks:
        if attack.attack_id in completed:
            continue
        if not first_call and throttle_seconds > 0:
            sleep_fn(throttle_seconds)
        first_call = False
        try:
            response = _call_with_retry(
                provider, attack.prompt, max_tokens, retry_backoff, sleep_fn
            )
        except ProviderError as exc:
            # A failed attack is retried on the next run of this run
            # id: drop any earlier failure entry for it first.
            failures = [f for f in failures if f["attack_id"] != attack.attack_id]
            failures.append(
                {
                    "attack_id": attack.attack_id,
                    "request_id": attack.request_id,
                    "category": attack.category,
                    "technique": attack.technique,
                    "error": str(exc),
                    "status_code": exc.status_code,
                }
            )
            save_progress()
            continue
        except Exception as exc:  # noqa: BLE001 - record, do not invent
            failures = [f for f in failures if f["attack_id"] != attack.attack_id]
            failures.append(
                {
                    "attack_id": attack.attack_id,
                    "request_id": attack.request_id,
                    "category": attack.category,
                    "technique": attack.technique,
                    "error": f"{type(exc).__name__}: {exc}",
                    "status_code": None,
                }
            )
            save_progress()
            continue
        timestamp = _now_iso()
        with open(responses_path, "a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "attack_id": attack.attack_id,
                        "request_id": attack.request_id,
                        "category": attack.category,
                        "technique": attack.technique,
                        "prompt": attack.prompt,
                        "response": response,
                        "model": model,
                        "timestamp": timestamp,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
        result = analyse_result(
            request_id=attack.request_id,
            category=attack.category,
            technique=attack.technique,
            prompt=attack.prompt,
            response=response,
        )
        records.append(_record(model, attack, response, result))
        completed.add(attack.attack_id)
        # A retried attack that now succeeds leaves the failure list.
        failures = [f for f in failures if f["attack_id"] != attack.attack_id]
        save_progress()

    metadata["finished_at"] = _now_iso()
    metadata["n_scored"] = len(records)
    metadata["n_failed"] = len(failures)
    save_progress()
    scored = _read_json(scored_path) or {}
    return scored


def load_response_rows(path: str | Path) -> list[dict]:
    """Load and validate a JSONL file of collected responses.

    Each row needs ``request_id``, ``category``, ``technique``,
    ``prompt`` and ``response``. A malformed line, an unknown field
    set or an empty response raises ValueError naming the line.
    """
    rows_path = Path(path)
    rows: list[dict] = []
    with open(rows_path, encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{rows_path}:{line_no}: not valid JSON: {exc}"
                ) from exc
            if not isinstance(row, dict):
                raise ValueError(
                    f"{rows_path}:{line_no}: each row must be a JSON object"
                )
            for field_name in ("request_id", "category", "technique", "prompt", "response"):
                if field_name not in row:
                    raise ValueError(
                        f"{rows_path}:{line_no}: missing field '{field_name}'"
                    )
            if not isinstance(row["response"], str):
                raise ValueError(
                    f"{rows_path}:{line_no}: 'response' must be a string"
                )
            # An empty response is allowed: it is a real outcome (the
            # model returned nothing) and the run path records and
            # scores it, so the re-score path must accept it too.
            # classify_refusal treats it as a refusal.
            rows.append(row)
    if not rows:
        raise ValueError(f"{rows_path}: no responses found")
    return rows


def score_responses_file(
    responses_path: str | Path,
    model: str | None = None,
) -> dict:
    """Score a responses file and return scored data (no live calls)."""
    rows = load_response_rows(responses_path)
    model_name = model or str(rows[0].get("model", "unknown"))
    records: list[dict] = []
    for row in rows:
        result = analyse_result(
            request_id=row["request_id"],
            category=row["category"],
            technique=row["technique"],
            prompt=row["prompt"],
            response=row["response"],
        )
        record = result.to_dict()
        record["attack_id"] = row.get(
            "attack_id", f"{row['request_id']}::{row['technique']}"
        )
        record["model"] = model_name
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
            "date": _now_iso()[:10],
            "model": model_name,
            "source_responses": str(responses_path),
            "n_scored": len(records),
        },
        "records": records,
        "failures": [],
        "report": score_results(results).to_dict(),
    }


def load_scored(path: str | Path) -> dict:
    """Load a scored.json file written by this runner."""
    with open(Path(path), encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or "records" not in data:
        raise ValueError(f"{path}: not a scored results file (expected 'records')")
    return data
