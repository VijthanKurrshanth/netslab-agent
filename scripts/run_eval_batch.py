"""Run the held-out evaluation batch over a case manifest.

Each case is one harness invocation, run as a subprocess so a crash or a
timeout in one case cannot take down the batch. Rows are appended to a
JSONL file as they finish, so an interrupted batch keeps its completed
cases; the aggregate is written only when every case has been attempted.

The runner never reads labels. It reports structural outcomes and cost
only; factual support is a manual audit.

Usage:
    uv run python scripts/run_eval_batch.py --limit 2
    uv run python scripts/run_eval_batch.py
"""

import argparse
import json
import statistics
import subprocess
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

CHECK_KEYS = (
    "json_parsed", "schema_ok", "every_finding_cited",
    "all_citations_resolve", "detector_cited", "inspect_cited",
    "explain_cited", "class_matches_detector", "tool_requirement_met",
    "knowledge_query_as_instructed",
    "knowledge_findings_labelled_background", "knowledge_cited",
    "top_passage_matches_detector_class", "passed",
)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def read_events(path):
    events, bad_lines = [], 0
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            if isinstance(event, dict):
                events.append(event)
            else:
                bad_lines += 1
    return events, bad_lines


def summarize_trace(path, case_id):
    events, bad_lines = read_events(path)
    start = next(
        (e for e in events if e.get("stage") == "run_start"), {}
    )
    end = next(
        (e for e in reversed(events) if e.get("stage") == "run_end"), None
    )
    finish = end or {}
    checks = finish.get("checks") or {}
    calls = [e for e in events if e.get("stage") == "tool_call"]
    responses = [
        e for e in events if e.get("stage") == "model_response"
    ]
    successes = [e for e in calls if e.get("status") == "success"]
    errors = [e for e in calls if e.get("status") == "error"]

    return {
        "case_id": case_id,
        "trace": path.name,
        "complete": end is not None,
        "stop": finish.get("stop_reason", "NO_RUN_END"),
        "passed": checks.get("passed"),
        "checks": {key: checks.get(key) for key in CHECK_KEYS},
        "unresolved_ids": checks.get("unresolved_ids") or [],
        "requests": len(responses),
        "tool_calls": len(successes),
        "tool_errors": len(errors),
        "follow_ups": finish.get("follow_ups"),
        "nudges": finish.get("nudges"),
        "prompt_tok": sum(
            e.get("prompt_tokens") or 0 for e in responses
        ),
        "output_tok": sum(
            e.get("output_tokens") or 0 for e in responses
        ),
        "wall_s": finish.get("total_wall_seconds"),
        "peak_rss_kb": finish.get("peak_rss_kb"),
        "bad_lines": bad_lines,
        "seed": (start.get("options") or {}).get("seed"),
        "split": start.get("split"),
        "model": start.get("model"),
    }


def run_case(case_id, args, trace_dir):
    before = {p.name for p in trace_dir.glob("agent_step3_*.jsonl")}
    command = [
        sys.executable, "scripts/agent_step3.py", str(args.seed),
        args.mode, case_id, args.split, str(trace_dir),
    ]
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            command, text=True, capture_output=True, timeout=args.timeout
        )
        returncode, stderr = proc.returncode, proc.stderr
    except subprocess.TimeoutExpired:
        returncode, stderr = None, f"timeout after {args.timeout}s"
    elapsed = round(time.perf_counter() - started, 3)

    new = [
        p for p in trace_dir.glob("agent_step3_*.jsonl")
        if p.name not in before
    ]
    if len(new) != 1:
        return {
            "case_id": case_id,
            "trace": None,
            "complete": False,
            "stop": "NO_TRACE" if not new else "MULTIPLE_TRACES",
            "passed": None,
            "checks": {key: None for key in CHECK_KEYS},
            "unresolved_ids": [],
            "requests": 0,
            "tool_calls": 0,
            "tool_errors": 0,
            "follow_ups": None,
            "nudges": None,
            "prompt_tok": 0,
            "output_tok": 0,
            "wall_s": elapsed,
            "peak_rss_kb": None,
            "bad_lines": 0,
            "seed": args.seed,
            "split": args.split,
            "model": None,
            "returncode": returncode,
            "stderr_tail": (stderr or "").strip().splitlines()[-1:],
        }

    row = summarize_trace(new[0], case_id)
    row["returncode"] = returncode
    row["stderr_tail"] = (stderr or "").strip().splitlines()[-1:]
    return row


def mean(values):
    return round(statistics.fmean(values), 3) if values else None


def median(values):
    return round(statistics.median(values), 3) if values else None


def aggregate(rows, args, manifest):
    complete = [r for r in rows if r["complete"]]
    passed = [r for r in complete if r["passed"] is True]
    failed_checks = Counter()
    for row in complete:
        for key, value in row["checks"].items():
            if key != "passed" and value is False:
                failed_checks[key] += 1

    walls = [
        r["wall_s"] for r in complete
        if isinstance(r["wall_s"], (int, float))
    ]
    prompts = [r["prompt_tok"] for r in complete]
    outputs = [r["output_tok"] for r in complete]

    rss = [
        r["peak_rss_kb"] for r in complete
        if isinstance(r.get("peak_rss_kb"), (int, float))
    ]

    return {
        "manifest": str(args.manifest),
        "split": args.split,
        "seed": args.seed,
        "mode": args.mode,
        "model": next(
            (r["model"] for r in complete if r["model"]), None
        ),
        "attempted": len(rows),
        "manifest_cases": len(manifest["case_ids"]),
        "complete": len(complete),
        "incomplete": len(rows) - len(complete),
        "passed": len(passed),
        "pass_rate_of_complete": (
            round(len(passed) / len(complete), 4) if complete else None
        ),
        "pass_rate_of_attempted": (
            round(len(passed) / len(rows), 4) if rows else None
        ),
        "failed_checks": dict(failed_checks.most_common()),
        "cases_with_unresolved_ids": [
            r["case_id"] for r in complete if r["unresolved_ids"]
        ],
        "cases_with_tool_errors": [
            r["case_id"] for r in complete if r["tool_errors"]
        ],
        "stop_reasons": dict(
            Counter(r["stop"] for r in rows).most_common()
        ),
        "prompt_tokens": {
            "total": sum(prompts), "mean": mean(prompts),
            "median": median(prompts),
        },
        "output_tokens": {
            "total": sum(outputs), "mean": mean(outputs),
            "median": median(outputs),
        },
        "wall_seconds": {
            "total": round(sum(walls), 3), "mean": mean(walls),
            "median": median(walls),
            "min": min(walls) if walls else None,
            "max": max(walls) if walls else None,
        },
        "peak_rss_kb": {
            "max": max(rss) if rss else None, "mean": mean(rss),
        },
        "note": (
            "Structural checks only. They do not establish factual "
            "support. Pass rates are not accuracy: the manifest carries "
            "IDs, not labels."
        ),
    }


def display(value):
    if value is None:
        return "NA"
    if value is True:
        return "Y"
    if value is False:
        return "N"
    return str(value)


def main():
    parser = argparse.ArgumentParser(
        description="Run the held-out evaluation batch over a manifest."
    )
    parser.add_argument(
        "--manifest", type=Path,
        default=Path("manifests/validation_challenge20_seed42.json"),
    )
    parser.add_argument("--split", default="validation")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--mode", default="guard", choices=("guard", "no_guard")
    )
    parser.add_argument(
        "--trace-dir", type=Path, default=Path("traces/eval")
    )
    parser.add_argument(
        "--out", type=Path,
        help="Aggregate JSON. Defaults to reports/eval/eval_<split>_"
             "<seed>_<mode>.json",
    )
    parser.add_argument(
        "--limit", type=int, help="Run only the first N cases."
    )
    parser.add_argument(
        "--timeout", type=int, default=900,
        help="Per-case timeout in seconds.",
    )
    args = parser.parse_args()

    if not args.manifest.is_file():
        parser.error(f"manifest not found: {args.manifest}")
    if args.split not in {"validation", "test"}:
        parser.error(f"split must be validation or test, got {args.split!r}")

    manifest = json.loads(args.manifest.read_text())
    case_ids = list(manifest["case_ids"])
    if manifest.get("split") and manifest["split"] != args.split:
        parser.error(
            f"manifest declares split {manifest['split']!r}, "
            f"but --split is {args.split!r}"
        )
    if args.limit is not None:
        if args.limit < 1:
            parser.error("--limit must be at least 1")
        case_ids = case_ids[:args.limit]

    args.trace_dir.mkdir(parents=True, exist_ok=True)
    out = args.out or Path(
        f"reports/eval/eval_{args.split}_{args.seed}_{args.mode}.json"
    )
    rows_path = out.with_suffix(".rows.jsonl")
    if out.exists() or rows_path.exists():
        parser.error(f"{out} or {rows_path} exists. Move it aside first.")
    out.parent.mkdir(parents=True, exist_ok=True)

    batch_id = uuid.uuid4().hex[:8]
    marker = args.trace_dir / f"eval_batch_{batch_id}.marker"
    marker.write_text(utc_now() + "\n")

    print(f"batch:    {batch_id}")
    print(f"manifest: {args.manifest} ({len(case_ids)} cases)")
    print(f"split:    {args.split}  seed: {args.seed}  mode: {args.mode}")
    print(f"traces:   {args.trace_dir}")
    print(f"rows:     {rows_path}")
    print()

    rows = []
    with rows_path.open("x", encoding="utf-8") as handle:
        for index, case_id in enumerate(case_ids, start=1):
            row = run_case(case_id, args, args.trace_dir)
            rows.append(row)
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            handle.flush()
            print(
                f"[{index}/{len(case_ids)}] {case_id} "
                f"complete={display(row['complete'])} "
                f"passed={display(row['passed'])} "
                f"stop={row['stop']} "
                f"wall_s={display(row['wall_s'])}"
            )

    summary = aggregate(rows, args, manifest)
    summary["batch_id"] = batch_id
    summary["marker"] = str(marker)
    summary["rows_file"] = str(rows_path)
    summary["timestamp"] = utc_now()
    out.write_text(json.dumps(summary, indent=2))

    print()
    print(
        f"complete {summary['complete']}/{summary['attempted']}  "
        f"passed {summary['passed']}/{summary['complete']} "
        f"({summary['pass_rate_of_complete']})"
    )
    if summary["failed_checks"]:
        print("failed checks:", summary["failed_checks"])
    if summary["cases_with_unresolved_ids"]:
        print(
            "unresolved IDs:",
            summary["cases_with_unresolved_ids"],
        )
    print(f"wrote {out}")


if __name__ == "__main__":
    main()