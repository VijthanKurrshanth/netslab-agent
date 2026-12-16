import argparse
import json
from collections import Counter
from pathlib import Path


def read_events(path):
    events = []
    bad_lines = 0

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


def display(value):
    if value is None:
        return "NA"
    if isinstance(value, bool):
        return "Y" if value else "N"
    return str(value)


def summarize(path):
    events, bad_lines = read_events(path)

    start = next(
        (e for e in events if e.get("stage") == "run_start"), {}
    )
    end = next(
        (e for e in reversed(events) if e.get("stage") == "run_end"),
        None,
    )
    finish = end or {}
    checks = finish.get("checks") or {}

    calls = [e for e in events if e.get("stage") == "tool_call"]
    responses = [
        e for e in events if e.get("stage") == "model_response"
    ]
    successes = [e for e in calls if e.get("status") == "success"]
    errors = [e for e in calls if e.get("status") == "error"]

    # Recognize both the earlier and current harness messages.
    deferral_prefixes = (
        "Not executed: this tool depends on the detector",
        "Not executed: retrieve_security_knowledge was "
        "requested in the same turn as detect_intrusion",
    )
    deferred = [
        e for e in errors
        if e.get("tool") == "retrieve_security_knowledge"
        and (e.get("error") or {}).get("message", "").startswith(
            deferral_prefixes
        )
    ]

    deferred_followups = sum(
        e.get("stage") == "deferred_tool_follow_up"
        for e in events
    )
    answer_followups = sum(
        e.get("stage") in {
            "retrieval_follow_up_before_answer",
            "missing_retrieval_follow_up",
        }
        for e in events
    )

    guard = start.get("guard", finish.get("guard"))
    mode = (
        "guard" if guard is True
        else "no_guard" if guard is False
        else "unknown"
    )

    row = {
        "seed": (start.get("options") or {}).get("seed"),
        "mode": mode,
        "complete": end is not None,
        "passed": checks.get("passed"),
        "query": checks.get("knowledge_query_as_instructed"),
        "knowledge_cited": checks.get("knowledge_cited"),
        "background": checks.get(
            "knowledge_findings_labelled_background"
        ),
        "top_match": checks.get("top_passage_matches_detector_class"),
        "inspect_cited": checks.get("inspect_cited"),
        "explain_cited": checks.get("explain_cited"),
        "requests": len(responses),
        "success": len(successes),
        "deferred": len(deferred),
        "other_errors": len(errors) - len(deferred),
        "followups": deferred_followups + answer_followups,
        "defer_followups": deferred_followups,
        "answer_followups": answer_followups,
        "nudges": sum(
            e.get("stage") == "premature_final_answer"
            and e.get("action") == "nudge_and_retry"
            for e in events
        ),
        # Use logged response totals even if run_end is missing.
        "prompt_tok": sum(
            e.get("prompt_tokens") or 0 for e in responses
        ),
        "output_tok": sum(
            e.get("output_tokens") or 0 for e in responses
        ),
        "wall_s": finish.get("total_wall_seconds"),
        "bad_lines": bad_lines,
        "stop": finish.get("stop_reason", "NO_RUN_END"),
        "trace": path.name,
        "case": start.get("case_id"),
        "split": start.get("split"),
        "model": start.get("model"),
    }
    return row


def main():
    parser = argparse.ArgumentParser(
        description="Summarize agent_step3 development traces."
    )
    parser.add_argument(
        "--trace-dir", type=Path, default=Path("traces/dev")
    )
    parser.add_argument(
        "--since",
        type=Path,
        help="Include traces modified at or after this marker file.",
    )
    parser.add_argument(
        "--expected-seeds",
        type=int,
        nargs="+",
        help="Seeds expected in both modes; omit to report counts only.",
    )
    parser.add_argument(
        "--expected-repeats",
        type=int,
        default=1,
        help="Expected traces per seed/mode when --expected-seeds is used.",
    )
    args = parser.parse_args()
    if args.expected_repeats < 1:
        parser.error("--expected-repeats must be at least 1")

    if not args.trace_dir.is_dir():
        parser.error(f"Trace directory not found: {args.trace_dir}")
    if args.since is not None and not args.since.is_file():
        parser.error(f"Marker file not found: {args.since}")

    cutoff = args.since.stat().st_mtime_ns if args.since else None
    paths = [
        path
        for path in args.trace_dir.glob("agent_step3_*.jsonl")
        if cutoff is None or path.stat().st_mtime_ns >= cutoff
    ]

    if not paths:
        print("No matching traces found.")
        return

    rows = [summarize(path) for path in paths]
    rows.sort(key=lambda r: (
        r["seed"] if isinstance(r["seed"], int) else -1,
        r["mode"],
        r["trace"],
    ))

    print("Contexts: (case, split, model)")
    contexts = {(r["case"], r["split"], r["model"]) for r in rows}
    for context in sorted(contexts, key=str):
        print(" ", context)
    if len(contexts) > 1:
        print("WARNING: Mixed contexts; do not pool these as one experiment.")

    columns = [
        "seed", "mode", "complete", "passed", "query",
        "knowledge_cited", "background", "top_match",
        "inspect_cited", "explain_cited",
        "requests", "success", "deferred", "other_errors",
        "followups", "defer_followups", "answer_followups",
        "nudges", "prompt_tok", "output_tok", "wall_s",
        "bad_lines", "stop", "trace",
    ]
    print()
    print("\t".join(columns))
    for row in rows:
        print("\t".join(display(row[key]) for key in columns))

    # Include context so different cases are not grouped together.
    group_keys = ("case", "split", "model", "seed", "mode")

    def group_key(row):
        return tuple(row[key] for key in group_keys)

    counts = Counter(group_key(row) for row in rows)

    print("\nRuns per (case, split, model, seed, mode):")
    for key, count in sorted(counts.items(), key=lambda item: str(item[0])):
        print(f"{key}: {count} runs")

    # Check coverage only when an expected design was supplied.
    if args.expected_seeds is not None:
        print(
            "\nExpected coverage per context: "
            f"{args.expected_repeats} run(s) per seed/mode"
        )
        for context in sorted(contexts, key=str):
            for seed in args.expected_seeds:
                for mode in ("no_guard", "guard"):
                    count = counts[(*context, seed, mode)]
                    expected = args.expected_repeats
                    status = (
                        "OK" if count == expected
                        else "MISSING" if count < expected
                        else "EXTRA"
                    )
                    print(
                        f"{context} seed={seed} mode={mode}: "
                        f"{count}/{expected} [{status}]"
                    )

        expected_cells = {
            (seed, mode)
            for seed in args.expected_seeds
            for mode in ("no_guard", "guard")
        }
        for key in sorted(counts, key=str):
            if key[-2:] not in expected_cells:
                print(f"UNEXPECTED CELL: {key}")

    print("\nOutcome spread per (case, split, model, seed, mode):")
    outcome_fields = (
        "complete", "passed", "query",
        "knowledge_cited", "background",
    )

    def observed_range(group, field):
        values = [
            row[field] for row in group
            if isinstance(row[field], (int, float))
            and not isinstance(row[field], bool)
        ]
        if not values:
            return "NA"
        return f"{min(values)}/{max(values)}"

    for key in sorted(counts, key=str):
        group = [row for row in rows if group_key(row) == key]
        outcomes = {
            tuple(row[field] for field in outcome_fields)
            for row in group
        }
        incomplete = sum(not row["complete"] for row in group)
        print(
            f"{key}: runs={len(group)}, "
            f"distinct outcomes={len(outcomes)}, "
            f"incomplete={incomplete}, "
            f"output_tok min/max={observed_range(group, 'output_tok')}, "
            f"wall_s min/max={observed_range(group, 'wall_s')}"
        )

    print("\nStructural passes / all recorded runs, including incomplete:")
    for mode in ("no_guard", "guard"):
        group = [r for r in rows if r["mode"] == mode]
        passed = sum(r["passed"] is True for r in group)
        incomplete = sum(not r["complete"] for r in group)
        print(
            f"{mode}: {passed}/{len(group)} passed; "
            f"{incomplete} incomplete"
        )

    print(
        "\nY=yes, N=no, NA=not logged/not available. "
        "Structural passes do not establish factual support."
    )


if __name__ == "__main__":
    main()