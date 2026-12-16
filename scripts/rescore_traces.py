"""Re-score existing agent_step3 traces with the current checker.

Rebuilds the evidence map, tool set, knowledge calls and detector class
from each trace's tool_call events, then calls the current check_answer.
Use this to report an earlier batch under the final checker without
rerunning the investigations.

Usage:
    uv run python scripts/rescore_traces.py
    uv run python scripts/rescore_traces.py --trace-dir traces/eval
    uv run python scripts/rescore_traces.py --json reports/rescore.json
"""

import argparse
import json
from pathlib import Path

from checks import check_answer, parse_answer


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


def rebuild(events):
    evidence, tools_used, knowledge_calls = {}, set(), []
    detector_class = None
    for event in events:
        if event.get("stage") != "tool_call":
            continue
        if event.get("status") != "success":
            continue
        name = event.get("tool")
        evidence_id = event.get("evidence_id")
        if not name or not evidence_id:
            continue
        evidence[evidence_id] = name
        tools_used.add(name)
        result = event.get("result") or {}
        if name == "retrieve_security_knowledge":
            knowledge_calls.append({
                "tool": name,
                "query": (event.get("arguments") or {}).get("query"),
                "evidence_id": evidence_id,
                "classes": [p.get("class_tag")
                            for p in (result.get("passages") or [])],
            })
        if name == "detect_intrusion" and detector_class is None:
            detector_class = result.get("predicted_class")
    return evidence, tools_used, knowledge_calls, detector_class


def rescore(path):
    events, bad_lines = read_events(path)
    start = next(
        (e for e in events if e.get("stage") == "run_start"), {}
    )
    end = next(
        (e for e in reversed(events) if e.get("stage") == "run_end"), None
    )
    evidence, tools_used, knowledge_calls, detector_class = rebuild(events)

    answer = (end or {}).get("final_answer")
    if not isinstance(answer, dict):
        answer = parse_answer(answer) if isinstance(answer, str) else None

    checks = check_answer(answer, evidence, detector_class,
                          tools_used, knowledge_calls)
    old = ((end or {}).get("checks") or {}).get("passed")
    guard = start.get("guard")
    return {
        "trace": path.name,
        "seed": (start.get("options") or {}).get("seed"),
        "mode": ("guard" if guard is True
                 else "no_guard" if guard is False else "unknown"),
        "case": start.get("case_id"),
        "split": start.get("split"),
        "complete": end is not None,
        "old_passed": old,
        "new_passed": checks["passed"],
        "changed": (old is not checks["passed"]) if end is not None else False,
        "failed": sorted(k for k, v in checks.items() if v is False),
        "bad_lines": bad_lines,
    }


def display(value):
    if value is None:
        return "NA"
    if value is True:
        return "Y"
    if value is False:
        return "N"
    if isinstance(value, list):
        return ",".join(value) if value else "-"
    return str(value)


def main():
    parser = argparse.ArgumentParser(
        description="Re-score agent_step3 traces with the current checker."
    )
    parser.add_argument("--trace-dir", type=Path, default=Path("traces/dev"))
    parser.add_argument("--json", type=Path, help="Write rows as JSON.")
    args = parser.parse_args()

    if not args.trace_dir.is_dir():
        parser.error(f"trace directory not found: {args.trace_dir}")

    paths = sorted(args.trace_dir.glob("agent_step3_*.jsonl"))
    if not paths:
        print("No traces found.")
        return

    rows = [rescore(path) for path in paths]
    columns = ("trace", "seed", "mode", "complete", "old_passed",
               "new_passed", "changed", "failed", "bad_lines")
    print("\t".join(columns))
    for row in rows:
        print("\t".join(display(row[c]) for c in columns))

    flipped = [r for r in rows if r["changed"]]
    print(f"\n{len(rows)} traces, {len(flipped)} changed verdict")
    for row in flipped:
        print(f"  {row['trace']}: {row['old_passed']} -> "
              f"{row['new_passed']} failed={row['failed']}")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(rows, indent=2))
        print(f"wrote {args.json}")


if __name__ == "__main__":
    main()