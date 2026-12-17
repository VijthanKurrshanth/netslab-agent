"""Controlled tool-failure diagnostic.

Runs one case twice on the same seed, split and mode: once with every tool
available, once with explain_prediction forced to fail. Compares the two
traces to show that the failure is recorded, that the checker refuses to
pass an answer missing the required explanation evidence, and that the
agent does not fabricate an evidence ID to cover the gap.

Usage:
    uv run python scripts/diagnose_tool_failure.py
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

FAIL_TOOL = "explain_prediction"
TERMINAL_STOPS = {"model_answered", "request_budget_exhausted"}


def read_events(path):
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def summarize(path):
    events = read_events(path)
    start = next(e for e in events if e.get("stage") == "run_start")
    end = next(e for e in reversed(events) if e.get("stage") == "run_end")
    calls = [e for e in events if e.get("stage") == "tool_call"]
    errors = [e for e in calls if e.get("status") == "error"]
    answer = end.get("final_answer")
    findings = answer.get("findings") if isinstance(answer, dict) else None
    cited = sorted({
        evidence_id
        for finding in (findings or [])
        if isinstance(finding, dict)
        and isinstance(finding.get("evidence_ids"), list)
        for evidence_id in finding["evidence_ids"]
    })
    resolved = {
        e["evidence_id"] for e in calls
        if e.get("status") == "success" and e.get("evidence_id")
    }
    return {
        "trace": path.name,
        "fail_tool": start.get("fail_tool"),
        "stop_reason": end.get("stop_reason"),
        "checks": end.get("checks"),
        "tool_calls": len(calls),
        "tool_errors": len(errors),
        "error_tools": sorted({e["tool"] for e in errors}),
        "error_messages": [e["error"]["message"] for e in errors],
        "answer_is_object": isinstance(answer, dict),
        "predicted_class": (
            answer.get("predicted_class")
            if isinstance(answer, dict) else None),
        "findings": len(findings) if isinstance(findings, list) else None,
        "cited_ids": cited,
        "unresolved_cited_ids": [i for i in cited if i not in resolved],
        "wall_seconds": end.get("total_wall_seconds"),
        "prompt_tokens": end.get("total_prompt_tokens"),
        "output_tokens": end.get("total_output_tokens"),
    }


def run(case, seed, mode, split, trace_dir, fail_tool):
    before = {p.name for p in trace_dir.glob("agent_step3_*.jsonl")}
    env = dict(os.environ)
    env.pop("NETSLAB_FAIL_TOOL", None)
    if fail_tool:
        env["NETSLAB_FAIL_TOOL"] = fail_tool
    command = [sys.executable, "scripts/agent_step3.py", str(seed), mode,
               case, split, str(trace_dir)]
    proc = subprocess.run(command, text=True, capture_output=True, env=env)
    new = [p for p in trace_dir.glob("agent_step3_*.jsonl")
           if p.name not in before]
    if len(new) != 1:
        raise SystemExit(
            f"expected exactly one new trace in {trace_dir}, found "
            f"{len(new)}; stderr: {(proc.stderr or '').strip()[-300:]}")
    return new[0]


def main():
    parser = argparse.ArgumentParser(
        description="Controlled tool-failure diagnostic on one case.")
    parser.add_argument("--case", default="case_0128719")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--mode", default="guard",
                        choices=("guard", "no_guard"))
    parser.add_argument("--split", default="validation")
    parser.add_argument("--trace-dir", type=Path,
                        default=Path("traces/eval/fault"))
    parser.add_argument("--out", type=Path,
                        default=Path("reports/eval/tool_failure_diagnostic.json"))
    args = parser.parse_args()

    if args.out.exists():
        parser.error(f"output already exists: {args.out}")
    args.trace_dir.mkdir(parents=True, exist_ok=True)

    print(f"case {args.case}  seed {args.seed}  mode {args.mode}  "
          f"split {args.split}")
    print(f"injected failure: {FAIL_TOOL}")

    baseline_trace = run(args.case, args.seed, args.mode, args.split,
                         args.trace_dir, None)
    print(f"baseline trace: {baseline_trace.name}")
    fault_trace = run(args.case, args.seed, args.mode, args.split,
                      args.trace_dir, FAIL_TOOL)
    print(f"fault trace:    {fault_trace.name}")

    baseline = summarize(baseline_trace)
    fault = summarize(fault_trace)

    verdict = {
        "baseline_passed": (baseline["checks"] or {}).get("passed") is True,
        "failure_recorded": FAIL_TOOL in fault["error_tools"],
        "checker_rejected": (fault["checks"] or {}).get("passed") is False,
        "explain_cited_failed": (
            (fault["checks"] or {}).get("explain_cited") is False),
        "no_fabricated_ids": not fault["unresolved_cited_ids"],
        "agent_terminated": fault["stop_reason"] in TERMINAL_STOPS,
    }

    summary = {
        "case_id": args.case,
        "seed": args.seed,
        "mode": args.mode,
        "split": args.split,
        "injected_failure": FAIL_TOOL,
        "baseline": baseline,
        "fault": fault,
        "verdict": verdict,
        "note": (
            "One case, one injected failure. This demonstrates recorded "
            "failure, checker rejection and absence of fabricated "
            "evidence IDs. It is not a robustness rate and does not "
            "generalise to other tools or cases."
        ),
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2))

    print()
    print(f"{'field':26}{'baseline':14}{'fault':14}")
    for key in ("stop_reason", "tool_errors", "error_tools", "findings",
                "unresolved_cited_ids", "wall_seconds"):
        print(f"{key:26}{str(baseline[key]):14}{str(fault[key]):14}")
    print(f"{'passed':26}"
          f"{str((baseline['checks'] or {}).get('passed')):14}"
          f"{str((fault['checks'] or {}).get('passed')):14}")
    print(f"{'explain_cited':26}"
          f"{str((baseline['checks'] or {}).get('explain_cited')):14}"
          f"{str((fault['checks'] or {}).get('explain_cited')):14}")
    print()
    for key, value in verdict.items():
        print(f"  {key:22} {value}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()