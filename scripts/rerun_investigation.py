"""Rerun one investigation and show that the required tools executed.

Usage:
    uv run python scripts/rerun_investigation.py [seed] [mode]

mode is "guard" or "no_guard". Defaults: seed 42, mode guard.
"""

import json
import subprocess
import sys
from pathlib import Path

REQUIRED = (
    "detect_intrusion",
    "inspect_traffic",
    "explain_prediction",
    "retrieve_security_knowledge",
)
TRACE_DIR = Path("traces/dev")


def main():
    seed = sys.argv[1] if len(sys.argv) > 1 else "42"
    mode = sys.argv[2] if len(sys.argv) > 2 else "guard"
    case_id = sys.argv[3] if len(sys.argv) > 3 else "case_0000002"
    split = sys.argv[4] if len(sys.argv) > 4 else "validation"
    trace_dir = Path(sys.argv[5]) if len(sys.argv) > 5 else TRACE_DIR
    if mode not in {"guard", "no_guard"}:
        sys.exit(f"mode must be guard or no_guard, got {mode!r}")
    if split not in {"validation", "test"}:
        sys.exit(f"split must be validation or test, got {split!r}")
    if not trace_dir.is_dir():
        sys.exit(f"trace directory not found: {trace_dir}")

    before = {p.name for p in trace_dir.glob("agent_step3_*.jsonl")}
    proc = subprocess.run(
        [sys.executable, "scripts/agent_step3.py", seed, mode,
         case_id, split, str(trace_dir)],
        text=True,
        capture_output=True,
    )
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    if proc.returncode != 0:
        sys.exit(f"harness exited with {proc.returncode}")

    new = [
        p for p in trace_dir.glob("agent_step3_*.jsonl")
        if p.name not in before
    ]
    if len(new) != 1:
        sys.exit(f"expected exactly one new trace, found {len(new)}")
    path = new[0]

    events = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    start = next(e for e in events if e.get("stage") == "run_start")
    end = next(
        (e for e in reversed(events) if e.get("stage") == "run_end"), None
    )
    calls = [e for e in events if e.get("stage") == "tool_call"]

    print()
    print(f"investigation_id: {start['run_id']}")
    print(f"case_id:          {start['case_id']}")
    print(f"trace:            {path}")
    print()
    print("\t".join(
        ("call_id", "tool", "status", "seconds", "evidence_id")
    ))
    for call in calls:
        print("\t".join([
            call.get("call_id", "NA"),
            call.get("tool", "NA"),
            call.get("status", "NA"),
            f"{call.get('duration_seconds', 0):.6f}",
            call.get("evidence_id") or "-",
        ]))

    succeeded = {
        c["tool"] for c in calls if c.get("status") == "success"
    }
    print()
    for tool in REQUIRED:
        print(f"{tool}: {'executed' if tool in succeeded else 'MISSING'}")

    checks = (end or {}).get("checks") or {}
    print()
    print(f"structural checks passed: {checks.get('passed')}")
    print(f"stop_reason: {(end or {}).get('stop_reason', 'NO_RUN_END')}")

    missing = [t for t in REQUIRED if t not in succeeded]
    if missing:
        sys.exit(f"required tools did not execute: {missing}")


if __name__ == "__main__":
    main()
