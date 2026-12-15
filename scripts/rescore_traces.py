import json
from pathlib import Path

REQUIRED = {"detect_intrusion", "inspect_traffic",
            "explain_prediction", "retrieve_security_knowledge"}

for path in sorted(Path("traces/dev").glob("agent_step3_*.jsonl")):
    events = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    ok_tools = {e["tool"] for e in events
                if e.get("stage") == "tool_call" and e.get("status") == "success"}
    end = next((e for e in events if e.get("stage") == "run_end"), None)
    if end is None:
        print(f"{path.name}: NO run_end (run crashed or was interrupted)")
        continue
    checks = end.get("checks", {})
    start = next((e for e in events if e.get("stage") == "run_start"), {})
    print(f"{path.name}: seed={start.get('options', {}).get('seed')} "
          f"guard={start.get('guard')} "
          f"old_passed={checks.get('passed', 'MISSING')} "
          f"all_four={REQUIRED <= ok_tools} "
          f"missing={sorted(REQUIRED - ok_tools)} "
          f"stop={end.get('stop_reason')}")