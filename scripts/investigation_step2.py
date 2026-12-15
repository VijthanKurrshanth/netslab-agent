import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from toolbox import Toolbox

CASE_ID = "case_0000002"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def write_event(handle, event):
    line = json.dumps(event, ensure_ascii=False, allow_nan=False)
    handle.write(line + "\n")
    handle.flush()
    print(line, flush=True)


def run_tool(handle, run_id, name, function, **arguments):
    call_id = f"call_{uuid.uuid4().hex}"
    started_at = utc_now()
    start = time.perf_counter()
    event = {
        "stage": "tool_call",
        "run_id": run_id,
        "call_id": call_id,
        "tool": name,
        "arguments": arguments,
        "started_at": started_at,
    }
    try:
        event["result"] = function(**arguments)
        event["status"] = "success"
        event["evidence_id"] = f"evidence_{uuid.uuid4().hex}"
    except Exception as exc:
        event["status"] = "error"
        event["evidence_id"] = None
        event["error"] = {"type": type(exc).__name__, "message": str(exc)}
    event["finished_at"] = utc_now()
    event["duration_seconds"] = round(time.perf_counter() - start, 6)
    write_event(handle, event)
    return event


def validate_citations(assessment, evidence_ids):
    """Every cited evidence ID must resolve to a returned result."""
    cited = set(assessment.get("cited_evidence_ids", []))
    unresolved = sorted(cited - evidence_ids)
    return {
        "has_citations": bool(cited),
        "unresolved_ids": unresolved,
        "passed": bool(cited) and not unresolved,
    }


toolbox = Toolbox()
run_id = uuid.uuid4().hex[:12]
trace_path = Path(f"traces/archive/step1_2_smoke/investigation_step2_{run_id}.jsonl")

with trace_path.open("x", encoding="utf-8") as trace:
    write_event(trace, {
        "stage": "run_start", "run_id": run_id,
        "timestamp": utc_now(), "case_id": CASE_ID,
        "mode": "direct_tool_test",
    })

    detection = run_tool(
        trace, run_id, "detect_intrusion",
        toolbox.detect_intrusion, case_id=CASE_ID,
    )
    inspection = run_tool(
        trace, run_id, "inspect_traffic",
        toolbox.inspect_traffic, case_id=CASE_ID,
    )
    explanation = run_tool(
        trace, run_id, "explain_prediction",
        toolbox.explain_prediction, case_id=CASE_ID,
    )

    predicted = detection["result"]["predicted_class"]
    knowledge = run_tool(
        trace, run_id, "retrieve_security_knowledge",
        toolbox.retrieve_security_knowledge,
        query=f"{predicted} attacks",
    )

    calls = [detection, inspection, explanation, knowledge]
    evidence_ids = {c["evidence_id"] for c in calls if c["evidence_id"]}

    # Hand-written test assessments. The LLM will write these later.
    good = {"cited_evidence_ids": sorted(evidence_ids)}
    bad = {"cited_evidence_ids": [*sorted(evidence_ids), "evidence_fake"]}

    write_event(trace, {
        "stage": "citation_validation_test",
        "run_id": run_id,
        "valid_assessment": validate_citations(good, evidence_ids),
        "assessment_with_fake_id": validate_citations(bad, evidence_ids),
    })

    all_ok = all(c["status"] == "success" for c in calls)
    write_event(trace, {
        "stage": "run_end", "run_id": run_id, "timestamp": utc_now(),
        "status": "success" if all_ok else "failed",
        "tools_succeeded": [c["tool"] for c in calls if c["status"] == "success"],
        "evidence_ids": sorted(evidence_ids),
        "trace_file": str(trace_path),
    })
