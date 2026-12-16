import json
import re
import time
import uuid
import sys
from datetime import datetime, timezone
from pathlib import Path

import ollama

from toolbox import Toolbox

MODEL = "qwen3:4b"
CASE_ID = "case_0000002"
SEED = int(sys.argv[1]) if len(sys.argv) > 1 else 42
OPTIONS = {"temperature": 0, "seed": SEED, "num_ctx": 8192}
MAX_REQUESTS = 8
MAX_TOOL_CALLS = 8
GUARD = len(sys.argv) > 2 and sys.argv[2] == "guard"
MAX_NUDGES = 1
MAX_FOLLOW_UPS = 2
NUDGE = (
    "You have not called any tools yet, so you have no evidence. "
    "Call detect_intrusion, inspect_traffic and explain_prediction now."
)
REQUIRED_TOOLS = {
    "detect_intrusion", "inspect_traffic",
    "explain_prediction", "retrieve_security_knowledge",
}
KNOWLEDGE_QUERY = {
    "ddos": "protocol attacks service disruption",
    "probe": "network service discovery",
    "bruteforce": "brute force password guessing",
    "benign": "normal HTTP communication request and response",
}

SYSTEM_PROMPT = """You are a network-security analyst assistant.
Investigate the case using the provided tools.

Rules:
- Use ONLY tool results as evidence. Every tool result has an evidence_id.
- Never invent evidence IDs. Cite only IDs that tool results returned.
- The detector output is a model prediction, not ground truth.
- SHAP contributions explain the model's score, not the cause of an attack.
- A categorical feature marked "absent" was not observed in this case.
- Retrieved knowledge is general background, not an observation of this case.
- Retrieved knowledge may describe other attack types. Cite a passage only
  if it concerns the detector's predicted class. A passage is background,
  never proof that this case matches the description.
- The first finding must state the detector's predicted class and cite the
  evidence_id of the detect_intrusion result.
- A finding that cites retrieved knowledge must begin with "Background:" and
  must not claim the case matches it.
- After retrieve_security_knowledge returns, include exactly one finding that
  begins with "Background:" and cites its evidence_id. State only what the
  passage says about the detector's predicted class.
  
When you have finished investigating, reply with ONLY a JSON object:
{"predicted_class": "<class from the detector>",
 "findings": [{"claim": "<one factual statement>",
               "evidence_ids": ["<evidence_id>", ...]}],
 "limitations": "<what this assessment cannot establish>"}"""

SYSTEM_PROMPT += (
    "\n\nKnowledge query rule: after detect_intrusion returns, call "
    "retrieve_security_knowledge with EXACTLY the query for the "
    "predicted class:\n"
    + "\n".join(f'- {c}: "{q}"' for c, q in KNOWLEDGE_QUERY.items())
)

USER_PROMPT = (
    f"Investigate {CASE_ID}. Call detect_intrusion, inspect_traffic and "
    "explain_prediction for this case. Then call "
    "retrieve_security_knowledge using the query rule. "
    "Then give your JSON assessment."
)


def schema(name, description, properties, required):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": properties,
                       "required": required}}}


CASE_PARAM = {"case_id": {"type": "string",
                          "description": "Case identifier, e.g. case_0000002"}}

TOOL_SCHEMAS = [
    schema("detect_intrusion",
           "Run the intrusion detector on a case. Returns predicted class "
           "and class scores.", CASE_PARAM, ["case_id"]),
    schema("inspect_traffic",
           "Return the observed traffic features of a case and compare "
           "three of them with benign training records.",
           CASE_PARAM, ["case_id"]),
    schema("explain_prediction",
           "Return SHAP feature contributions to the detector's score "
           "for a case.", CASE_PARAM, ["case_id"]),
    schema("retrieve_security_knowledge",
           "Retrieve general security-knowledge passages. Use after "
	   "detect_intrusion, with the query given in the instructions.",
           {"query": {"type": "string",
                      "description": "Short search query"}}, ["query"]),
]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def write_event(handle, event):
    line = json.dumps(event, ensure_ascii=False, allow_nan=False)
    handle.write(line + "\n")
    handle.flush()
    print(line, flush=True)


def parse_answer(content):
    text = (content or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                return None
        return None


def check_answer(answer, evidence, detector_class, tools_used, knowledge_calls):
    """Mechanical checks only. They do not prove claims are TRUE."""
    checks = {"json_parsed": isinstance(answer, dict)}
    findings = answer.get("findings") if checks["json_parsed"] else None
    well_formed = (
        isinstance(findings, list) and bool(findings)
        and all(isinstance(f, dict)
                and isinstance(f.get("claim"), str)
                and isinstance(f.get("evidence_ids"), list)
                for f in findings)
        and isinstance(answer.get("limitations"), str)
    )
    checks["schema_ok"] = bool(well_formed)

    cited, every_claim_cited = set(), False
    if well_formed:
        every_claim_cited = all(f["evidence_ids"] for f in findings)
        for f in findings:
            cited.update(str(i) for i in f["evidence_ids"])
    checks["every_finding_cited"] = every_claim_cited
    checks["unresolved_ids"] = sorted(cited - set(evidence))
    checks["all_citations_resolve"] = (
        bool(cited) and not checks["unresolved_ids"]
    )
    checks["detector_cited"] = any(
        evidence.get(i) == "detect_intrusion" for i in cited
    )
    checks["class_matches_detector"] = (
        checks["json_parsed"]
        and answer.get("predicted_class") == detector_class
    )
    checks["tool_requirement_met"] = REQUIRED_TOOLS <= tools_used
    checks["knowledge_query_as_instructed"] = any(
        c.get("tool") == "retrieve_security_knowledge"
        and c.get("query") == KNOWLEDGE_QUERY.get(detector_class)
        for c in knowledge_calls
    )
    knowledge_ids = {c["evidence_id"] for c in knowledge_calls}
    knowledge_citing = [
        f for f in (findings or [])
        if knowledge_ids & {str(i) for i in f["evidence_ids"]}
    ] if well_formed else []
    checks["knowledge_findings_labelled_background"] = (
        all(f["claim"].startswith("Background:") for f in knowledge_citing)
        if knowledge_citing else None
    )
    checks["knowledge_cited"] = any(
        c.get("evidence_id") in cited for c in knowledge_calls
    )
    checks["top_passage_matches_detector_class"] = any(
        c["classes"][:1] == [detector_class] for c in knowledge_calls
    )
    checks["passed"] = all([
        checks["json_parsed"], checks["schema_ok"],
        checks["every_finding_cited"], checks["all_citations_resolve"],
        checks["class_matches_detector"], checks["tool_requirement_met"],
        checks["detector_cited"], checks["knowledge_cited"],
        checks["knowledge_findings_labelled_background"] is True,
        checks["knowledge_query_as_instructed"],
    ])
    return checks


SPLIT = "validation"      # the evaluation runner will pass "test"
toolbox = Toolbox(split=SPLIT)
DISPATCH = {
    "detect_intrusion": toolbox.detect_intrusion,
    "inspect_traffic": toolbox.inspect_traffic,
    "explain_prediction": toolbox.explain_prediction,
    "retrieve_security_knowledge": toolbox.retrieve_security_knowledge,
}

client = ollama.Client()
run_id = uuid.uuid4().hex[:12]
TRACE_DIR = Path("traces/dev")
TRACE_DIR.mkdir(parents=True, exist_ok=True)
trace_path = TRACE_DIR / f"agent_step3_{run_id}.jsonl"
run_start = time.perf_counter()

messages = [
    {"role": "system", "content": SYSTEM_PROMPT},
    {"role": "user", "content": USER_PROMPT},
]
evidence = {}            # evidence_id -> tool name
tools_used = set()
knowledge_calls = []
detector_class = None
tool_call_count = 0
nudges = 0
follow_ups = 0
final_content = None
stop_reason = "request_budget_exhausted"
tokens = {"prompt": 0, "output": 0}

with trace_path.open("x", encoding="utf-8") as trace:
    write_event(trace, {
        "stage": "run_start", "run_id": run_id, "timestamp": utc_now(),
        "case_id": CASE_ID, "model": MODEL, "options": OPTIONS,
        "max_requests": MAX_REQUESTS, "max_tool_calls": MAX_TOOL_CALLS,
        "guard": GUARD, "split": SPLIT,
        "system_prompt": SYSTEM_PROMPT, "user_prompt": USER_PROMPT,
    })

    for request_number in range(1, MAX_REQUESTS + 1):
        t0 = time.perf_counter()
        response = client.chat(
            model=MODEL, messages=messages, tools=TOOL_SCHEMAS,
            think=True, options=OPTIONS,
        )
        message = response.message
        tokens["prompt"] += response.prompt_eval_count or 0
        tokens["output"] += response.eval_count or 0

        requested = [
            {"name": tc.function.name,
             "arguments": dict(tc.function.arguments)}
            for tc in (message.tool_calls or [])
        ]
        batch_names = {c["name"] for c in requested}
        deferred_this_batch = False
        write_event(trace, {
            "stage": "model_response", "run_id": run_id,
            "request_number": request_number,
            "wall_seconds": round(time.perf_counter() - t0, 3),
            "done_reason": response.done_reason,
            "prompt_tokens": response.prompt_eval_count,
            "output_tokens": response.eval_count,
            "thinking_present": bool(message.thinking),
            "content": message.content,
            "thinking": message.thinking,
            "tool_calls": requested,
        })
        messages.append(message)

        if not requested:
            if GUARD and not tools_used and nudges < MAX_NUDGES:
                nudges += 1
                write_event(trace, {
                    "stage": "premature_final_answer",
                    "run_id": run_id,
                    "request_number": request_number,
                    "action": "nudge_and_retry",
                })
                messages.append({"role": "user", "content": NUDGE})
                continue
            if ("retrieve_security_knowledge" not in tools_used
                    and detector_class is not None
                    and follow_ups < MAX_FOLLOW_UPS):
                follow_ups += 1
                write_event(trace, {
                    "stage": "retrieval_follow_up_before_answer",
                    "run_id": run_id,
                    "request_number": request_number,
                })
                messages.append({"role": "user", "content": (
                    "You have not retrieved security knowledge. The detector "
                    f"predicted '{detector_class}'. Call "
                    "retrieve_security_knowledge now with exactly this query: "
                    f"{KNOWLEDGE_QUERY.get(detector_class, detector_class)!r}"
                )})
                continue
            final_content = message.content
            stop_reason = "model_answered"
            break

        for call in requested:
            name, args = call["name"], call["arguments"]
            call_id = f"call_{uuid.uuid4().hex}"
            started_at = utc_now()
            t1 = time.perf_counter()
            event = {"stage": "tool_call", "run_id": run_id,
                     "call_id": call_id, "request_number": request_number,
                     "tool": name, "arguments": args,
                     "started_at": started_at}
            try:
                if tool_call_count >= MAX_TOOL_CALLS:
                    raise RuntimeError("Tool-call budget exhausted.")
                if name not in DISPATCH:
                    raise ValueError(f"Unknown tool: {name!r}")
                if (name == "retrieve_security_knowledge"
                        and "detect_intrusion" in batch_names):
                    deferred_this_batch = True
                    raise RuntimeError(
                        "Not executed: retrieve_security_knowledge was "
                        "requested in the same turn as detect_intrusion, so "
                        "the detector result was not available yet. Call it "
                        "again in a later turn."
                    )
                tool_call_count += 1
                result = DISPATCH[name](**args)
                evidence_id = f"ev_{uuid.uuid4().hex[:8]}"
                evidence[evidence_id] = name
                tools_used.add(name)
                if name == "retrieve_security_knowledge":
                    knowledge_calls.append({
                        "tool": name,
                        "query": args.get("query"),
                        "evidence_id": evidence_id,
                        "classes": [p["class_tag"] for p in result["passages"]],
                    })
                if name == "detect_intrusion" and detector_class is None:
                    detector_class = result["predicted_class"]
                event.update(status="success", evidence_id=evidence_id,
                             result=result)
                tool_content = {"evidence_id": evidence_id,
                                "result": result}
            except Exception as exc:
                event.update(status="error", evidence_id=None,
                             error={"type": type(exc).__name__,
                                    "message": str(exc)})
                tool_content = {"error": str(exc)}
            event["finished_at"] = utc_now()
            event["duration_seconds"] = round(time.perf_counter() - t1, 6)
            write_event(trace, event)
            messages.append({"role": "tool", "tool_name": name,
                             "content": json.dumps(tool_content)})

        if (deferred_this_batch
                and detector_class is not None
                and "retrieve_security_knowledge" not in tools_used
                and follow_ups < MAX_FOLLOW_UPS):
            follow_ups += 1
            write_event(trace, {
                "stage": "deferred_tool_follow_up", "run_id": run_id,
                "request_number": request_number,
            })
            messages.append({"role": "user", "content": (
                "retrieve_security_knowledge was not run. The detector "
                f"predicted '{detector_class}'. Call it now with exactly "
                f"this query: {KNOWLEDGE_QUERY.get(detector_class, detector_class)!r}"
            )})

    answer = parse_answer(final_content) if final_content else None
    checks = check_answer(answer, evidence, detector_class, tools_used, knowledge_calls)
    write_event(trace, {
        "stage": "run_end", "run_id": run_id, "timestamp": utc_now(),
        "stop_reason": stop_reason,
        "final_answer": answer if answer is not None else final_content,
        "checks": checks,
        "tool_calls_executed": tool_call_count,
        "total_prompt_tokens": tokens["prompt"],
        "total_output_tokens": tokens["output"],
        "total_wall_seconds": round(time.perf_counter() - run_start, 3),
        "guard": GUARD, "nudges": nudges,
        "follow_ups": follow_ups,
        "trace_file": str(trace_path),
    })
