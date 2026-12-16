"""Mechanical answer checks, shared by the harness and the re-scorer.

These live outside agent_step3.py because that module runs an
investigation at import time, so scripts/rescore_traces.py cannot import
it. One copy here means a re-score uses exactly the checker the harness
used.
"""

import json
import re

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
    checks["inspect_cited"] = any(
        evidence.get(i) == "inspect_traffic" for i in cited
    )
    checks["explain_cited"] = any(
        evidence.get(i) == "explain_prediction" for i in cited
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
        checks["detector_cited"], checks["inspect_cited"],
        checks["explain_cited"], checks["knowledge_cited"],
        checks["knowledge_findings_labelled_background"] is True,
        checks["knowledge_query_as_instructed"],
    ])
    return checks