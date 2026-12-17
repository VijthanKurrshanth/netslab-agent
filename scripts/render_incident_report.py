"""Render a readable incident report from one agent JSONL trace.

This renderer does not read ground-truth labels and does not decide whether
the agent's claims are factually supported. It reports the trace's structural
citation-resolution result and uses a separate policy file for severity and
response wording.
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

KNOWN_CLASSES = ("benign", "bruteforce", "ddos", "probe")


def read_trace(path):
    events = []
    bad_lines = 0

    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                bad_lines += 1
                print(
                    f"Warning: skipped malformed JSON on line "
                    f"{line_number}: {exc}",
                    file=sys.stderr,
                )
                continue

            if isinstance(event, dict):
                events.append(event)
            else:
                bad_lines += 1
                print(
                    f"Warning: skipped non-object JSON on line "
                    f"{line_number}.",
                    file=sys.stderr,
                )

    return events, bad_lines


def compact_json(value, limit=1200):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    if len(text) > limit:
        return text[:limit] + "… [truncated; see source trace]"
    return text


def find_class_scores(value):
    """Find numeric scores keyed by known class names without assuming
    a particular detector-result field name.
    """
    if isinstance(value, dict):
        scores = {
            key: score
            for key, score in value.items()
            if key in KNOWN_CLASSES
            and isinstance(score, (int, float))
            and not isinstance(score, bool)
        }
        if len(scores) >= 2:
            return scores

        for nested in value.values():
            found = find_class_scores(nested)
            if found:
                return found

    elif isinstance(value, list):
        for nested in value:
            found = find_class_scores(nested)
            if found:
                return found

    return None


def load_policy(path):
    policy = json.loads(path.read_text(encoding="utf-8"))
    classes = policy.get("classes")

    if not isinstance(classes, dict):
        raise ValueError("Policy file must contain a 'classes' object.")

    missing = [name for name in KNOWN_CLASSES if name not in classes]
    if missing:
        raise ValueError(
            "Policy file is missing class mappings: "
            + ", ".join(missing)
        )

    for name in KNOWN_CLASSES:
        entry = classes[name]
        if not isinstance(entry, dict):
            raise ValueError(f"Policy mapping for {name!r} must be an object.")
        if not isinstance(entry.get("severity"), str):
            raise ValueError(
                f"Policy mapping for {name!r} needs a string 'severity'."
            )
        if not isinstance(entry.get("response"), str):
            raise ValueError(
                f"Policy mapping for {name!r} needs a string 'response'."
            )
        if not isinstance(entry.get("decision"), str):
            raise ValueError(
                f"Policy mapping for {name!r} needs a string 'decision'."
            )

    return policy


def render_report(events, trace_path, policy, bad_lines):
    starts = [event for event in events if event.get("stage") == "run_start"]
    ends = [event for event in events if event.get("stage") == "run_end"]

    if not starts:
        raise ValueError("Trace has no run_start event.")
    if not ends:
        raise ValueError("Trace has no run_end event.")

    start = starts[0]
    end = ends[-1]
    run_id = end.get("run_id") or start.get("run_id")

    # Keep events for this run, if the trace contains run IDs.
    run_events = [
        event for event in events
        if not run_id or event.get("run_id") in (None, run_id)
    ]

    answer = end.get("final_answer")
    if not isinstance(answer, dict):
        raise ValueError(
            "run_end.final_answer is not a parsed JSON object; "
            "cannot render a structured incident report."
        )

    predicted_class = answer.get("predicted_class")
    if predicted_class not in policy["classes"]:
        raise ValueError(
            f"Predicted class {predicted_class!r} has no policy mapping."
        )

    findings = answer.get("findings")
    if not isinstance(findings, list):
        raise ValueError("final_answer.findings is not a list.")

    evidence = {}
    for event in run_events:
        if (
            event.get("stage") == "tool_call"
            and event.get("status") == "success"
            and event.get("evidence_id")
        ):
            evidence[event["evidence_id"]] = {
                "tool": event.get("tool", "unknown tool"),
                "result": event.get("result"),
            }

    checks = end.get("checks") or {}
    unresolved = checks.get("unresolved_ids") or []
    policy_entry = policy["classes"][predicted_class]

    detector_scores = None
    for item in evidence.values():
        if item["tool"] == "detect_intrusion":
            detector_scores = find_class_scores(item["result"])
            if detector_scores:
                break

    lines = [
        "# Incident assessment",
        "",
        f"- **Case ID:** {start.get('case_id', 'not recorded')}",
        f"- **Run ID:** {run_id or 'not recorded'}",
        f"- **Model:** {start.get('model', 'not recorded')}",
        f"- **Data split:** {start.get('split', 'not recorded')}",
        f"- **Trace:** `{trace_path}`",
        f"- **Stop reason:** {end.get('stop_reason', 'not recorded')}",
        "",
        "## Assessment",
        "",
        f"- **Decision:** {policy_entry['decision']}",
        f"- **Suspected class:** `{predicted_class}`",
        f"- **Triage severity:** {policy_entry['severity']}",
        f"- **Recommended response:** {policy_entry['response']}",
        "",
        (
            "> Severity and response are assigned by the documented "
            "class-to-response policy, not inferred from detector "
            "confidence. The detector prediction is not ground truth."
        ),
        "",
        "## Key findings",
        "",
    ]

    if findings:
        for index, finding in enumerate(findings, start=1):
            if not isinstance(finding, dict):
                lines.append(f"{index}. [Malformed finding in trace]")
                continue

            claim = finding.get("claim", "[No claim recorded]")
            ids = finding.get("evidence_ids", [])
            if not isinstance(ids, list):
                ids = []

            citation_text = ", ".join(f"`{evidence_id}`" for evidence_id in ids)
            if not citation_text:
                citation_text = "No evidence IDs recorded"

            lines.append(f"{index}. {claim} — **Citations:** {citation_text}")
    else:
        lines.append("No findings were recorded.")

    lines.extend(["", "## Alternative detector classes", ""])
    if detector_scores:
        alternatives = [
            (name, score)
            for name, score in detector_scores.items()
            if name != predicted_class
        ]
        alternatives.sort(key=lambda item: item[1], reverse=True)

        if alternatives:
            lines.append(
                "Other class scores recorded in the detector result "
                "(these are alternatives, not explanations):"
            )
            for name, score in alternatives:
                lines.append(f"- `{name}`: `{score}`")
        else:
            lines.append(
                "No other class scores were found in the detector result."
            )
    else:
        lines.append(
            "Alternative class scores were not found in the recorded "
            "detector result."
        )

    lines.extend(["", "## Citation and evidence check", ""])
    lines.append(
        f"- **Structural citation check:** "
        f"`{checks.get('all_citations_resolve', 'not recorded')}`"
    )
    lines.append(
        f"- **All findings cited:** "
        f"`{checks.get('every_finding_cited', 'not recorded')}`"
    )
    lines.append(
        f"- **Unresolved evidence IDs:** "
        f"{', '.join(f'`{item}`' for item in unresolved) or 'None recorded'}"
    )
    lines.append(
        "- These checks establish whether citations resolve to recorded "
        "tool results; they do **not** establish that a claim is factually "
        "supported."
    )

    cited_ids = sorted({
        evidence_id
        for finding in findings
        if isinstance(finding, dict)
        and isinstance(finding.get("evidence_ids"), list)
        for evidence_id in finding["evidence_ids"]
    })

    lines.extend(["", "### Cited evidence index", ""])
    if cited_ids:
        for evidence_id in cited_ids:
            item = evidence.get(evidence_id)
            if item is None:
                lines.append(f"- `{evidence_id}` — **Unresolved in this trace**")
            else:
                lines.append(
                    f"- `{evidence_id}` — tool: `{item['tool']}`; "
                    f"result: `{compact_json(item['result'])}`"
                )
    else:
        lines.append("No citation IDs were recorded in the findings.")

    lines.extend(["", "## Limitations", ""])
    limitations = answer.get("limitations")
    if isinstance(limitations, str) and limitations.strip():
        lines.append(limitations.strip())
    else:
        lines.append("No limitations text was recorded in the final answer.")

    lines.extend([
        "",
        "## Trace integrity",
        "",
        f"- **Malformed or non-object JSONL lines skipped:** {bad_lines}",
        f"- **Agent structural pass:** `{checks.get('passed', 'not recorded')}`",
        "- This report is rendered from the trace and policy file; it does "
        "not independently validate the detector or the factual accuracy "
        "of the findings.",
        "",
    ])

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Render a Markdown incident report from one JSONL trace."
    )
    parser.add_argument(
        "--trace",
        type=Path,
        required=True,
        help="Path to one agent JSONL trace.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=Path("docs/class_response_map.json"),
        help="Class severity/response policy JSON.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("reports/sample_incident_report.md"),
        help="Markdown report output path.",
    )
    args = parser.parse_args()

    if not args.trace.is_file():
        parser.error(f"trace not found: {args.trace}")
    if not args.policy.is_file():
        parser.error(f"policy file not found: {args.policy}")
    if args.out.exists():
        parser.error(f"output already exists: {args.out}")

    try:
        policy = load_policy(args.policy)
        events, bad_lines = read_trace(args.trace)
        report = render_report(events, args.trace, policy, bad_lines)
    except (ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()