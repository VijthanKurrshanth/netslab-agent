"""Build a claim-audit sheet from evaluation traces.

Extracts every finding from each sampled case's final answer together with the
evidence IDs it cites, and records whether each ID resolves to a successful
tool call in the same trace. It does not judge support: the `verdict` column is
left empty for manual review.

Usage:
    uv run python scripts/build_claim_audit.py
"""

import argparse
import csv
import json
from pathlib import Path

DEFAULT_CASES = [
    "case_0128719", "case_0424926", "case_0360030",
    "case_0446753", "case_1589851", "case_1569055",
]


def load_trace(path):
    events = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()
              if l.strip()]
    return events


def cited_ids(finding):
    for key in ("citations", "evidence_ids", "evidence_id"):
        value = finding.get(key)
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return [str(v) for v in value]
    return []


def finding_text(finding):
    for key in ("text", "claim", "finding", "statement"):
        if isinstance(finding.get(key), str):
            return finding[key]
    return json.dumps(finding, sort_keys=True)


def parse_answer(content):
    """Parse the answer JSON from a model response, tolerating prose around it."""
    if not isinstance(content, str):
        return None
    text = content.strip()
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
            return parsed
    except json.JSONDecodeError:
        pass
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(text[start:end + 1])
            if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def main():
    parser = argparse.ArgumentParser(description="Build a claim-audit sheet.")
    parser.add_argument("--trace-dir", type=Path, default=Path("traces/eval"))
    parser.add_argument("--rows", type=Path,
                        default=Path("reports/eval/eval_validation_42_guard.rows.jsonl"))
    parser.add_argument("--out", type=Path,
                        default=Path("reports/eval/claim_audit_sheet.csv"))
    parser.add_argument("--cases", nargs="*", default=DEFAULT_CASES)
    args = parser.parse_args()

    rows = {}
    for line in args.rows.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            rows[row["case_id"]] = row

    out_rows = []
    for case_id in args.cases:
        if case_id not in rows:
            raise SystemExit(f"{case_id} not in {args.rows}")
        path = args.trace_dir / rows[case_id]["trace"]
        events = load_trace(path)
        resolved = {
            e["evidence_id"] for e in events
            if e.get("stage") == "tool_call" and e.get("status") == "success"
            and e.get("evidence_id")
        }
        payload = None
        for event in reversed(events):
            if event.get("stage") != "model_response":
                continue
            payload = parse_answer(event.get("content"))
            if payload is not None:
                break
        if payload is None:
            raise SystemExit(f"no parseable answer with findings in {path}")
        findings = payload.get("findings") or []
        for index, finding in enumerate(findings, start=1):
            ids = cited_ids(finding)
            out_rows.append({
                "case_id": case_id,
                "claim_id": f"{case_id}-c{index}",
                "claim": finding_text(finding).replace("\n", " ").strip(),
                "cited_ids": ";".join(ids),
                "resolves": all(i in resolved for i in ids) if ids else False,
                "verdict": "",
                "note": "",
            })
        print(f"{case_id}: {len(findings)} findings, "
              f"{len(resolved)} resolvable evidence IDs")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=[
            "case_id", "claim_id", "claim", "cited_ids",
            "resolves", "verdict", "note"])
        writer.writeheader()
        writer.writerows(out_rows)
    print(f"wrote {args.out} with {len(out_rows)} claims")


if __name__ == "__main__":
    main()