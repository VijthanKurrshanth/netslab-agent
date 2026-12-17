"""Score a filled claim-audit sheet.

Usage:
    uv run python scripts/score_claim_audit.py
"""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

VALID = {"supported", "partial", "unsupported"}


def main():
    parser = argparse.ArgumentParser(description="Score the claim audit.")
    parser.add_argument("--sheet", type=Path,
                        default=Path("reports/eval/claim_audit_sheet.csv"))
    parser.add_argument("--out", type=Path,
                        default=Path("reports/eval/claim_audit.json"))
    args = parser.parse_args()

    with args.sheet.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))

    unjudged = [r["claim_id"] for r in rows
                if r["verdict"].strip().lower() not in VALID]
    if unjudged:
        raise SystemExit(f"{len(unjudged)} claims unjudged: {unjudged}")

    counts = Counter(r["verdict"].strip().lower() for r in rows)
    total = len(rows)
    unsupported = counts["unsupported"]
    partial = counts["partial"]
    result = {
        "claims": total,
        "cases": len({r["case_id"] for r in rows}),
        "counts": dict(counts),
        "unsupported_rate": round(unsupported / total, 4),
        "unsupported_or_partial_rate": round((unsupported + partial) / total, 4),
        "resolves_all": all(r["resolves"] == "True" for r in rows),
        "by_case": {
            case: dict(Counter(
                r["verdict"].strip().lower() for r in rows
                if r["case_id"] == case))
            for case in sorted({r["case_id"] for r in rows})
        },
        "note": (
            "Manual audit of six sampled cases. Support is a human judgement; "
            "the checker only proves that cited IDs resolve."
        ),
    }
    args.out.write_text(json.dumps(result, indent=2))
    print(f"claims {total}  cases {result['cases']}  {dict(counts)}")
    print(f"unsupported rate {result['unsupported_rate']}")
    print(f"unsupported or partial {result['unsupported_or_partial_rate']}")
    print(f"all cited IDs resolve: {result['resolves_all']}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()