"""Compare baseline and reduced-resource configurations, paired by case.

Reads two batch rows files produced by scripts/run_eval_batch.py on the same
manifest, seed, split and mode, and reports per-configuration aggregates plus
per-case paired deltas. It does not measure energy and does not infer energy
from token counts.

Usage:
    uv run python scripts/compare_efficiency.py
"""

import argparse
import json
import statistics
from pathlib import Path


def read_rows(path):
    rows = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            rows[row["case_id"]] = row
    return rows


def stats(values):
    vals = [v for v in values if isinstance(v, (int, float))]
    if not vals:
        return {"n": 0, "total": None, "mean": None, "median": None}
    return {
        "n": len(vals),
        "total": round(sum(vals), 3),
        "mean": round(statistics.fmean(vals), 3),
        "median": round(statistics.median(vals), 3),
    }


def summarize(rows):
    vals = list(rows.values())
    complete = [r for r in vals if r.get("complete")]
    passed = sum(1 for r in complete if r.get("passed") is True)
    return {
        "cases": len(vals),
        "complete": len(complete),
        "passed": passed,
        "pass_rate_of_complete": (
            round(passed / len(complete), 4) if complete else None),
        "wall_seconds": stats([r.get("wall_s") for r in complete]),
        "prompt_tokens": stats([r.get("prompt_tok") for r in complete]),
        "output_tokens": stats([r.get("output_tok") for r in complete]),
        "requests": stats([r.get("requests") for r in complete]),
        "tool_calls": stats([r.get("tool_calls") for r in complete]),
        "tool_errors_total": sum(r.get("tool_errors") or 0 for r in complete),
        "peak_rss_kb": stats([r.get("peak_rss_kb") for r in complete]),
    }


def pct(base, reduced):
    if not base:
        return None
    return round((reduced - base) / base * 100, 2)


def main():
    parser = argparse.ArgumentParser(
        description="Paired comparison of two batch configurations.")
    parser.add_argument(
        "--baseline", type=Path,
        default=Path("reports/eval/eval_validation_42_guard.rows.jsonl"))
    parser.add_argument(
        "--reduced", type=Path,
        default=Path(
            "reports/eval/eval_validation_42_guard_nothink.rows.jsonl"))
    parser.add_argument(
        "--out", type=Path,
        default=Path("reports/eval/efficiency_comparison.json"))
    args = parser.parse_args()

    base = read_rows(args.baseline)
    red = read_rows(args.reduced)
    shared = sorted(set(base) & set(red))
    if not shared:
        raise SystemExit("no shared case IDs between the two rows files")

    base_sum = summarize({k: base[k] for k in shared})
    red_sum = summarize({k: red[k] for k in shared})

    paired = []
    for case_id in shared:
        b, r = base[case_id], red[case_id]
        paired.append({
            "case_id": case_id,
            "wall_s": [b.get("wall_s"), r.get("wall_s")],
            "output_tok": [b.get("output_tok"), r.get("output_tok")],
            "prompt_tok": [b.get("prompt_tok"), r.get("prompt_tok")],
            "requests": [b.get("requests"), r.get("requests")],
            "passed": [b.get("passed"), r.get("passed")],
            "stop": [b.get("stop"), r.get("stop")],
        })

    flips = [p for p in paired if p["passed"][0] != p["passed"][1]]

    comparison = {
        "baseline_rows": str(args.baseline),
        "reduced_rows": str(args.reduced),
        "shared_cases": len(shared),
        "baseline": base_sum,
        "reduced": red_sum,
        "change_percent": {
            "wall_seconds_mean": pct(
                base_sum["wall_seconds"]["mean"],
                red_sum["wall_seconds"]["mean"]),
            "output_tokens_mean": pct(
                base_sum["output_tokens"]["mean"],
                red_sum["output_tokens"]["mean"]),
            "prompt_tokens_mean": pct(
                base_sum["prompt_tokens"]["mean"],
                red_sum["prompt_tokens"]["mean"]),
            "requests_mean": pct(
                base_sum["requests"]["mean"], red_sum["requests"]["mean"]),
            "peak_rss_kb_mean": pct(
                base_sum["peak_rss_kb"]["mean"],
                red_sum["peak_rss_kb"]["mean"]),
            "pass_rate_of_complete": pct(
                base_sum["pass_rate_of_complete"],
                red_sum["pass_rate_of_complete"]),
        },
        "pass_flips": flips,
        "paired": paired,
        "note": (
            "Same manifest, seed, split and mode on the same machine. "
            "Reduced configuration disables model reasoning tokens "
            "(think=False); it is not a smaller or quantised model. "
            "Peak RSS covers the Python harness process only, not the "
            "Ollama server. Energy was not measured and must not be "
            "inferred from token counts."
        ),
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(comparison, indent=2))

    print(f"{'metric':24}{'baseline':>14}{'reduced':>14}{'change %':>12}")
    for key in ("wall_seconds", "prompt_tokens", "output_tokens",
                "requests", "tool_calls", "peak_rss_kb"):
        b = base_sum[key]["mean"]
        r = red_sum[key]["mean"]
        print(f"{key + ' mean':24}{str(b):>14}{str(r):>14}"
              f"{str(pct(b, r)):>12}")
    print(f"{'passed / complete':24}"
          f"{str(base_sum['passed']) + '/' + str(base_sum['complete']):>14}"
          f"{str(red_sum['passed']) + '/' + str(red_sum['complete']):>14}"
          f"{str(pct(base_sum['pass_rate_of_complete'], red_sum['pass_rate_of_complete'])):>12}")
    print(f"{'tool errors total':24}{base_sum['tool_errors_total']:>14}"
          f"{red_sum['tool_errors_total']:>14}{'':>12}")
    print()
    print(f"pass flips: {len(flips)}")
    for flip in flips:
        print(f"  {flip['case_id']} {flip['passed'][0]} -> "
              f"{flip['passed'][1]}  stop {flip['stop'][1]}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()