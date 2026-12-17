"""Score the held-out batch against ground-truth labels, offline.

The batch runner never reads labels. This script is the only place where
labels meet agent decisions: it joins the batch rows to attack_category in
the processed split and reports decision accuracy, macro F1, per-class F1,
the benign-as-attack false-positive rate and the abstention rate, each with
its denominator stated.

Usage:
    uv run python scripts/score_agent_labels.py
"""

import argparse
import json
from pathlib import Path

import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix,
                             f1_score, precision_recall_fscore_support)

CLASSES = ("benign", "bruteforce", "ddos", "probe")


def read_jsonl(path):
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def final_predicted_class(trace_path):
    """The agent's predicted_class from run_end, or None if it gave none."""
    if trace_path is None or not trace_path.is_file():
        return None
    end = None
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get("stage") == "run_end":
            end = event
    if end is None:
        return None
    answer = end.get("final_answer")
    if isinstance(answer, dict):
        return answer.get("predicted_class")
    return None


def main():
    parser = argparse.ArgumentParser(
        description="Score batch rows against ground-truth labels, offline.")
    parser.add_argument(
        "--rows", type=Path,
        default=Path("reports/eval/eval_validation_42_guard.rows.jsonl"))
    parser.add_argument(
        "--labels", type=Path,
        default=Path("data/processed/validation.parquet"))
    parser.add_argument(
        "--trace-dir", type=Path, default=Path("traces/eval"))
    parser.add_argument(
        "--out", type=Path,
        default=Path("reports/eval/agent_scoring_validation_42_guard.json"))
    args = parser.parse_args()

    rows = read_jsonl(args.rows)
    labels = pd.read_parquet(
        args.labels, columns=["case_id", "attack_category"])
    truth = dict(zip(labels["case_id"].astype(str),
                     labels["attack_category"].astype(str)))

    records = []
    for row in rows:
        case_id = row["case_id"]
        trace = args.trace_dir / row["trace"] if row.get("trace") else None
        records.append({
            "case_id": case_id,
            "true_class": truth.get(case_id),
            "predicted_class": final_predicted_class(trace),
            "complete": row.get("complete"),
            "structural_passed": row.get("passed"),
            "stop": row.get("stop"),
        })

    unlabelled = [r["case_id"] for r in records if r["true_class"] is None]
    if unlabelled:
        raise SystemExit(f"no label for {unlabelled}")

    decided = [r for r in records if r["predicted_class"] in CLASSES]
    abstained = [r for r in records if r["predicted_class"] not in CLASSES]

    y_true = [r["true_class"] for r in decided]
    y_pred = [r["predicted_class"] for r in decided]

    accuracy = accuracy_score(y_true, y_pred) if decided else None
    macro_f1 = (
        f1_score(y_true, y_pred, labels=list(CLASSES),
                 average="macro", zero_division=0) if decided else None)
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=list(CLASSES), average=None, zero_division=0)

    benign = [r for r in decided if r["true_class"] == "benign"]
    benign_fp = [r for r in benign if r["predicted_class"] != "benign"]
    benign_fpr = len(benign_fp) / len(benign) if benign else None

    matrix = (
        confusion_matrix(y_true, y_pred, labels=list(CLASSES)).tolist()
        if decided else None)

    summary = {
        "rows_file": str(args.rows),
        "labels_file": str(args.labels),
        "attempted": len(records),
        "complete": sum(1 for r in records if r["complete"]),
        "decided": len(decided),
        "abstained_or_incomplete": len(abstained),
        "abstention_rate_of_attempted": (
            round(len(abstained) / len(records), 4) if records else None),
        "accuracy": round(accuracy, 4) if accuracy is not None else None,
        "accuracy_denominator": len(decided),
        "macro_f1": round(macro_f1, 4) if macro_f1 is not None else None,
        "per_class": {
            cls: {
                "precision": round(float(precision[i]), 4),
                "recall": round(float(recall[i]), 4),
                "f1": round(float(f1[i]), 4),
                "support": int(support[i]),
            }
            for i, cls in enumerate(CLASSES)
        },
        "benign_as_attack": {
            "false_positives": len(benign_fp),
            "benign_decided": len(benign),
            "rate": round(benign_fpr, 4) if benign_fpr is not None else None,
            "denominator": "decided cases whose true class is benign",
            "cases": [r["case_id"] for r in benign_fp],
        },
        "confusion_matrix": {
            "labels": list(CLASSES),
            "rows_true_columns_predicted": matrix,
        },
        "structural_pass_rate_of_complete": (
            round(sum(1 for r in records if r["structural_passed"] is True)
                  / max(1, sum(1 for r in records if r["complete"])), 4)),
        "disagreements": [
            {"case_id": r["case_id"], "true_class": r["true_class"],
             "predicted_class": r["predicted_class"]}
            for r in decided if r["true_class"] != r["predicted_class"]
        ],
        "abstained_cases": [
            {"case_id": r["case_id"], "true_class": r["true_class"],
             "predicted_class": r["predicted_class"], "stop": r["stop"]}
            for r in abstained
        ],
        "note": (
            "Structural pass rate and decision accuracy are different "
            "quantities. The challenge manifest oversamples detector "
            "errors, so these figures are not comparable to the detector's "
            "full-split validation scores."
        ),
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2))

    print(f"{'case':12}{'true':12}{'predicted':12}{'ok':4}")
    for r in records:
        ok = "Y" if r["true_class"] == r["predicted_class"] else "n"
        print(f"{r['case_id']:12}{r['true_class']:12}"
              f"{str(r['predicted_class']):12}{ok:4}")
    print()
    print(f"decided {len(decided)}/{len(records)}  "
          f"abstained {len(abstained)}  accuracy {summary['accuracy']}  "
          f"macro F1 {summary['macro_f1']}")
    print(f"benign-as-attack {len(benign_fp)}/{len(benign)} "
          f"= {summary['benign_as_attack']['rate']}")
    for cls, m in summary["per_class"].items():
        print(f"  {cls:12} P {m['precision']:.4f}  R {m['recall']:.4f}  "
              f"F1 {m['f1']:.4f}  n {m['support']}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()