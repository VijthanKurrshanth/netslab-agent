import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, f1_score)

MODEL = Path("models/detector_rf.joblib")
VAL = Path("data/processed/validation.parquet")
AUDIT = Path("reports/audit/validation_challenge20_audit.json")
OUT = Path("reports/detector_scoring_validation.json")
LABEL = "attack_category"

if OUT.exists():
    raise SystemExit(f"{OUT} exists. Move it aside before rescoring.")

pipe = joblib.load(MODEL)
df = pd.read_parquet(VAL)
pred = pipe.predict(df[list(pipe.feature_names_in_)])
true = df[LABEL]
classes = sorted(true.unique())

benign = true == "benign"
fpr = float(((pred != "benign") & benign).sum() / benign.sum())

full = {
    "n": int(len(df)),
    "accuracy": float(accuracy_score(true, pred)),
    "macro_f1": float(f1_score(true, pred, average="macro")),
    "false_positive_rate_benign_as_attack": fpr,
    "per_class": classification_report(true, pred, output_dict=True),
    "confusion_labels": classes,
    "confusion_matrix": confusion_matrix(true, pred, labels=classes).tolist(),
}

audit = json.loads(AUDIT.read_text())
cases = audit["cases"]
challenge = {
    "n": len(cases),
    "detector_correct": sum(c["group"] == "control" for c in cases),
    "note": "Accuracy here is fixed at 12/20 by construction; not an "
            "estimate of natural performance.",
    "per_case": cases,
}

OUT.write_text(json.dumps({"full_validation": full,
                           "challenge20": challenge}, indent=2))

print(f"accuracy={full['accuracy']:.4f}  macro_f1={full['macro_f1']:.4f}  "
      f"FPR={fpr:.4f}")
print(pd.DataFrame(full["per_class"]).T.round(3).loc[classes])