import hashlib
import json
from pathlib import Path

import joblib
import pandas as pd

MODEL = Path("models/detector_rf.joblib")
VAL = Path("data/processed/validation.parquet")
LABEL = "attack_category"
EXPECTED_SHA = "236f94fb731645afd1063dab76b1b3d1d5656469450f9eb919c59b9c23d5510d"
CLASSES = ["benign", "bruteforce", "ddos", "probe"]   # selection order
N_ERRORS, N_CONTROLS, SEED = 2, 3, 42

MANIFEST = Path("manifests/validation_challenge20_seed42.json")
AUDIT = Path("reports/audit/validation_challenge20_audit.json")


def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


# 1. Refuse to run if the detector is not the declared one.
if sha256(MODEL) != EXPECTED_SHA:
    raise SystemExit("Detector hash does not match the rule. Stopping.")
if MANIFEST.exists() or AUDIT.exists():
    raise SystemExit("Output exists. Refusing to overwrite a declared manifest.")

# 2. Predict on validation.
pipe = joblib.load(MODEL)
df = pd.read_parquet(VAL)
if not df["case_id"].is_unique:
    raise SystemExit("case_id is not unique. Stopping.")
df = df.sort_values("case_id").reset_index(drop=True)
df["predicted"] = pipe.predict(df[list(pipe.feature_names_in_)])
df["is_error"] = df["predicted"] != df[LABEL]

# 3. Sample each pool independently, as the rule states.
selected = []
for cls in CLASSES:
    for is_error, n in ((True, N_ERRORS), (False, N_CONTROLS)):
        pool = df[(df[LABEL] == cls) & (df["is_error"] == is_error)]
        if len(pool) < n:
            raise SystemExit(f"Pool too small: {cls}, error={is_error}")
        pick = pool.sample(n=n, replace=False, random_state=SEED)
        selected.append(pick)
chosen = pd.concat(selected)

# 4. Manifest: IDs only, sorted so order reveals nothing about class or error.
ids = sorted(chosen["case_id"].tolist())
assert len(ids) == len(set(ids)) == 20

MANIFEST.parent.mkdir(parents=True, exist_ok=True)
AUDIT.parent.mkdir(parents=True, exist_ok=True)
with MANIFEST.open("x") as f:
    json.dump({"split": "validation", "case_ids": ids}, f, indent=2)

# 5. Audit: labels and membership. Offline scoring only.
audit = {
    "rule": "docs/manifest_rule.md",
    "seed": SEED,
    "pandas_version": pd.__version__,
    "validation_sha256": sha256(VAL),
    "detector_sha256": EXPECTED_SHA,
    "cases": [
        {"case_id": r.case_id, "true_class": getattr(r, LABEL),
         "detector_class": r.predicted,
         "group": "error" if r.is_error else "control"}
        for r in chosen.sort_values("case_id").itertuples()
    ],
}
with AUDIT.open("x") as f:
    json.dump(audit, f, indent=2)

print("wrote", MANIFEST, "and", AUDIT)
print(chosen.groupby([LABEL, "is_error"]).size())