import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


MODEL_PATH = Path("models/detector_rf.joblib")
TRAIN_PATH = Path("data/processed/train.parquet")
VALIDATION_PATH = Path("data/processed/validation.parquet")

CASE_ID = "case_0000002"
REFERENCE_FEATURES = ["duration", "src_bytes", "dst_bytes"]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def json_scalar(value):
    """Convert a dataframe scalar to a JSON-safe value."""
    if isinstance(value, np.generic):
        value = value.item()

    if value is None or pd.isna(value):
        return None

    if isinstance(value, float) and not np.isfinite(value):
        return None

    return value


# Only deserialize artifacts that you trust.
pipeline = joblib.load(MODEL_PATH)
features = list(pipeline.feature_names_in_)

# Deliberately do not load attack_category from validation.
validation = pd.read_parquet(
    VALIDATION_PATH,
    columns=["case_id", *features],
)

matches = validation.loc[validation["case_id"] == CASE_ID]

if len(matches) != 1:
    raise RuntimeError(
        f"Expected exactly one record for {CASE_ID}; found {len(matches)}."
    )

case_frame = matches.loc[:, features].copy()

# The training label is used ONLY to select the benign reference population.
# Individual validation labels are neither loaded nor passed to a tool.
training = pd.read_parquet(
    TRAIN_PATH,
    columns=["attack_category", *REFERENCE_FEATURES],
)

benign_training = training.loc[
    training["attack_category"] == "benign",
    REFERENCE_FEATURES,
]

if benign_training.empty:
    raise RuntimeError("No benign training records found.")

reference = {}

for feature in REFERENCE_FEATURES:
    values = pd.to_numeric(
        benign_training[feature],
        errors="coerce",
    )
    values = values.replace([np.inf, -np.inf], np.nan).dropna()

    if values.empty:
        raise RuntimeError(f"No finite benign values for {feature}.")

    reference[feature] = np.sort(values.to_numpy(dtype=float))

# The tools need only the derived reference arrays, not the training labels.
del training
del benign_training


def detect_intrusion(case_id):
    """Return the detector's prediction and class scores."""
    if case_id != CASE_ID:
        raise ValueError("This first step supports only the selected case.")

    prediction = str(pipeline.predict(case_frame)[0])
    scores = pipeline.predict_proba(case_frame)[0]

    return {
        "case_id": case_id,
        "predicted_class": prediction,
        "class_scores": {
            str(label): float(score)
            for label, score in zip(pipeline.classes_, scores)
        },
        "note": (
            "This is a model prediction, not ground truth. "
            "Score calibration has not been verified."
        ),
    }


def inspect_traffic(case_id):
    """Return observed predictors and benign training comparisons."""
    if case_id != CASE_ID:
        raise ValueError("This first step supports only the selected case.")

    observed = {
        feature: json_scalar(case_frame.iloc[0][feature])
        for feature in features
    }

    comparisons = {}

    for feature in REFERENCE_FEATURES:
        observed_value = observed[feature]

        if observed_value is None:
            comparisons[feature] = {
                "status": "unavailable",
                "reason": "Observed value is missing or non-finite.",
            }
            continue

        values = reference[feature]
        value = float(observed_value)

        comparisons[feature] = {
            "observed": value,
            "benign_training_median": float(np.median(values)),
            "benign_training_fraction_at_or_below": float(
                np.searchsorted(values, value, side="right") / len(values)
            ),
            "benign_training_reference_count": int(len(values)),
        }

    return {
        "case_id": case_id,
        "observed_predictors": observed,
        "benign_training_reference": comparisons,
        "note": (
            "The reference uses prepared training records labelled benign. "
            "It is not live traffic or a time-window baseline. "
            "These comparisons do not establish causality."
        ),
    }


run_id = uuid.uuid4().hex[:12]
trace_path = Path(f"traces/archive/step1_2_smoke/investigation_step1_{run_id}.jsonl")


def write_event(handle, event):
    line = json.dumps(event, ensure_ascii=False, allow_nan=False)
    handle.write(line + "\n")
    handle.flush()
    print(line, flush=True)


def run_tool(handle, name, function, case_id):
    call_id = f"call_{uuid.uuid4().hex}"
    started_at = utc_now()
    start = time.perf_counter()

    try:
        result = function(case_id)
        event = {
            "stage": "tool_call",
            "run_id": run_id,
            "call_id": call_id,
            "evidence_id": f"evidence_{uuid.uuid4().hex}",
            "tool": name,
            "arguments": {"case_id": case_id},
            "started_at": started_at,
            "finished_at": utc_now(),
            "duration_seconds": round(time.perf_counter() - start, 6),
            "status": "success",
            "result": result,
        }
    except Exception as exc:
        event = {
            "stage": "tool_call",
            "run_id": run_id,
            "call_id": call_id,
            "evidence_id": None,
            "tool": name,
            "arguments": {"case_id": case_id},
            "started_at": started_at,
            "finished_at": utc_now(),
            "duration_seconds": round(time.perf_counter() - start, 6),
            "status": "error",
            "error": {
                "type": type(exc).__name__,
                "message": str(exc),
            },
        }
        write_event(handle, event)
        raise

    write_event(handle, event)
    return event


with trace_path.open("x", encoding="utf-8") as trace:
    write_event(trace, {
        "stage": "run_start",
        "run_id": run_id,
        "timestamp": utc_now(),
        "case_id": CASE_ID,
        "mode": "direct_tool_test",
    })

    detection = run_tool(
        trace, "detect_intrusion", detect_intrusion, CASE_ID
    )
    inspection = run_tool(
        trace, "inspect_traffic", inspect_traffic, CASE_ID
    )

    write_event(trace, {
        "stage": "run_end",
        "run_id": run_id,
        "timestamp": utc_now(),
        "status": "success",
        "evidence_ids": [
            detection["evidence_id"],
            inspection["evidence_id"],
        ],
        "trace_file": str(trace_path),
    })
