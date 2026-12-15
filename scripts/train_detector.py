import json
import platform
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

SEED = 42
TARGET = "attack_category"

# This explicit whitelist prevents identifiers and labels from
# accidentally becoming model inputs.
NUMERIC_FEATURES = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "missed_bytes",
    "src_pkts",
    "src_ip_bytes",
    "dst_pkts",
    "dst_ip_bytes",
    "http_trans_depth",
    "files_total_bytes",
    "is_GET_mthd",
    "http_status_error",
    "is_file_transfered",
]

CATEGORICAL_FEATURES = [
    "proto",
    "service",
    "conn_state",
    "history",
]

FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES
CLASS_ORDER = ["benign", "ddos", "probe", "bruteforce"]


def main():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading training and validation data...")
    train = pd.read_parquet(DATA_DIR / "train.parquet")
    validation = pd.read_parquet(DATA_DIR / "validation.parquet")

    for name, frame in [
        ("train", train),
        ("validation", validation),
    ]:
        missing = set(FEATURES + [TARGET]) - set(frame.columns)
        if missing:
            raise ValueError(f"{name} is missing columns: {sorted(missing)}")

        unexpected = set(frame[TARGET].unique()) - set(CLASS_ORDER)
        if unexpected:
            raise ValueError(
                f"{name} contains unexpected classes: {sorted(unexpected)}"
            )

    # Additional guard against exact feature groups crossing these sets.
    shared_groups = set(train["feature_group"]).intersection(
        validation["feature_group"]
    )
    if shared_groups:
        raise ValueError(
            f"Found {len(shared_groups)} feature groups in both "
            "training and validation."
        )

    x_train = train[FEATURES]
    y_train = train[TARGET]

    x_validation = validation[FEATURES]
    y_validation = validation[TARGET]

    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
        ]
    )

    categorical_pipeline = Pipeline(
        steps=[
            (
                "encoder",
                OneHotEncoder(
                    handle_unknown="infrequent_if_exist",
                    min_frequency=20,
                    dtype=np.float32,
                ),
            ),
        ]
    )

    preprocessing = ColumnTransformer(
        transformers=[
            ("numeric", numeric_pipeline, NUMERIC_FEATURES),
            (
                "categorical",
                categorical_pipeline,
                CATEGORICAL_FEATURES,
            ),
        ],
        remainder="drop",
    )

    classifier = RandomForestClassifier(
        n_estimators=80,
        max_depth=18,
        min_samples_leaf=3,
        max_features="sqrt",
        n_jobs=4,
        random_state=SEED,
    )

    pipeline = Pipeline(
        steps=[
            ("preprocessing", preprocessing),
            ("classifier", classifier),
        ]
    )

    print(f"Training records: {len(train):,}")
    print(f"Validation records: {len(validation):,}")
    print("Fitting preprocessing and Random Forest on training data...")

    start = time.perf_counter()
    pipeline.fit(x_train, y_train)
    training_seconds = time.perf_counter() - start

    print(f"Training completed in {training_seconds:.1f} seconds.")
    print("Predicting validation set...")

    start = time.perf_counter()
    predictions = pipeline.predict(x_validation)
    prediction_seconds = time.perf_counter() - start

    report = classification_report(
        y_validation,
        predictions,
        labels=CLASS_ORDER,
        output_dict=True,
        zero_division=0,
    )

    matrix = confusion_matrix(
        y_validation,
        predictions,
        labels=CLASS_ORDER,
    )

    print("\n=== VALIDATION CLASSIFICATION REPORT ===")
    print(
        classification_report(
            y_validation,
            predictions,
            labels=CLASS_ORDER,
            zero_division=0,
        )
    )

    print("=== VALIDATION CONFUSION MATRIX ===")
    print("Rows = dataset labels; columns = model predictions")
    print(
        pd.DataFrame(
            matrix,
            index=CLASS_ORDER,
            columns=CLASS_ORDER,
        ).to_string()
    )

    model_path = MODEL_DIR / "detector_rf.joblib"
    report_path = REPORT_DIR / "detector_validation.json"

    joblib.dump(pipeline, model_path)

    results = {
        "evaluation_split": "validation",
        "model_file": str(model_path),
        "target": TARGET,
        "feature_names": FEATURES,
        "class_order_for_confusion_matrix": CLASS_ORDER,
        "train_records": len(train),
        "validation_records": len(validation),
        "metrics": {
            "accuracy": accuracy_score(y_validation, predictions),
            "macro_precision": precision_score(
                y_validation,
                predictions,
                labels=CLASS_ORDER,
                average="macro",
                zero_division=0,
            ),
            "macro_recall": recall_score(
                y_validation,
                predictions,
                labels=CLASS_ORDER,
                average="macro",
                zero_division=0,
            ),
            "macro_f1": f1_score(
                y_validation,
                predictions,
                labels=CLASS_ORDER,
                average="macro",
                zero_division=0,
            ),
        },
        "classification_report": report,
        "confusion_matrix": matrix.tolist(),
        "training_seconds": training_seconds,
        "validation_prediction_seconds": prediction_seconds,
        "python_version": platform.python_version(),
        "pandas_version": pd.__version__,
        "numpy_version": np.__version__,
        "scikit_learn_version": sklearn.__version__,
        "joblib_version": joblib.__version__,
        "model_parameters": classifier.get_params(),
        "limitations": [
            "Validation is on deduplicated feature-label combinations.",
            "Capture/session independence is not established.",
            "Excluded attack categories have not been evaluated.",
            "Model class scores are not automatically calibrated probabilities.",
        ],
    }

    report_path.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8",
    )

    print(f"\nSaved model: {model_path}")
    print(f"Saved validation results: {report_path}")
    print("The test set was not loaded or evaluated.")


if __name__ == "__main__":
    main()
