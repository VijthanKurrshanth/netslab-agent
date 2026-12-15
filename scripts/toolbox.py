"""The four investigation tools. No LLM code lives here."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap
import hashlib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

MODEL_PATH = Path("models/detector_rf.joblib")
TRAIN_PATH = Path("data/processed/train.parquet")
SPLIT_PATHS = {
    "validation": Path("data/processed/validation.parquet"),
    "test": Path("data/processed/test.parquet"),
}
REFERENCE_FEATURES = ["duration", "src_bytes", "dst_bytes"]

# Two-passage prototype collection. We will expand it later.
PASSAGES = [
    {
        "passage_id": "K01",
        "source_title": "What is a DDoS attack? | Cloudflare",
        "source_url": "https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/",
        "excerpt": (
            "Protocol attacks cause a service disruption by over-consuming "
            "server resources and/or the resources of network equipment"
        ),
    },
    {
        "passage_id": "K02",
        "source_title": "What is a DDoS attack? | Microsoft Security",
        "source_url": "https://www.microsoft.com/en-us/security/business/security-101/what-is-a-ddos-attack",
        "excerpt": (
            "Warning signs include unexpected traffic spikes, slow "
            "performance, and websites or services becoming unavailable."
        ),
    },
]


def json_scalar(value):
    """Convert a dataframe scalar to a JSON-safe value."""
    if isinstance(value, np.generic):
        value = value.item()
    if value is None or pd.isna(value):
        return None
    if isinstance(value, float) and not np.isfinite(value):
        return None
    return value


class Toolbox:
    def __init__(self, split="validation"):
        if split not in SPLIT_PATHS:
            raise ValueError(f"Unknown split: {split!r}")
        self.split = split

        # Only deserialize artifacts that you trust.
        with MODEL_PATH.open("rb") as model_file:
            digest = hashlib.file_digest(model_file, "sha256").hexdigest()
            self.model_id = f"sha256:{digest}"
            model_file.seek(0)
            self.pipeline = joblib.load(model_file)
        self.features = list(self.pipeline.feature_names_in_)
        self.preprocessor = self.pipeline.named_steps["preprocessing"]
        self.classifier = self.pipeline.named_steps["classifier"]

        # Predictors and ID only. Validation labels are never loaded.
        self.cases = pd.read_parquet(
            SPLIT_PATHS[split], columns=["case_id", *self.features]
        )

        # Training labels are used only to choose the benign reference rows.
        training = pd.read_parquet(
            TRAIN_PATH, columns=["attack_category", *REFERENCE_FEATURES]
        )
        benign = training.loc[
            training["attack_category"] == "benign", REFERENCE_FEATURES
        ]
        self.reference = {}
        for feature in REFERENCE_FEATURES:
            values = pd.to_numeric(benign[feature], errors="coerce")
            values = values.replace([np.inf, -np.inf], np.nan).dropna()
            if values.empty:
                raise RuntimeError(f"No finite benign values: {feature}")
            self.reference[feature] = np.sort(values.to_numpy(dtype=float))
        del training, benign

        self.explainer = shap.TreeExplainer(self.classifier)

        documents = [
            f"{p['source_title']} {p['excerpt']}" for p in PASSAGES
        ]
        self.vectorizer = TfidfVectorizer(stop_words="english")
        self.document_vectors = self.vectorizer.fit_transform(documents)

    # ---------- helpers ----------
    def _case(self, case_id):
        if not isinstance(case_id, str):
            raise ValueError("case_id must be a string.")
        rows = self.cases.loc[self.cases["case_id"] == case_id]
        if len(rows) != 1:
            raise ValueError(
                f"Expected exactly one case for {case_id!r}; "
                f"found {len(rows)}."
            )
        return rows.loc[:, self.features].copy()

    # ---------- tool 1 ----------
    def detect_intrusion(self, case_id):
        frame = self._case(case_id)
        prediction = str(self.pipeline.predict(frame)[0])
        scores = self.pipeline.predict_proba(frame)[0]
        return {
            "case_id": case_id,
            "predicted_class": prediction,
            "model_id": self.model_id,
            "class_scores": {
                str(c): float(s) for c, s in zip(self.pipeline.classes_, scores)
            },
            "note": (
                "This is a model prediction, not ground truth. "
                "Score calibration has not been verified."
            ),
        }

    # ---------- tool 2 ----------
    def inspect_traffic(self, case_id):
        frame = self._case(case_id)
        observed = {f: json_scalar(frame.iloc[0][f]) for f in self.features}
        comparisons = {}
        for feature in REFERENCE_FEATURES:
            value = observed[feature]
            if value is None:
                comparisons[feature] = {"status": "unavailable"}
                continue
            values = self.reference[feature]
            comparisons[feature] = {
                "observed": float(value),
                "benign_training_median": float(np.median(values)),
                "benign_training_fraction_at_or_below": float(
                    np.searchsorted(values, float(value), side="right")
                    / len(values)
                ),
                "benign_training_reference_count": int(len(values)),
            }
        return {
            "case_id": case_id,
            "observed_predictors": observed,
            "benign_training_reference": comparisons,
            "note": (
                "Reference = prepared training records labelled benign; "
                "not live traffic. Comparisons do not establish causality."
            ),
        }

    # ---------- tool 3 ----------
    def explain_prediction(self, case_id, top_n=8):
        frame = self._case(case_id)
        encoded = self.preprocessor.transform(frame)
        if hasattr(encoded, "toarray"):
            encoded = encoded.toarray()
        encoded = np.asarray(encoded)

        names = self.preprocessor.get_feature_names_out()
        classes = np.asarray(self.pipeline.classes_)
        predicted = self.pipeline.predict(frame)[0]
        k = int(np.flatnonzero(classes == predicted)[0])
        score = float(self.pipeline.predict_proba(frame)[0, k])

        explanation = self.explainer(encoded)
        values = np.asarray(explanation.values)
        if values.shape != (1, len(names), len(classes)):
            raise RuntimeError(f"Unexpected SHAP shape {values.shape}")

        contributions = values[0, :, k]
        base = float(np.asarray(explanation.base_values)[0, k])
        reconstructed = base + float(contributions.sum())
        if not np.isclose(reconstructed, score, rtol=1e-5, atol=1e-6):
            raise RuntimeError("SHAP additivity check failed.")

        top = []
        for i in np.argsort(np.abs(contributions))[::-1][:top_n]:
            name = str(names[i])
            entry = {
                "encoded_feature": name,
                "encoded_value": float(encoded[0, i]),
                "contribution": float(contributions[i]),
            }
            if name.startswith("categorical__"):
                entry["category_state"] = (
                    "present" if encoded[0, i] == 1 else "absent"
                )
            top.append(entry)

        return {
            "case_id": case_id,
            "predicted_class": str(predicted),
            "class_score": score,
            "base_value": base,
            "reconstructed_score": reconstructed,
            "additivity_check": "passed",
            "top_encoded_features": top,
            "note": (
                "Contributions explain the model score only. They do not "
                "establish that an attack occurred or why. "
                "'absent' means that category was not observed."
            ),
        }

    # ---------- tool 4 ----------
    def retrieve_security_knowledge(self, query):
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query must be a non-empty string.")
        if len(query) > 200:
            raise ValueError("query must be at most 200 characters.")
        q = self.vectorizer.transform([query])
        scores = cosine_similarity(q, self.document_vectors)[0]
        hits = [
            {**PASSAGES[i], "similarity": round(float(scores[i]), 6)}
            for i in scores.argsort()[::-1]
            if scores[i] > 0
        ]
        return {
            "query": query,
            "status": "ok" if hits else "no_match",
            "passages": hits[:2],
            "note": (
                "General security knowledge, not observations of this case. "
                "Similarity is not a probability."
            ),
        }
