import json
from collections import Counter

import pandas as pd

manifest = json.load(open("manifests/test_random20_seed42.json"))
ids = set(manifest["case_ids"])

labels = pd.read_parquet(
    "data/processed/test.parquet", columns=["case_id", "attack_category"]
)
chosen = labels[labels["case_id"].isin(ids)]
assert len(chosen) == 20

print("Manifest class counts:", dict(Counter(chosen["attack_category"])))
