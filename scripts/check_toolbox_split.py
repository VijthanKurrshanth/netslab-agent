import json
from toolbox import Toolbox

# 1. Regression: validation behaviour must be unchanged.
tb = Toolbox(split="validation")
r = tb.detect_intrusion("case_0000002")
print("validation:", r["predicted_class"], r["class_scores"]["ddos"])
assert r["predicted_class"] == "ddos"
assert abs(r["class_scores"]["ddos"] - 0.9411990452246568) < 1e-12
print("model_id:", r["model_id"])
assert r["model_id"].startswith("sha256:")
assert len(r["model_id"]) == 71

# 2. Label isolation: no label-like column in the agent-visible table.
print("columns:", list(tb.cases.columns))
assert "attack_category" not in tb.cases.columns

# 3. Every manifest ID resolves exactly once in the test split.
manifest = json.load(open("manifests/test_random20_seed42.json"))
tt = Toolbox(split="test")
print("test cases loaded:", len(tt.cases))
for cid in manifest["case_ids"]:
    out = tt.detect_intrusion(cid)
    assert out["case_id"] == cid
print("all", len(manifest["case_ids"]), "manifest IDs resolve")

# 4. Case IDs must not be ambiguous across splits.
overlap = set(tb.cases["case_id"]) & set(tt.cases["case_id"])
print("validation/test ID overlap:", len(overlap))
