import joblib
import pandas as pd

MODEL = "models/detector_rf.joblib"
VAL = "data/processed/validation.parquet"
LABEL = "attack_category"   # same label column the toolbox reads from train

pipe = joblib.load(MODEL)
df = pd.read_parquet(VAL)
assert LABEL in df.columns, f"No {LABEL!r}; columns: {list(df.columns)}"

df = df.sort_values("case_id").reset_index(drop=True)
df["predicted"] = pipe.predict(df[list(pipe.feature_names_in_)])
df["correct"] = df["predicted"] == df[LABEL]

print("rows:", len(df))
print("accuracy:", round(df["correct"].mean(), 4))
print("\nTrue-class counts:\n", df[LABEL].value_counts())
print("\nErrors per true class:\n", df.loc[~df["correct"], LABEL].value_counts())
print("\nConfusion (rows=true, cols=predicted):")
print(pd.crosstab(df[LABEL], df["predicted"]))