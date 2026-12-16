import argparse
import json
from collections import Counter
from pathlib import Path

import pandas as pd


def main():
    parser = argparse.ArgumentParser(
        description="Check that a manifest's case IDs resolve in a split."
    )
    parser.add_argument(
        "--manifest", type=Path,
        default=Path("manifests/validation_challenge20_seed42.json"),
    )
    parser.add_argument(
        "--parquet", type=Path,
        default=Path("data/processed/validation.parquet"),
    )
    parser.add_argument("--label", default="attack_category")
    args = parser.parse_args()

    if not args.manifest.is_file():
        parser.error(f"manifest not found: {args.manifest}")
    if not args.parquet.is_file():
        parser.error(f"parquet not found: {args.parquet}")

    manifest = json.loads(args.manifest.read_text())
    ids = manifest["case_ids"]
    if len(ids) != len(set(ids)):
        raise SystemExit("manifest contains duplicate case IDs")

    labels = pd.read_parquet(args.parquet, columns=["case_id", args.label])
    chosen = labels[labels["case_id"].isin(ids)]
    missing = sorted(set(ids) - set(chosen["case_id"]))
    if missing:
        raise SystemExit(
            f"{len(missing)} manifest IDs absent from {args.parquet}: "
            f"{missing[:5]}"
        )
    if len(chosen) != len(ids):
        raise SystemExit(
            f"expected {len(ids)} rows, found {len(chosen)}; "
            "case_id is not unique in this split"
        )

    print(f"manifest: {args.manifest} ({len(ids)} IDs)")
    print(f"split:    {args.parquet}")
    print("class counts:", dict(Counter(chosen[args.label])))


if __name__ == "__main__":
    main()