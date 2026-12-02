"""Compare a fresh experiment with the published reference runs."""

import argparse
import json
from pathlib import Path

import pandas as pd

from src.load_data import REPO_ROOT


def verify(reference_dir, rerun_dir, holdout=None, seed=None):
    keys = ["model", "heldout_type", "seed"]
    for prefix in ("iforest", "random_forest"):
        feature_file = f"{prefix}_features.json"
        expected = json.loads((reference_dir / feature_file).read_text())
        actual = json.loads((rerun_dir / feature_file).read_text())
        if actual != expected:
            raise ValueError(f"{prefix}: ordered feature lists differ")

        result_file = f"{prefix}_results.csv"
        reference = pd.read_csv(reference_dir / result_file)
        if holdout is not None:
            reference = reference.loc[reference.heldout_type == holdout]
        if seed is not None:
            reference = reference.loc[reference.seed == seed]
        if reference.empty:
            raise ValueError(f"{prefix}: no reference rows for the selected run")

        rerun = pd.read_csv(rerun_dir / result_file)
        reference = reference.set_index(keys).sort_index()
        rerun = rerun.set_index(keys).sort_index()
        if not reference.index.is_unique or not rerun.index.is_unique:
            raise ValueError(f"{prefix}: duplicate model, holdout and seed combination")
        # Run time depends on the host. All settings, outcomes and counts matter.
        pd.testing.assert_frame_equal(
            reference.drop(columns="runtime_seconds"),
            rerun.drop(columns="runtime_seconds"),
            check_dtype=False, check_like=True, rtol=0, atol=1e-12,
            obj=result_file,
        )
        print(f"{prefix}: {len(reference)} matching runs and {len(expected)} ordered features")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-dir", type=Path, default=REPO_ROOT / "results")
    parser.add_argument("--rerun-dir", type=Path, required=True)
    parser.add_argument("--holdout", help="Select a reference holdout for a pilot comparison.")
    parser.add_argument("--seed", type=int, help="Select a reference seed for a pilot comparison.")
    args = parser.parse_args()
    verify(args.reference_dir, args.rerun_dir, args.holdout, args.seed)
