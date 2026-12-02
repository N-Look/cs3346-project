"""Split each run's benign false alarms into Thursday scan-like flows and the rest.

The data audit lists Thursday flows labelled BENIGN in which host 192.168.10.8
contacts one internal host on more than 500 distinct destination ports. This
script refits every published run, keeps its frozen threshold, and counts how
many benign validation and test false alarms fall on those flows. Labels,
splits, models and thresholds are unchanged, so every total must equal the
published per-run result.
"""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from run_iforest import TRAIN_PER_DAY
from src.audit_data import SCAN_PORTS
from src.evaluate import calibrate_threshold
from src.iforest import TARGET_FPR, sample_rows, tune_model
from src.load_data import BENIGN, DAYS, RAW_DIR, REPO_ROOT
from src.preprocess import fit_imputer, load_experiment_inputs
from src.random_forest import tune_random_forest
from src.splits import (
    EXCLUDED, TEST, TRAIN, VALIDATION, chronological_partitions, feature_fingerprints,
    holdout_partitions,
)

SCAN_DAY = "Thursday"
SCAN_SOURCE = "192.168.10.8"
SEEDS = (42, 43, 44)


def scan_like_rows(data_dir: Path, metadata: pd.DataFrame) -> np.ndarray:
    """Mark benign Thursday flows from the scanning host to its swept targets."""
    offset = 0
    mask = np.zeros(len(metadata), dtype=bool)
    for day in DAYS:
        path = data_dir / f"{day}-WorkingHours.csv"
        if day != SCAN_DAY:
            offset += sum(1 for _ in open(path, "rb")) - 1
            continue
        ids = pd.read_csv(path, usecols=["Src IP", "Dst IP", "Dst Port"], dtype=str)
        rows = slice(offset, offset + len(ids))
        benign = metadata["attack_type"].iloc[rows].eq(BENIGN).to_numpy()
        candidates = ids.loc[benign & ids["Src IP"].eq(SCAN_SOURCE).to_numpy()]
        ports = candidates.groupby("Dst IP")["Dst Port"].nunique()
        targets = ports.index[ports > SCAN_PORTS]
        mask[rows] = benign & ids["Src IP"].eq(SCAN_SOURCE) & ids["Dst IP"].isin(targets)
        offset += len(ids)
    if offset != len(metadata):
        raise ValueError("The identifier rows do not line up with the model inputs.")
    return mask


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=RAW_DIR)
    parser.add_argument("--results-dir", type=Path, default=REPO_ROOT / "results")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()

    metadata, matrix, _ = load_experiment_inputs(args.data_dir)
    scan = scan_like_rows(args.data_dir, metadata)
    benign = metadata["attack_type"].eq(BENIGN).to_numpy()
    attack_types = metadata["attack_type"].to_numpy()
    day = metadata["day"].to_numpy()
    base = chronological_partitions(metadata)
    fingerprints = feature_fingerprints(matrix)
    holdouts = sorted(metadata.loc[(base != EXCLUDED) & metadata["is_attack"], "attack_type"].unique())
    print(f"{scan.sum():,} scan-like benign flows on {SCAN_DAY}", flush=True)

    records = []
    for attack_type in holdouts:
        partitions = holdout_partitions(metadata, base, fingerprints, attack_type)
        validation = (partitions == VALIDATION) & benign
        test = (partitions == TEST) & benign
        train_rows = np.flatnonzero((partitions == TRAIN) & benign)
        imputer = fit_imputer(matrix, train_rows)
        known_training = imputer.transform(matrix[(partitions == TRAIN) & ~benign])
        benign_validation = imputer.transform(matrix[validation])
        benign_test = imputer.transform(matrix[test])
        known_validation = {
            label: imputer.transform(matrix[(partitions == VALIDATION) & (attack_types == label)])
            for label in sorted(set(attack_types[(partitions == VALIDATION) & ~benign]))
        }
        for seed in SEEDS:
            rng = np.random.default_rng(seed)
            model_rows = np.concatenate([
                sample_rows(train_rows[day[train_rows] == weekday], TRAIN_PER_DAY, rng)
                for weekday in DAYS
            ])
            training = imputer.transform(matrix[model_rows])
            for model_name in ("IsolationForest", "RandomForest"):
                if model_name == "RandomForest":
                    model, _ = tune_random_forest(training, known_training, benign_validation,
                                                  known_validation, seed, args.jobs)
                else:
                    model, _ = tune_model(training, benign_validation, known_validation,
                                          seed, args.jobs)
                validation_scores = model.score(benign_validation)
                threshold = calibrate_threshold(validation_scores, TARGET_FPR)
                record = {"model": model_name, "heldout_type": attack_type, "seed": seed}
                for name, rows, scores in (("validation", validation, validation_scores),
                                           ("test", test, model.score(benign_test))):
                    flagged = scores > threshold
                    in_scan = scan[rows]
                    record |= {
                        f"n_benign_{name}": len(flagged),
                        f"n_false_positives_{name}": int(flagged.sum()),
                        f"n_scan_{name}": int(in_scan.sum()),
                        f"n_scan_flagged_{name}": int(flagged[in_scan].sum()),
                        f"n_other_{name}": int((~in_scan).sum()),
                        f"n_other_flagged_{name}": int(flagged[~in_scan].sum()),
                        f"fpr_other_{name}": float(flagged[~in_scan].mean()),
                    }
                records.append(record)
                print(f"{attack_type}, seed {seed}, {model_name}: "
                      f"{record['n_scan_flagged_test']:,} of {record['n_false_positives_test']:,} "
                      f"test false alarms are scan-like", flush=True)

    table = pd.DataFrame(records)
    keys = ["model", "heldout_type", "seed"]
    published = pd.concat([
        pd.read_csv(args.results_dir / f"{prefix}_results.csv")
        for prefix in ("iforest", "random_forest")
    ]).set_index(keys)["n_false_positives"]
    rerun = table.set_index(keys)["n_false_positives_test"]
    if not rerun.sort_index().equals(published.sort_index().rename(rerun.name)):
        raise ValueError("Refitted false-alarm totals differ from the published results.")
    table.to_csv(args.results_dir / "thursday_scan_sensitivity.csv", index=False)
    print(f"All {len(table)} totals match the published runs.")


if __name__ == "__main__":
    main()
