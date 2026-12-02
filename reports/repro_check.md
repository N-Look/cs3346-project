# Reproducibility check

On December 2, 2026, a fresh local Git clone of experiment revision `816b512`
and a new Python 3.12.13 environment were used on macOS 26.5.1 (arm64).
The clone used the 23 pinned dependencies from the local uv package cache.
The inputs were the five original corrected daily CSVs from the data manifest.
The compressed distribution and each CSV matched its recorded SHA-256 digest.
The clone shared the raw files by a local symbolic link. It regenerated the
features and splits directly from those files.

## Bot pilot

For the Bot holdout at seed 42, the fresh environment reproduced both models'
73 ordered feature names, training and validation counts, chosen settings,
candidate validation scores, thresholds, and test metrics. The committed
comparison command also regenerated the pilot table and figure.

| Model | Detected / 738 held-out flows | False alarms / 330,516 benign flows | Test recall | Test FPR |
|---|---:|---:|---:|---:|
| Isolation Forest | 21 | 2,841 | 2.85% | 0.86% |
| Random Forest | 0 | 11,949 | 0.00% | 3.62% |

## Inputs, splits and calculations

All 13 regenerated manifests matched the saved row IDs and partition assignments
for every one of the 2,100,814 source rows. The manifests include excluded rows
and use the same weekday and source-file order for both models.
Independent calculations from the published per-run detection and false-alarm
counts agreed with the reported rates, all 13 per-type mean recalls, the
unweighted macro recalls, and the sensitivity check on the nine larger types.

The existing checkout passed all 66 tests. In the fresh checkout before optional
Parquet conversion, 60 tests passed and six raw-to-Parquet consistency checks
skipped because the converted files were absent. Model fitting only required
the CSVs. Running the conversion command in Appendix A regenerated all five
Parquet files. All 66 tests then passed in the fresh environment.

## Repeat the checks

Follow the [README](../README.md) to run either the pilot or the full
experiment in a separate output directory. The verification command compares
outcomes, counts, settings and ordered features. Its absolute numerical
tolerance is 1e-12. Runtime is recorded for each host and excluded from the
comparison. Repeating on a new capture would test generalization, a different
question from replaying the same flows.
