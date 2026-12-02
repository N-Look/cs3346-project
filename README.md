# Detecting Unseen Network Attacks Using Anomaly Detection (CS3346A, Group 31)

Isolation Forest (benign-only) vs. Random Forest baseline on held-out CICIDS2017 attack types,
compared at a validation-calibrated 1% false-positive target.

## Final report and technical artifact

The [final report (PDF)](reports/CS3346A_Group31_Report.pdf) and
[editable Word version](reports/CS3346A_Group31_Report.docx) include the methods,
per-type results, limitations, reproducibility appendix, team contributions and
AI-use statement. The [reproduction record](reports/repro_check.md) describes
the fresh-checkout checks. The runnable technical artifact is this repository
with the published reference results. Obtain the raw inputs through the
[data manifest](data/MANIFEST.md).

## Setup
```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements.txt
.venv/bin/python -m pytest
```
Raw data goes in `data/raw/` (not tracked by Git). See `data/MANIFEST.md` for sources and checksums.

## Run both models

Put the five corrected day CSVs under `data/raw/wtmc2021/`, with the names in
[the data manifest](data/MANIFEST.md). Run from this directory:

```bash
.venv/bin/python run_iforest.py
.venv/bin/python run_random_forest.py
.venv/bin/python compare_forests.py
```

Each model reads the original daily CSVs, selects the 73 features, and cleans
invalid measurements in memory. It preserves source row order and fills
missing values using medians from each fold's benign training rows.
Both runners generate their splits from the input and use seeds 42, 43,
and 44. Random Forest checks the saved split when one is present.
The comparison command checks that feature lists, holdouts,
seeds, and test counts match before generating the table and figure.

For a quick comparison, write both pilot runs to separate folders so the full
run's CSVs stay available:

```bash
.venv/bin/python run_iforest.py --holdout Bot --seed 42 \
  --output-dir results/pilot --split-dir splits/pilot
.venv/bin/python run_random_forest.py --holdout Bot --seed 42 \
  --output-dir results/pilot --split-dir splits/pilot
.venv/bin/python compare_forests.py --results-dir results/pilot
.venv/bin/python verify_reproduction.py --rerun-dir results/pilot --holdout Bot --seed 42
```

For a full reproducibility check, keep the supplied results as the reference.
Run both model commands with `--output-dir results/replication --split-dir splits/replication`,
then run `.venv/bin/python compare_forests.py --results-dir results/replication` and
`.venv/bin/python verify_reproduction.py --rerun-dir results/replication`.
The verifier pairs runs by model, held-out label and seed, and checks the ordered
features and all recorded fields except elapsed time. It requires every expected
run, including the specified subset when checking a pilot.

- `results/iforest_results.csv` has recall, test and validation false-positive
  rates, raw counts, thresholds, candidate settings, and timing per run.
- `results/iforest_summary.csv` gives per-type and unweighted macro results.
- `results/random_forest_results.csv` and `results/random_forest_summary.csv`
  give the baseline's per-run and summary metrics. Each model also writes its
  feature list in column order.
- `results/forest_comparison.csv` pairs the metrics, and
  `results/forest_recall.png` plots held-out recall with the range over seeds.
- `splits/iforest/` contains generated per-type Parquet manifests. Each
  `row_id` indexes the concatenated daily records from Monday to Friday,
  preserving each file's row order. See the
  [Isolation Forest methods](reports/iforest_notes.md) and
  [comparison report](reports/forest_comparison.md).

## Source distribution

To create the submission archive from a committed checkout, run:

```bash
git archive --format=zip --prefix=CS3346A-Group31/ \
  --output=../CS3346A_Group31_Artifact.zip HEAD
```

The archive includes the report, source, tests, data manifest, AI-use statement
and published results. Downloaded data, local environments and generated split
manifests stay outside the archive.

## Layout

- `src/` holds the loader, preprocessing, split builder, model and shared metrics.
- `tests/` covers data loading, split safeguards and evaluation.
- `docs/` holds the implemented protocol, draft team decision sheet, and original work plan.
- `reports/` holds the data audit and experiment write-up.
- `AGENTS.md` and `AI_USE_LOG.md` give AI collaborators the current project context
  and record AI-assisted work.
