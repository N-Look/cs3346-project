# Detecting Unseen Network Attacks Using Anomaly Detection (CS3346A, Group 31)

Can a model trained only on normal network traffic detect an attack type it has never seen? We tested two models on corrected CICIDS2017 network flows. Across 13 held-out attack types and three seeds, Random Forest detected **49.53%** of attack flows on average across types. Isolation Forest detected **26.77%**. Isolation Forest stayed below the 1% test false-alarm cap in all 39 runs. Random Forest exceeded it in all 39.

## Review the results on GitHub

Start with the [final report (PDF)](reports/CS3346A_Group31_Report.pdf). The [recall figure](results/forest_recall.png) shows which attack types each model detected, and the [comparison table](results/forest_comparison.csv) gives the values behind it. The report is written in the IEEE conference LaTeX class, and its [source](reports/CS3346A_Group31_Report.tex) can be edited locally or uploaded to Overleaf together with the recall figure. All of these files can be reviewed without installing Python.

## Final submission

One member submits the IEEE conference paper as a PDF, the five-minute group video, and the reproducible code. For a five-member group, the project page requires at least five pages of report content plus one or two pages of references.

| Deliverable | Where to find it |
|---|---|
| Paper | [IEEE conference PDF](reports/CS3346A_Group31_Report.pdf) and its [LaTeX source](reports/CS3346A_Group31_Report.tex) |
| Video | [Download the silent rehearsal MP4](presentation/CS3346A_Group31_Rehearsal.mp4) and [timed speaker notes](presentation/speaker_notes.md). The group records its narration and exports the final video with sound. The code and results demonstration begins at 3:00. |
| Code | This repository contains the runners, tests and reference outputs. See [Run it yourself](#run-it-yourself) to reproduce the results and [Source distribution](#source-distribution) to build the ZIP. |

The course outline lists **December 7, 2026 at 11:55 p.m. Eastern** as the stated deadline and **December 9 at 11:55 p.m. Eastern** as the firm cutoff after the automatic 48-hour no-penalty period. The project page gives December 9 at 23:55 for the report and video.

Each member must contribute to every milestone, attend at least half the weekly team meetings, and earn at least 40% on the team peer evaluation. The project page cites edit, commit and issue history on GitLab as evidence. This review copy is hosted on GitHub. Members should retain their actual participation records and verify the accepted repository location for submission.

## How the experiment works

1. **Read and clean the flows.** Each runner reads five daily CSVs. It removes identifiers such as IP addresses, keeps the same 73 numeric features for both models, and fills missing values using medians learned from benign training flows.
2. **Hold out one attack type.** For example, in the Bot experiment, all eligible Bot flows are reserved for testing. Isolation Forest learns from benign training traffic. Random Forest also learns from the other known attack types.
3. **Set the alarm threshold.** The runners select model settings using validation data and choose a threshold that flags at most 1% of benign validation flows. They freeze that threshold before testing.
4. **Count detections and false alarms.** Both models score the same held-out attack flows and the same 330,516 benign test flows. Recall measures the fraction of held-out attacks detected. The test false-positive rate measures the fraction of benign test flows flagged. It can exceed the validation target.

## Run it yourself

### 1. Get the code and Python environment

These commands use a macOS or Linux shell with Git and [uv](https://docs.astral.sh/uv/getting-started/installation/) installed. For a fresh checkout, clone the review branch. If you already have a copy, open a terminal in the directory containing `run_iforest.py` and start at `uv venv`.

```bash
git clone --branch nicholas/final-report https://github.com/N-Look/cs3346-project.git
cd cs3346-project
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements.txt
source .venv/bin/activate
```

In a later terminal session, enter the repository and run `source .venv/bin/activate` again.

### 2. Download the dataset once

The model scripts read local files. On a fresh checkout, run the following commands from the repository root to download the corrected dataset and extract its five weekday CSVs. If you already have `Monday-WorkingHours.csv` through `Friday-WorkingHours.csv` in `data/raw/wtmc2021/`, skip to the pilot.

```bash
mkdir -p data/raw/wtmc2021
curl --fail --location --output data/raw/dataset.zip \
  https://intrusion-detection.distrinet-research.be/WTMC2021/Dataset/dataset.zip
unzip -n data/raw/dataset.zip -d data/raw/wtmc2021
```

The archive is about 334 MB and the extracted CSVs total about 1.15 GB. The runners clean the CSVs in memory and build their own splits. File sizes and SHA-256 checksums are in the [data manifest](data/MANIFEST.md).

### 3. Run a single experiment

This pilot holds out Bot, uses seed 42, and writes its outputs to `results/pilot/`.

```bash
python run_iforest.py --holdout Bot --seed 42 --output-dir results/pilot --split-dir splits/pilot
python run_random_forest.py --holdout Bot --seed 42 --output-dir results/pilot --split-dir splits/pilot
python compare_forests.py --results-dir results/pilot
python verify_reproduction.py --rerun-dir results/pilot --holdout Bot --seed 42
```

The verifier should report one matching run and 73 ordered features for each model. Of the 738 Bot flows, Isolation Forest detected 21 and Random Forest detected 0. On the same benign test traffic, they raised 2,841 and 11,949 false alarms, respectively. Open `results/pilot/forest_recall.png` for the plot or `results/pilot/forest_comparison.csv` for the numbers.

### 4. Reproduce the full report

Leave out the pilot’s holdout and seed options to evaluate all 13 attack types at seeds 42, 43 and 44. These commands write to a separate directory and compare your results with the committed reference.

```bash
python run_iforest.py --output-dir results/replication --split-dir splits/replication
python run_random_forest.py --output-dir results/replication --split-dir splits/replication
python compare_forests.py --results-dir results/replication
python verify_reproduction.py --rerun-dir results/replication
```

Expect **39 matching runs per model**. The per-run CSVs include the thresholds, settings, detection counts and false-alarm counts. For the split rules and verification details, see the [evaluation protocol](docs/evaluation_protocol.md) and [fresh-checkout reproduction record](reports/repro_check.md).

### Check the Thursday scan-like flows

Most Random Forest false alarms fall on 71,154 Thursday flows that are labelled benign but look like a port scan from host 192.168.10.8. This command refits all 78 runs, keeps each frozen threshold, and writes the counts inside and outside that group to `results/thursday_scan_sensitivity.csv`. It stops with an error if any false-alarm total differs from the published runs.

```bash
python scan_sensitivity.py
```

### Rebuild the report PDF

The report compiles with [Tectonic](https://tectonic-typesetting.github.io/), which downloads the IEEE class and fonts on first use.

```bash
tectonic --outdir reports reports/CS3346A_Group31_Report.tex
```

### Run the tests

```bash
python -m pytest -q
```

Six tests compare the raw inputs with converted Parquet files. To exercise all 66 tests on a fresh checkout, run `python -m src.load_data` after extracting the CSVs, then rerun pytest.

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
