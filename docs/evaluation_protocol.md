# Evaluation protocol

**Protocol used for the reported experiments.** The team decision sheet records proposed alternatives and has no recorded sign-off. The choices below describe the runs saved in `results/`. The split and metric implementations are in `src/splits.py` and `src/evaluate.py`.

## 1. Question and design

Can an Isolation Forest (IF) trained only on benign traffic detect attack types it has never seen better than a supervised Random Forest (RF) trained on benign traffic plus the known attack types? Data: the corrected CICIDS2017 flow dataset (Engelen, Rimmer & Joosen, WTMC 2021).

We use **leave-one-attack-type-out**. For each attack type *h* in the set of evaluated types *H*:

1. Reserve all eligible flows of *h* for test. Exclude all Attempted flows and DoS Hulk from every partition.
2. Train both models, calibrate each threshold on benign validation traffic, and freeze the thresholds.
3. Score the test set once. Report detection on *h* and the false-positive rate (FPR) on benign test traffic.

Repeat for seeds 42, 43 and 44.

## 2. Partitions

- Split eligible flows in chronological order within each day and label, approximately 60% train, 20% validation, and 20% test. Keep tied timestamps in the same day and label together. Move every eligible row of the held-out type to test.
- Compare fingerprints of the 73 cleaned float32 inputs before imputation. Keep test rows and remove matching validation and training rows. Retain eligible validation rows and remove matching training rows. Keep repeated observations within each partition. This preserves the test distribution and makes training eligibility depend on the reserved feature vectors.
- Both models score the same held-out attack rows and benign test rows. Only the reserved attack type counts toward test recall. The test data are used for split construction and final scoring. All learned medians come from eligible benign training rows. Hyperparameter ranking and threshold calibration use validation rows.
- Hold out individual types, including rare ones, and retain the supplied benign labels. Related types can remain known, and the within-day design allows different labels to overlap in clock time.

## 3. What each model trains on

| Model | Training data | Score (higher = more attack-like) |
|---|---|---|
| Isolation Forest | Benign train rows only | `-model.score_samples(X)` |
| Random Forest | Benign train + known attack types (all types except *h*), binary label | `model.predict_proba(X)[:, 1]` |

The scikit-learn `predict()` and `contamination` settings are **not** used to make decisions. Both models use the threshold rule below.

## 4. Threshold rule (both models)

1. Score the benign validation rows. Set τ to the (1 − target_fpr) quantile of those scores, with target_fpr = 0.01.
2. Flag a flow as an attack iff **score > τ** (strictly greater).
3. Check that the validation FPR is ≤ target_fpr, then **freeze τ**.

Implementation (`calibrate_threshold`): with *n* benign validation scores, at most *k* = ⌊target_fpr · *n*⌋ false positives are allowed, and τ is the (*n* − *k*)-th smallest score. Ties at τ can only lower the achieved FPR. We use this conservative quantile instead of `np.quantile`'s default linear interpolation, which can exceed the target (for example, 2/150 = 1.33%). With fewer than 1/target_fpr = 100 benign validation rows, *k* = 0, so the code warns.

## 5. Model selection

Each model has three candidate settings. Rank them only against **known (non-held-out) attack types present in validation**, together with benign validation rows. Both models use the same tuning samples, capped at 20,000 benign flows and 2,000 per known attack type. Ties go to the first candidate. Recalibrate the selected model on all eligible benign validation flows. Candidates are compared by their unweighted mean detection rate on the known validation attacks at the calibrated 1% threshold. Tuning is redone inside each fold, because the set of "known" types changes with *h*.

## 6. Metrics

For held-out type *h*, model *m*, seed *s*, and frozen threshold τ:

- Detection rate: DR(*h*) = #{*x* ∈ A_h,test : score(*x*) > τ} / |A_h,test|
- False-positive rate: FPR(*h*) = #{*x* ∈ B_test : score(*x*) > τ} / |B_test|
- Macro detection per seed: Macro(*m*, *s*) = (1/|*H*|) Σ_h DR(*h*). This is unweighted, so every type counts equally regardless of size.
- Difference (percentage points): Δ = 100 · (mean_s Macro(IF, *s*) − mean_s Macro(RF, *s*))

**Success criterion:** Δ > 0 **and** every individual run of both models (every *h* and seed) has test FPR ≤ 1%.

## 7. Reporting

- Report percentages **and** raw counts (detected / total, false positives / benign total).
- Include a per-type table: mean DR with min–max across the 3 seeds, for IF and RF, plus Δ per type. Then a macro row (mean, and min–max of the per-seed macro).
- **Flag rare types as "uncertain"** when their test count is below 50. Keep them in the tables and in the macro average; don't drop them.
- **Always report the actual test FPR**, even when it is above 1%. If any run exceeds 1%, we **do not claim success**, and we say so plainly.
- Report Δ alongside the seed min–max. If the ranges overlap, describe the result as inconclusive rather than a win.

## 8. Reproducing these choices

Both models use the same ordered features, benign training subsamples, and chronological partitions. Seeds 42, 43, and 44 vary model fitting and the capped training and tuning samples. Per-run outputs include the candidate scores and chosen settings. See the [model comparison](../reports/forest_comparison.md), [Isolation Forest methods](../reports/iforest_notes.md), and [team decision sheet](team_decisions.md).
