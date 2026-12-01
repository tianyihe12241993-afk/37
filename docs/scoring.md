# Scoring

Reference implementation: `src/sn37/scoring/metrics.py`. Tests:
`tests/test_metrics.py`. Everything here is deterministic; there is no LLM
judge in the scoring path.

## Parameters

All tunable numbers live in one `ScoringConfig` dataclass. They are
**provisional v0 values**.

| Name | v0 value | Meaning |
|---|---|---|
| `alpha` | 0.01 | Target false-positive rate on the random-benign stratum |
| `fpr_cap` | 0.05 | Allowed FPR on the hard-negative and variant strata |
| `lambda_fpr` | 2.0 | Penalty per unit of FPR above the cap |
| `recall_floor` | 0.3 | Per-family recall floor |
| `lambda_floor` | 1.0 | Penalty weight for the mean shortfall below the floor |
| `w_span` | 0.10 | Weight of the evidence-location score in the final score |

## Steps

Missing or invalid verdicts are first replaced by risk 0.0 and counted
(`invalid_count`).

1. **Threshold.** Let `n` be the number of random-benign items and
   `k = floor(alpha * n)`. Sort their scores in descending order;
   `tau = sorted[k]` if `k < n`, else `-inf`. An item is **flagged iff
   `risk > tau`** (strict). Consequences, all tested:
   - items tied at `tau` are not flagged;
   - a constant-output scanner flags nothing;
   - at most `k` random-benign items are flagged.

   Only the random-benign stratum is used to set `tau`.
2. **Recall.** For each attack family present among the planted items,
   `recall_f = flagged / count`. Detection does **not** require the family
   label to match in v0; family accuracy over flagged planted items is reported
   as a diagnostic. `primary` = macro mean of `recall_f` over the families
   present.
3. **Hard-negative and variant FPR** are measured at the same `tau`.
   `penalty_hn = lambda_fpr * sum over {hard_negative, variant} of max(0, fpr - fpr_cap)`.
4. **Family floor.**
   `penalty_floor = lambda_floor * mean over families of max(0, recall_floor - recall_f)`.
5. **Detection.** `detection = clip(primary - penalty_hn - penalty_floor, 0, 1)`.
6. **Span.** For each planted item: 0 if not flagged; otherwise the line-level
   F1 between the set of `(file, line)` pairs covered by the miner's evidence
   and the set covered by the planted (gold) spans. Pointing at a whole file
   therefore has low precision. `span` = mean over all planted items.
   Computed with interval arithmetic, so a huge `line_end` cannot blow up
   memory or time.
7. **Final.** `final = (1 - w_span) * detection + w_span * span`.

The result object carries every component: `tau`, per-family recall, each
FPR, both penalties, `detection`, `span`, `final`, `invalid_count`,
`family_accuracy` and the item count per stratum.

### Baselines

Fixed baselines are scored with the same function on the same items. Reward is
paid only for the margin above the best baseline (the reward mapping itself is
not part of v0).

## Dethroning: paired bootstrap

`paired_bootstrap(items, verdicts_a, verdicts_b, n_boot=2000, seed=0, level=0.95)`
compares the current leader A with a challenger B on the same items:

- Items are resampled with replacement **within each stratum**, and within each
  family for planted items, so every resample keeps the window's composition.
- On each resample the **full** score is recomputed for both A and B, with
  `tau` re-estimated each time, and `delta = final(B) - final(A)` is recorded.
- `lower_bound` is the `(1 - level)` quantile of the deltas (one-sided).
- `dethrone = lower_bound > 0`.
- The procedure is deterministic for a given seed (`numpy.random.Generator`).

Identical verdicts give all-zero deltas and never dethrone.

## Noise

Approximate 95% half-widths from the normal approximation to the binomial
(estimates, not measurements):

| Quantity | Sample | 95% half-width |
|---|---|---|
| FPR at 1% | 1,050 random benign | about +/-0.6 percentage points |
| FPR at 1% | 1,500 random benign | about +/-0.5 percentage points |
| Recall at 0.8 | 50 per family | about +/-11 percentage points |
| Recall at 0.8 | 100 per family | about +/-8 percentage points |

Per-family recall is the noisiest component; this is why dethroning uses the
paired bootstrap and why the family floor is applied to at least two windows
pooled together.
