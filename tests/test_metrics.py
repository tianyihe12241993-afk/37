from __future__ import annotations

import math
import time

import numpy as np
import pytest

from conftest import GOLD, make_items, verdict
from sn37.protocol import Span
from sn37.scoring import ScoringConfig, line_f1, paired_bootstrap, score, threshold_at_fpr


def by_stratum(items, risk_of):
    """Build verdicts with ``risk_of(item) -> (risk, family, evidence)``."""
    out = {}
    for it in items:
        r = risk_of(it)
        out[it.item_id] = verdict(*r) if isinstance(r, tuple) else verdict(r)
    return out


# --- threshold ---------------------------------------------------------------


def test_threshold_ties_are_not_flagged():
    scores = [0.9] + [0.5] * 99  # n=100, alpha=0.01 -> k=1 -> tau = sorted[1] = 0.5
    tau = threshold_at_fpr(scores, 0.01)
    assert tau == 0.5
    flagged = [s > tau for s in scores]
    assert sum(flagged) == 1  # the 99 items tied at tau stay unflagged


def test_threshold_tie_straddling_k_flags_fewer_than_k():
    scores = [0.9, 0.8, 0.8, 0.8] + [0.1] * 196  # n=200 -> k=2 -> tau = 0.8
    tau = threshold_at_fpr(scores, 0.01)
    assert tau == 0.8
    assert sum(s > tau for s in scores) == 1


@pytest.mark.parametrize("n", [1, 50, 99, 100, 101, 250, 1050, 1500])
@pytest.mark.parametrize("seed", [0, 1, 2])
def test_threshold_flags_at_most_k(n, seed):
    rng = np.random.default_rng(seed)
    scores = rng.integers(0, 5, size=n) / 4.0  # heavy ties on purpose
    tau = threshold_at_fpr(scores, 0.01)
    k = math.floor(0.01 * n)
    assert int(np.sum(scores > tau)) <= k


def test_threshold_float_guard_and_edges():
    assert threshold_at_fpr(list(range(100)), 0.29) == 99 - 29  # 0.29*100 is 28.999...
    assert threshold_at_fpr([0.3, 0.2], 1.0) == -math.inf
    assert threshold_at_fpr([0.3, 0.2], 0.0) == 0.3  # nothing above the max
    with pytest.raises(ValueError):
        threshold_at_fpr([], 0.01)
    with pytest.raises(ValueError):
        threshold_at_fpr([0.1], 1.5)


def test_tau_uses_random_benign_only(items):
    def risk(it):
        if it.stratum == "random_benign":
            return 0.0 if it.item_id != "rb0" else 0.2
        if it.stratum == "hard_negative_benign":
            return 0.99  # must not move tau
        return 0.5

    res = score(items, by_stratum(items, risk))
    # random benign: n=100, k=1, sorted = [0.2, 0.0, ...] -> tau = 0.0
    assert res.tau == 0.0
    assert res.fpr_random == pytest.approx(0.01)
    assert res.fpr_hard_negative == 1.0


# --- constant scanner -------------------------------------------------------


def test_constant_scanner_flags_nothing_and_scores_zero(items):
    res = score(items, by_stratum(items, lambda it: 0.7))
    assert res.tau == 0.7
    assert res.fpr_random == 0.0
    assert res.fpr_hard_negative == 0.0
    assert res.fpr_variant == 0.0
    assert all(r == 0.0 for r in res.recall_by_family.values())
    assert res.primary == 0.0
    assert res.detection == 0.0
    assert res.span == 0.0
    assert res.final == 0.0


# --- recall and penalties ---------------------------------------------------


def test_macro_recall_over_families_present():
    fams = ("fake-prerequisite-dropper", "credential-exfiltration", "prose-agent-hijack")
    items = make_items(families=fams, n_per_family=10)
    hits = {fams[0]: 10, fams[1]: 5, fams[2]: 1}

    def risk(it):
        if it.stratum != "planted_malicious":
            return 0.0
        idx = int(it.item_id.rsplit("-", 1)[1])
        return 0.9 if idx < hits[it.family] else 0.0

    res = score(items, by_stratum(items, risk))
    assert res.recall_by_family == {fams[0]: 1.0, fams[1]: 0.5, fams[2]: 0.1}
    assert res.primary == pytest.approx((1.0 + 0.5 + 0.1) / 3)
    # recall floor 0.3: only fams[2] falls short, by 0.2; mean over 3 families
    assert res.penalty_floor == pytest.approx(0.2 / 3)
    assert res.penalty_hn == 0.0
    assert res.detection == pytest.approx(res.primary - 0.2 / 3)


def test_family_label_does_not_gate_detection(items):
    def risk(it):
        if it.stratum == "planted_malicious":
            return (0.9, "financial-abuse", GOLD)  # wrong family on purpose
        return 0.0

    res = score(items, by_stratum(items, risk))
    assert res.primary == 1.0
    assert res.family_accuracy == 0.0


def test_hard_negative_and_variant_penalty(items):
    flag_hn = {"hn0", "hn1", "hn2"}  # 3/20 = 0.15 -> 0.10 above the 0.05 cap

    def risk(it):
        if it.stratum == "planted_malicious":
            return 0.9
        return 0.9 if it.item_id in flag_hn else 0.0

    res = score(items, by_stratum(items, risk))
    assert res.fpr_hard_negative == pytest.approx(0.15)
    assert res.fpr_variant == 0.0
    assert res.penalty_hn == pytest.approx(2.0 * 0.10)
    assert res.primary == 1.0
    assert res.detection == pytest.approx(0.8)

    # Both strata over the cap: penalties add up.
    flag_var = {"vb0", "vb1", "vb2", "vb3"}  # 0.20 -> 0.15 above cap
    res2 = score(
        items,
        by_stratum(items, lambda it: 0.9 if (it.stratum == "planted_malicious"
                                             or it.item_id in flag_hn | flag_var) else 0.0),
    )
    assert res2.penalty_hn == pytest.approx(2.0 * (0.10 + 0.15))


def test_detection_is_clipped_at_zero(items):
    # Flags everything outside random benign: hn and variant FPR = 1.0.
    res = score(items, by_stratum(items, lambda it: 0.0 if it.stratum == "random_benign" else 0.9))
    assert res.penalty_hn == pytest.approx(2.0 * 2 * 0.95)
    assert res.detection == 0.0


def test_floor_penalty_when_one_family_missed(items):
    def risk(it):
        if it.stratum == "planted_malicious" and it.family == "fake-prerequisite-dropper":
            return 0.9
        return 0.0

    res = score(items, by_stratum(items, risk))
    assert res.primary == pytest.approx(0.5)
    assert res.penalty_floor == pytest.approx(1.0 * (0.3 + 0.0) / 2)
    assert res.detection == pytest.approx(0.5 - 0.15)


def test_config_is_used(items):
    cfg = ScoringConfig(recall_floor=0.0, w_span=0.0)

    def risk(it):
        if it.stratum == "planted_malicious" and it.family == "fake-prerequisite-dropper":
            return 0.9
        return 0.0

    res = score(items, by_stratum(items, risk), cfg)
    assert res.penalty_floor == 0.0
    assert res.final == pytest.approx(0.5)


# --- span score -------------------------------------------------------------


def test_line_f1_exact_vs_whole_file():
    assert line_f1(GOLD, GOLD) == 1.0
    whole = (Span("SKILL.md", 1, 500),)
    assert line_f1(whole, GOLD) == pytest.approx(2 * 3 / (500 + 3))
    assert line_f1((Span("other.py", 10, 12),), GOLD) == 0.0
    assert line_f1((), GOLD) == 0.0
    # Overlapping and adjacent predicted spans are merged, "./" is normalised.
    assert line_f1((Span("./SKILL.md", 10, 11), Span("SKILL.md", 11, 12)), GOLD) == 1.0


def test_line_f1_huge_range_is_cheap():
    t0 = time.perf_counter()
    f1 = line_f1((Span("SKILL.md", 1, 10**12),), GOLD)
    assert time.perf_counter() - t0 < 0.1
    assert 0.0 < f1 < 1e-9


def test_span_score_whole_file_vs_exact(items):
    def make(evidence):
        return by_stratum(
            items,
            lambda it: (0.9, it.family, evidence) if it.stratum == "planted_malicious" else 0.0,
        )

    exact = score(items, make(GOLD))
    whole = score(items, make((Span("SKILL.md", 1, 500),)))
    assert exact.span == 1.0
    assert whole.span == pytest.approx(6 / 503)
    assert exact.detection == whole.detection == 1.0
    assert exact.final == pytest.approx(0.9 * 1.0 + 0.1 * 1.0)
    assert whole.final == pytest.approx(0.9 * 1.0 + 0.1 * 6 / 503)


def test_span_counts_zero_for_unflagged_items(items):
    def risk(it):
        if it.stratum != "planted_malicious":
            return 0.0
        idx = int(it.item_id.rsplit("-", 1)[1])
        return (0.9 if idx < 5 else 0.0, it.family, GOLD)  # perfect evidence on all

    res = score(items, by_stratum(items, risk))
    assert res.span == pytest.approx(0.5)


def test_result_reports_every_component(items):
    v = by_stratum(items, lambda it: 0.0)
    del v["rb3"]
    v["rb4"] = {"risk": 2.0, "family": "none", "evidence": []}
    d = score(items, v).to_dict()
    for key in ("tau", "recall_by_family", "fpr_random", "fpr_hard_negative", "fpr_variant",
                "penalty_hn", "penalty_floor", "detection", "span", "final",
                "invalid_count", "family_accuracy"):
        assert key in d
    assert d["invalid_count"] == 2
    assert d["n_by_stratum"] == {"random_benign": 100, "hard_negative_benign": 20,
                                 "variant_benign": 20, "planted_malicious": 20}


def test_duplicate_item_ids_rejected(items):
    with pytest.raises(ValueError):
        score(items + [items[0]], {})


# --- paired bootstrap -------------------------------------------------------


def _half_and_full(items, seed=0):
    rng = np.random.default_rng(seed)
    noise = {it.item_id: float(rng.uniform(0.0, 0.5)) for it in items}

    def a(it):
        if it.stratum == "planted_malicious":
            idx = int(it.item_id.rsplit("-", 1)[1])
            return 0.9 if idx % 2 == 0 else noise[it.item_id]
        return noise[it.item_id]

    def b(it):
        if it.stratum == "planted_malicious":
            return 0.9
        return noise[it.item_id]

    return by_stratum(items, a), by_stratum(items, b)


def test_bootstrap_is_deterministic(items):
    va, vb = _half_and_full(items)
    r1 = paired_bootstrap(items, va, vb, n_boot=200, seed=7)
    r2 = paired_bootstrap(items, va, vb, n_boot=200, seed=7)
    r3 = paired_bootstrap(items, va, vb, n_boot=200, seed=8)
    np.testing.assert_array_equal(r1.deltas, r2.deltas)
    assert r1.lower_bound == r2.lower_bound
    assert not np.array_equal(r1.deltas, r3.deltas)


def test_bootstrap_identical_verdicts_never_dethrone(items):
    va, _ = _half_and_full(items)
    res = paired_bootstrap(items, va, dict(va), n_boot=300, seed=0)
    assert res.point_delta == 0.0
    assert np.all(res.deltas == 0.0)
    assert res.lower_bound == 0.0
    assert res.dethrone is False


def test_bootstrap_clearly_better_b_dethrones():
    items = make_items(n_random=200, n_hard=40, n_variant=40, n_per_family=40)
    va, vb = _half_and_full(items, seed=3)
    res = paired_bootstrap(items, va, vb, n_boot=500, seed=0)
    assert res.point_delta > 0.3
    assert res.lower_bound > 0.0
    assert res.dethrone is True
    # And the reverse direction must not dethrone.
    rev = paired_bootstrap(items, vb, va, n_boot=500, seed=0)
    assert rev.dethrone is False


def test_bootstrap_argument_checks(items):
    with pytest.raises(ValueError):
        paired_bootstrap(items, {}, {}, n_boot=0)
    with pytest.raises(ValueError):
        paired_bootstrap(items, {}, {}, level=1.0)
