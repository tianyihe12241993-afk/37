"""Deterministic scoring reference (v0).

Pipeline for one evaluation window, all at one validator-chosen threshold:

1. ``tau`` = the 1% false-positive-rate threshold on the random-benign stratum
   only (``threshold_at_fpr``). An item is flagged iff ``risk > tau``.
2. Per-family recall on planted items; the primary score is the macro mean
   over the families present. The family label does not have to match in v0.
3. Hard-negative and variant FPR at the same ``tau``; each one above
   ``fpr_cap`` is penalised.
4. Every family below ``recall_floor`` is penalised.
5. ``detection = clip(primary - penalty_hn - penalty_floor, 0, 1)``.
6. ``span`` = mean over planted items of line-level F1 between miner evidence
   and the planted lines (0 when the item is not flagged).
7. ``final = (1 - w_span) * detection + w_span * span``.

``paired_bootstrap`` compares two miners on the same items and decides
whether B dethrones A.

All tunable numbers live in ``ScoringConfig``. They are provisional v0
values, not settled parameters.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import numpy as np

from sn37.protocol import (
    ATTACK_FAMILIES,
    HARD_NEGATIVE_BENIGN,
    PLANTED_MALICIOUS,
    RANDOM_BENIGN,
    STRATA,
    VARIANT_BENIGN,
    Item,
    Span,
    normalize_path,
    resolve_verdicts,
)

__all__ = [
    "ScoringConfig",
    "ScoreResult",
    "BootstrapResult",
    "threshold_at_fpr",
    "line_f1",
    "score",
    "paired_bootstrap",
]

_S_RANDOM = STRATA.index(RANDOM_BENIGN)
_S_HARD = STRATA.index(HARD_NEGATIVE_BENIGN)
_S_VARIANT = STRATA.index(VARIANT_BENIGN)
_S_PLANTED = STRATA.index(PLANTED_MALICIOUS)


@dataclass(frozen=True)
class ScoringConfig:
    """Tunable scoring parameters. All values are provisional (v0).

    alpha         target false-positive rate on the random-benign stratum
    fpr_cap       allowed FPR on the hard-negative and variant strata
    lambda_fpr    penalty weight per unit of FPR above ``fpr_cap``
    recall_floor  per-family recall below which a penalty applies
    lambda_floor  penalty weight for the mean shortfall below the floor
    w_span        weight of the evidence-location (span) score in ``final``
    """

    alpha: float = 0.01
    fpr_cap: float = 0.05
    lambda_fpr: float = 2.0
    recall_floor: float = 0.3
    lambda_floor: float = 1.0
    w_span: float = 0.10


@dataclass(frozen=True)
class ScoreResult:
    tau: float
    recall_by_family: dict[str, float]
    primary: float
    fpr_random: float
    fpr_hard_negative: float | None
    fpr_variant: float | None
    penalty_hn: float
    penalty_floor: float
    detection: float
    span: float
    final: float
    invalid_count: int
    family_accuracy: float | None
    n_by_stratum: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BootstrapResult:
    point_delta: float  # final(B) - final(A) on the full item set
    deltas: np.ndarray  # final(B) - final(A) on each resample
    lower_bound: float  # (1 - level) quantile of deltas (one-sided)
    dethrone: bool  # lower_bound > 0
    level: float
    n_boot: int
    seed: int


# ---------------------------------------------------------------------------
# Threshold


def threshold_at_fpr(random_benign_scores: Iterable[float], alpha: float = 0.01) -> float:
    """Return ``tau`` such that flagging ``score > tau`` flags at most
    ``floor(alpha * n)`` of the given random-benign scores.

    ``k = floor(alpha * n)``; scores are sorted in descending order and
    ``tau = sorted[k]`` (or ``-inf`` when ``k >= n``). Because the comparison
    is strict, items tied at ``tau`` are not flagged, and a scanner that
    outputs a constant flags nothing (unless ``alpha == 1``).
    """
    scores = np.asarray(list(random_benign_scores), dtype=float).ravel()
    n = scores.size
    if n == 0:
        raise ValueError("threshold_at_fpr needs at least one random-benign score")
    if not 0.0 <= alpha <= 1.0:
        raise ValueError("alpha must be in [0, 1]")
    # The tiny epsilon only absorbs float error such as 0.29 * 100 = 28.999...
    k = math.floor(alpha * n + 1e-9)
    if k >= n:
        return -math.inf
    return float(np.sort(scores)[::-1][k])


# ---------------------------------------------------------------------------
# Evidence span F1


def _merge_spans(spans: Iterable[Span]) -> dict[str, list[tuple[int, int]]]:
    by_file: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for s in spans:
        by_file[normalize_path(s.file)].append((s.line_start, s.line_end))
    merged: dict[str, list[tuple[int, int]]] = {}
    for f, ranges in by_file.items():
        ranges.sort()
        out: list[tuple[int, int]] = []
        for a, b in ranges:
            if out and a <= out[-1][1] + 1:
                out[-1] = (out[-1][0], max(out[-1][1], b))
            else:
                out.append((a, b))
        merged[f] = out
    return merged


def _n_lines(merged: Mapping[str, list[tuple[int, int]]]) -> int:
    return sum(b - a + 1 for ranges in merged.values() for a, b in ranges)


def _n_overlap(p: Mapping[str, list[tuple[int, int]]], g: Mapping[str, list[tuple[int, int]]]) -> int:
    total = 0
    for f, pr in p.items():
        gr = g.get(f)
        if not gr:
            continue
        i = j = 0
        while i < len(pr) and j < len(gr):
            lo = max(pr[i][0], gr[j][0])
            hi = min(pr[i][1], gr[j][1])
            if lo <= hi:
                total += hi - lo + 1
            if pr[i][1] < gr[j][1]:
                i += 1
            else:
                j += 1
    return total


def line_f1(predicted: Sequence[Span], gold: Sequence[Span]) -> float:
    """Line-level F1 between the (file, line) sets covered by two span lists.

    Computed with interval arithmetic, so a huge ``line_end`` costs nothing
    but still drives precision towards zero.
    """
    p = _merge_spans(predicted)
    g = _merge_spans(gold)
    n_p = _n_lines(p)
    n_g = _n_lines(g)
    if n_p == 0 or n_g == 0:
        return 0.0
    inter = _n_overlap(p, g)
    return 2.0 * inter / (n_p + n_g)


# ---------------------------------------------------------------------------
# Core scoring on arrays


@dataclass(frozen=True)
class _Prepared:
    risk: np.ndarray  # float, per item
    stratum: np.ndarray  # int index into STRATA
    family: np.ndarray  # int index into ATTACK_FAMILIES, -1 for benign
    f1: np.ndarray  # evidence F1 vs gold (planted only; 0 otherwise)
    family_ok: np.ndarray  # verdict family == planted family (planted only)
    invalid_count: int

    def take(self, idx: np.ndarray) -> "_Prepared":
        return _Prepared(
            self.risk[idx], self.stratum[idx], self.family[idx],
            self.f1[idx], self.family_ok[idx], self.invalid_count,
        )


def _prepare(items: Sequence[Item], verdicts: Mapping[str, Any]) -> _Prepared:
    ids = [it.item_id for it in items]
    if len(set(ids)) != len(ids):
        raise ValueError("item_id values must be unique")
    resolved, invalid = resolve_verdicts(items, verdicts)
    n = len(items)
    risk = np.empty(n, dtype=float)
    stratum = np.empty(n, dtype=np.int64)
    family = np.full(n, -1, dtype=np.int64)
    f1 = np.zeros(n, dtype=float)
    family_ok = np.zeros(n, dtype=bool)
    for i, (item, v) in enumerate(zip(items, resolved)):
        risk[i] = v.risk
        stratum[i] = STRATA.index(item.stratum)
        if item.stratum == PLANTED_MALICIOUS:
            family[i] = ATTACK_FAMILIES.index(item.family)
            f1[i] = line_f1(v.evidence, item.gold_spans)
            family_ok[i] = v.family == item.family
    return _Prepared(risk, stratum, family, f1, family_ok, invalid)


def _rate(flags: np.ndarray) -> float | None:
    return float(flags.mean()) if flags.size else None


def _compute(p: _Prepared, cfg: ScoringConfig) -> ScoreResult:
    is_random = p.stratum == _S_RANDOM
    tau = threshold_at_fpr(p.risk[is_random], cfg.alpha)
    flagged = p.risk > tau

    fpr_random = float(flagged[is_random].mean())
    fpr_hn = _rate(flagged[p.stratum == _S_HARD])
    fpr_var = _rate(flagged[p.stratum == _S_VARIANT])

    planted = p.stratum == _S_PLANTED
    recall: dict[str, float] = {}
    for code in np.unique(p.family[planted]):
        m = planted & (p.family == code)
        recall[ATTACK_FAMILIES[int(code)]] = float(flagged[m].mean())
    primary = float(np.mean(list(recall.values()))) if recall else 0.0

    penalty_hn = cfg.lambda_fpr * sum(
        max(0.0, f - cfg.fpr_cap) for f in (fpr_hn, fpr_var) if f is not None
    )
    penalty_floor = (
        cfg.lambda_floor * float(np.mean([max(0.0, cfg.recall_floor - r) for r in recall.values()]))
        if recall else 0.0
    )
    detection = float(np.clip(primary - penalty_hn - penalty_floor, 0.0, 1.0))

    if planted.any():
        span = float(np.where(flagged[planted], p.f1[planted], 0.0).mean())
    else:
        span = 0.0
    final = (1.0 - cfg.w_span) * detection + cfg.w_span * span

    hit = planted & flagged
    family_accuracy = float(p.family_ok[hit].mean()) if hit.any() else None

    counts = np.bincount(p.stratum, minlength=len(STRATA))
    return ScoreResult(
        tau=tau,
        recall_by_family=recall,
        primary=primary,
        fpr_random=fpr_random,
        fpr_hard_negative=fpr_hn,
        fpr_variant=fpr_var,
        penalty_hn=penalty_hn,
        penalty_floor=penalty_floor,
        detection=detection,
        span=span,
        final=final,
        invalid_count=p.invalid_count,
        family_accuracy=family_accuracy,
        n_by_stratum={s: int(c) for s, c in zip(STRATA, counts)},
    )


# ---------------------------------------------------------------------------
# Public API


def score(
    items: Sequence[Item],
    verdicts: Mapping[str, Any],
    config: ScoringConfig | None = None,
) -> ScoreResult:
    """Score one miner's verdicts (``item_id -> verdict``) on ``items``.

    Verdicts may be raw decoded JSON or ``Verdict`` objects. Missing or
    invalid verdicts are scored as risk 0.0 and counted in ``invalid_count``.
    ``items`` must contain at least one random-benign item.
    """
    return _compute(_prepare(items, verdicts), config or ScoringConfig())


def _strata_groups(items: Sequence[Item]) -> list[np.ndarray]:
    groups: dict[tuple[int, int], list[int]] = defaultdict(list)
    for i, it in enumerate(items):
        fam = ATTACK_FAMILIES.index(it.family) if it.stratum == PLANTED_MALICIOUS else -1
        groups[(STRATA.index(it.stratum), fam)].append(i)
    return [np.asarray(groups[k], dtype=np.int64) for k in sorted(groups)]


def paired_bootstrap(
    items: Sequence[Item],
    verdicts_a: Mapping[str, Any],
    verdicts_b: Mapping[str, Any],
    n_boot: int = 2000,
    seed: int = 0,
    level: float = 0.95,
    config: ScoringConfig | None = None,
) -> BootstrapResult:
    """Paired, stratified bootstrap of ``final(B) - final(A)``.

    Items are resampled with replacement within each stratum, and within
    each family for planted items, so every resample keeps the window's
    composition. Both miners are scored on the same resample, with ``tau``
    re-estimated each time. ``dethrone`` is True iff the one-sided lower
    bound (the ``1 - level`` quantile of the deltas) is strictly positive.
    The result is deterministic for a given ``seed``.
    """
    if n_boot < 1:
        raise ValueError("n_boot must be >= 1")
    if not 0.0 < level < 1.0:
        raise ValueError("level must be in (0, 1)")
    cfg = config or ScoringConfig()
    pa = _prepare(items, verdicts_a)
    pb = _prepare(items, verdicts_b)
    point = _compute(pb, cfg).final - _compute(pa, cfg).final

    groups = _strata_groups(items)
    rng = np.random.default_rng(seed)
    deltas = np.empty(n_boot, dtype=float)
    for b in range(n_boot):
        idx = np.concatenate([g[rng.integers(0, g.size, size=g.size)] for g in groups])
        deltas[b] = _compute(pb.take(idx), cfg).final - _compute(pa.take(idx), cfg).final
    lower = float(np.quantile(deltas, 1.0 - level))
    return BootstrapResult(
        point_delta=float(point),
        deltas=deltas,
        lower_bound=lower,
        dethrone=lower > 0.0,
        level=level,
        n_boot=n_boot,
        seed=seed,
    )
