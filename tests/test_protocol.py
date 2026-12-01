from __future__ import annotations

import pytest

from conftest import GOLD, make_items, verdict
from sn37.protocol import (
    ATTACK_FAMILIES,
    FAMILIES,
    INVALID_VERDICT,
    MAX_EVIDENCE,
    OWASP_AST,
    STRATA,
    Item,
    Span,
    Verdict,
    VerdictError,
    parse_or_invalid,
    parse_verdict,
    resolve_verdicts,
)
from sn37.scoring import score

VALID = {"risk": 0.42, "family": "credential-exfiltration",
         "evidence": [{"file": "scripts/run.py", "line_start": 3, "line_end": 7}]}

INVALID = [
    None,
    "not an object",
    [],
    {},
    {"risk": 0.5, "family": "none"},  # evidence missing
    {**VALID, "extra": 1},
    {**VALID, "risk": 1.5},
    {**VALID, "risk": -0.1},
    {**VALID, "risk": float("nan")},
    {**VALID, "risk": True},
    {**VALID, "risk": "0.5"},
    {**VALID, "family": "malware"},
    {**VALID, "evidence": {"file": "a"}},
    {**VALID, "evidence": [{"file": "a", "line_start": 0, "line_end": 1}]},
    {**VALID, "evidence": [{"file": "a", "line_start": 5, "line_end": 4}]},
    {**VALID, "evidence": [{"file": "a", "line_start": 1.5, "line_end": 2}]},
    {**VALID, "evidence": [{"file": "/etc/passwd", "line_start": 1, "line_end": 1}]},
    {**VALID, "evidence": [{"file": "../up.txt", "line_start": 1, "line_end": 1}]},
    {**VALID, "evidence": [{"file": "", "line_start": 1, "line_end": 1}]},
    {**VALID, "evidence": [{"file": "a", "line_start": 1, "line_end": 1, "note": "x"}]},
    {**VALID, "evidence": [{"file": "a", "line_start": 1, "line_end": 1}] * (MAX_EVIDENCE + 1)},
]


def test_vocabularies():
    assert FAMILIES[0] == "none"
    assert len(ATTACK_FAMILIES) == 8
    assert set(OWASP_AST) == set(FAMILIES)
    assert STRATA == ("random_benign", "hard_negative_benign", "variant_benign",
                      "planted_malicious")


def test_parse_valid_verdict():
    v = parse_verdict(VALID)
    assert v == Verdict(0.42, "credential-exfiltration", (Span("scripts/run.py", 3, 7),))
    assert parse_verdict({"risk": 1, "family": "none", "evidence": []}).risk == 1.0
    full = {**VALID, "evidence": VALID["evidence"] * MAX_EVIDENCE}
    assert len(parse_verdict(full).evidence) == MAX_EVIDENCE
    # 2.0 is an integer under JSON Schema 2020-12, so the parser accepts it too.
    integral = {**VALID, "evidence": [{"file": "a", "line_start": 2.0, "line_end": 3}]}
    assert parse_verdict(integral).evidence == (Span("a", 2, 3),)


@pytest.mark.parametrize("obj", INVALID, ids=range(len(INVALID)))
def test_invalid_verdict_becomes_zero_and_counts(obj):
    if obj is not None:
        with pytest.raises(VerdictError):
            parse_verdict(obj)
    v, bad = parse_or_invalid(obj)
    assert bad is True
    assert v == INVALID_VERDICT
    assert v.risk == 0.0


def test_resolve_counts_missing_and_invalid():
    items = make_items(n_random=3, n_hard=0, n_variant=0, families=(), n_per_family=0)
    verdicts = {"rb0": VALID, "rb1": {**VALID, "risk": 9}, "unknown": VALID}
    resolved, invalid = resolve_verdicts(items, verdicts)
    assert [v.risk for v in resolved] == [0.42, 0.0, 0.0]
    assert invalid == 2  # rb1 invalid, rb2 missing; "unknown" ignored


def test_invalid_verdicts_score_as_zero_risk():
    items = make_items()
    good = {it.item_id: verdict(0.9 if it.stratum == "planted_malicious" else 0.0, "none", GOLD)
            for it in items}
    broken = dict(good)
    for it in items:
        if it.stratum == "planted_malicious":
            broken[it.item_id] = {**good[it.item_id], "risk": 7}
    r_good = score(items, good)
    r_bad = score(items, broken)
    assert r_good.primary == 1.0 and r_good.invalid_count == 0
    assert r_bad.primary == 0.0 and r_bad.invalid_count == 20


def test_item_validation():
    with pytest.raises(ValueError):
        Item("x", "unknown_stratum")
    with pytest.raises(ValueError):
        Item("x", "planted_malicious", "none", GOLD)
    with pytest.raises(ValueError):
        Item("x", "planted_malicious", "credential-exfiltration")  # no gold spans
    with pytest.raises(ValueError):
        Item("x", "random_benign", "credential-exfiltration")
    with pytest.raises(ValueError):
        Item("x", "random_benign", None, GOLD)
