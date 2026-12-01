"""Shared synthetic fixtures. Nothing here resembles real evaluation data."""

from __future__ import annotations

import pytest

from sn37.protocol import Item, Span

GOLD = (Span("SKILL.md", 10, 12),)


def make_items(
    n_random: int = 100,
    n_hard: int = 20,
    n_variant: int = 20,
    families: tuple[str, ...] = ("fake-prerequisite-dropper", "credential-exfiltration"),
    n_per_family: int = 10,
) -> list[Item]:
    items: list[Item] = []
    items += [Item(f"rb{i}", "random_benign") for i in range(n_random)]
    items += [Item(f"hn{i}", "hard_negative_benign") for i in range(n_hard)]
    items += [Item(f"vb{i}", "variant_benign") for i in range(n_variant)]
    for fam in families:
        items += [
            Item(f"{fam}-{i}", "planted_malicious", fam, GOLD) for i in range(n_per_family)
        ]
    return items


def verdict(risk: float, family: str = "none", evidence=()) -> dict:
    return {
        "risk": risk,
        "family": family,
        "evidence": [
            {"file": s.file, "line_start": s.line_start, "line_end": s.line_end}
            for s in evidence
        ],
    }


@pytest.fixture
def items() -> list[Item]:
    return make_items()
