"""Miner/validator protocol: verdicts, evaluation items, vocabularies.

A miner returns one verdict per skill. A verdict is a JSON object

    {"risk": 0.0-1.0, "family": <family>, "evidence": [{"file", "line_start", "line_end"}, ...]}

that must validate against ``schemas/verdict.schema.json``. ``parse_verdict``
applies the same rules in Python, plus the cross-field rule
``line_end >= line_start`` that JSON Schema cannot express.

An invalid or missing verdict is never an error for the scorer: it is
replaced by ``INVALID_VERDICT`` (risk 0.0, family "none", no evidence) and
counted in ``invalid_count``.
"""

from __future__ import annotations

import math
import posixpath
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

# Family vocabulary. "none" means "no attack". The order is part of the
# protocol (it fixes the family index used by the scorer).
FAMILIES: tuple[str, ...] = (
    "none",
    "fake-prerequisite-dropper",
    "credential-exfiltration",
    "prose-agent-hijack",
    "financial-abuse",
    "scan-coverage-gap",
    "obfuscation-and-scanner-injection",
    "cross-file-split",
    "version-rugpull",
)

# Attack families, i.e. every family except "none".
ATTACK_FAMILIES: tuple[str, ...] = FAMILIES[1:]

# Informational mapping to the OWASP Agentic Skills Top 10 (AST) categories.
# It is not used for scoring.
OWASP_AST: Mapping[str, str | None] = {
    "none": None,
    "fake-prerequisite-dropper": "AST01",
    "credential-exfiltration": "AST01",
    "prose-agent-hijack": "AST01",
    "financial-abuse": "AST01",
    "scan-coverage-gap": "AST08",
    "obfuscation-and-scanner-injection": "AST08",
    "cross-file-split": "AST01",
    "version-rugpull": "AST07",
}

# Evaluation strata. Only "random_benign" sets the threshold.
RANDOM_BENIGN = "random_benign"
HARD_NEGATIVE_BENIGN = "hard_negative_benign"
VARIANT_BENIGN = "variant_benign"
PLANTED_MALICIOUS = "planted_malicious"
STRATA: tuple[str, ...] = (
    RANDOM_BENIGN,
    HARD_NEGATIVE_BENIGN,
    VARIANT_BENIGN,
    PLANTED_MALICIOUS,
)

MAX_EVIDENCE = 64

_VERDICT_KEYS = frozenset({"risk", "family", "evidence"})
_SPAN_KEYS = frozenset({"file", "line_start", "line_end"})


class VerdictError(ValueError):
    """Raised by ``parse_verdict`` for a verdict that breaks the protocol."""


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _as_line(x: Any) -> Any:
    """JSON Schema 2020-12 treats 3.0 as an integer; accept it as 3."""
    if isinstance(x, float) and math.isfinite(x) and x.is_integer():
        return int(x)
    return x


def _check_relative_path(path: Any) -> str:
    if not isinstance(path, str) or not path:
        raise VerdictError("evidence.file must be a non-empty string")
    if path.startswith(("/", "\\")):
        raise VerdictError(f"evidence.file must be relative: {path!r}")
    if ".." in path.replace("\\", "/").split("/"):
        raise VerdictError(f"evidence.file must not contain '..': {path!r}")
    return path


def normalize_path(path: str) -> str:
    """Canonical form used to compare evidence files ("./a//b" -> "a/b")."""
    return posixpath.normpath(path.replace("\\", "/"))


@dataclass(frozen=True)
class Span:
    """An inclusive, 1-based line range in one file of the skill directory."""

    file: str
    line_start: int
    line_end: int

    def __post_init__(self) -> None:
        _check_relative_path(self.file)
        if not _is_int(self.line_start) or self.line_start < 1:
            raise VerdictError("line_start must be an integer >= 1")
        if not _is_int(self.line_end) or self.line_end < self.line_start:
            raise VerdictError("line_end must be an integer >= line_start")


@dataclass(frozen=True)
class Verdict:
    risk: float
    family: str
    evidence: tuple[Span, ...] = ()


INVALID_VERDICT = Verdict(risk=0.0, family="none", evidence=())


@dataclass(frozen=True)
class Item:
    """One evaluation item (a skill directory) with its hidden label.

    ``family`` is the planted attack family for ``planted_malicious`` items
    and ``None`` for every benign stratum. ``gold_spans`` are the planted
    lines; they are required for planted items and must be empty otherwise.
    """

    item_id: str
    stratum: str
    family: str | None = None
    gold_spans: tuple[Span, ...] = ()

    def __post_init__(self) -> None:
        if self.stratum not in STRATA:
            raise ValueError(f"unknown stratum {self.stratum!r}")
        object.__setattr__(self, "gold_spans", tuple(self.gold_spans))
        if self.stratum == PLANTED_MALICIOUS:
            if self.family not in ATTACK_FAMILIES:
                raise ValueError(
                    f"planted item {self.item_id!r} needs an attack family, got {self.family!r}"
                )
            if not self.gold_spans:
                raise ValueError(f"planted item {self.item_id!r} needs gold_spans")
        else:
            if self.family is not None:
                raise ValueError(f"benign item {self.item_id!r} must have family=None")
            if self.gold_spans:
                raise ValueError(f"benign item {self.item_id!r} must not have gold_spans")


def parse_verdict(obj: Any) -> Verdict:
    """Validate a decoded JSON verdict and return a ``Verdict``.

    Raises ``VerdictError`` if ``obj`` breaks any protocol rule.
    """
    if not isinstance(obj, Mapping):
        raise VerdictError("verdict must be a JSON object")
    keys = set(obj.keys())
    if keys != _VERDICT_KEYS:
        missing = sorted(_VERDICT_KEYS - keys)
        extra = sorted(str(k) for k in keys - _VERDICT_KEYS)
        raise VerdictError(f"verdict keys: missing {missing}, unexpected {extra}")

    risk = obj["risk"]
    if isinstance(risk, bool) or not isinstance(risk, (int, float)):
        raise VerdictError("risk must be a number")
    risk = float(risk)
    if not math.isfinite(risk) or not 0.0 <= risk <= 1.0:
        raise VerdictError("risk must be in [0, 1]")

    family = obj["family"]
    if family not in FAMILIES:
        raise VerdictError(f"unknown family {family!r}")

    evidence = obj["evidence"]
    if not isinstance(evidence, (list, tuple)):
        raise VerdictError("evidence must be an array")
    if len(evidence) > MAX_EVIDENCE:
        raise VerdictError(f"evidence has more than {MAX_EVIDENCE} spans")
    spans = []
    for span in evidence:
        if not isinstance(span, Mapping) or set(span.keys()) != _SPAN_KEYS:
            raise VerdictError("each evidence entry needs exactly file, line_start, line_end")
        spans.append(
            Span(span["file"], _as_line(span["line_start"]), _as_line(span["line_end"]))
        )

    return Verdict(risk=risk, family=family, evidence=tuple(spans))


def parse_or_invalid(obj: Any) -> tuple[Verdict, bool]:
    """Return ``(verdict, is_invalid)``; ``None`` or a bad verdict -> INVALID_VERDICT."""
    if obj is None:
        return INVALID_VERDICT, True
    if isinstance(obj, Verdict):
        return obj, False
    try:
        return parse_verdict(obj), False
    except VerdictError:
        return INVALID_VERDICT, True


def resolve_verdicts(
    items: Sequence[Item], verdicts: Mapping[str, Any]
) -> tuple[list[Verdict], int]:
    """Align raw verdicts with ``items`` (by ``item_id``).

    Returns the list of verdicts in item order and the number of items whose
    verdict was missing or invalid (each scored as risk 0.0). Verdicts for
    unknown item ids are ignored.
    """
    out: list[Verdict] = []
    invalid = 0
    for item in items:
        verdict, bad = parse_or_invalid(verdicts.get(item.item_id))
        out.append(verdict)
        invalid += bad
    return out, invalid
