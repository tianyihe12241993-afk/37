from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sn37.protocol import FAMILIES, MAX_EVIDENCE, VerdictError, parse_verdict
from test_protocol import INVALID, VALID

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "verdict.schema.json"


@pytest.fixture(scope="module")
def validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def test_schema_matches_protocol(validator):
    props = validator.schema["properties"]
    assert tuple(props["family"]["enum"]) == FAMILIES
    assert props["evidence"]["maxItems"] == MAX_EVIDENCE
    assert set(validator.schema["required"]) == {"risk", "family", "evidence"}


def test_schema_accepts_valid(validator):
    assert validator.is_valid(VALID)
    assert validator.is_valid({"risk": 0, "family": "none", "evidence": []})
    assert validator.is_valid({"risk": 1, "family": "version-rugpull",
                               "evidence": [{"file": "v2/SKILL.md", "line_start": 1,
                                             "line_end": 1}]})
    assert validator.is_valid({**VALID, "evidence": [{"file": "a", "line_start": 2.0,
                                                      "line_end": 3}]})


# JSON Schema cannot compare two fields, so line_end < line_start passes the
# schema and is rejected only by parse_verdict. NaN cannot appear in JSON.
SCHEMA_GAPS = {"line_end_before_start", "nan"}


def _label(obj):
    if isinstance(obj, dict) and obj.get("risk") != obj.get("risk"):
        return "nan"
    ev = obj.get("evidence") if isinstance(obj, dict) else None
    if (isinstance(ev, list) and len(ev) == 1 and isinstance(ev[0], dict)
            and ev[0].get("line_start") == 5 and ev[0].get("line_end") == 4):
        return "line_end_before_start"
    return "other"


@pytest.mark.parametrize("obj", INVALID[1:], ids=range(1, len(INVALID)))
def test_schema_and_parser_agree_on_invalid(validator, obj):
    with pytest.raises(VerdictError):
        parse_verdict(obj)
    if _label(obj) in SCHEMA_GAPS:
        return
    assert not validator.is_valid(obj)
