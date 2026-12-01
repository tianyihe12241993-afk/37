# sn37: agent-skill security scanner subnet

A Bittensor subnet where miners submit security scanners for agent skills
(`SKILL.md` directories). Scanners are scored deterministically on a hidden,
regularly refreshed mix of real benign skills and planted, inert malicious
minimal pairs. There is no LLM judge in the scoring path.

> **Status: v0.1.0, design + scoring reference, not deployed.**
> `sn37` is a **placeholder** package and project name; the final name and
> subnet id are not decided.

## What is here

- The design: problem, miner and validator roles, test-set construction,
  anti-evasion measures, open questions.
- The verdict format every scanner must return, as a JSON Schema.
- A reference implementation of the scoring rules: threshold at a fixed 1%
  false-positive rate on random benign skills, per-family recall, penalties for
  false positives on hard benign skills, evidence-location score, and the
  paired bootstrap used to decide when a challenger replaces the leader.

Not here: miner or validator neurons, the test-set generator, or any
evaluation data. Generator details are validator secrets by design.

## Layout

```
docs/                     design documents
  overview.md             problem and competition in one page
  design.md               miner, validator, test data, anti-evasion
  miner-interface.md      what a scanner receives and must return
  scoring.md              exact scoring rules and noise estimates
  roadmap.md              next steps and open design questions
schemas/
  verdict.schema.json     JSON Schema (2020-12) for one verdict
src/sn37/
  protocol.py             verdict, item, family and stratum definitions
  scoring/metrics.py      scoring reference and paired bootstrap
scripts/
  check_no_hangul.py      English-only guard used by hooks and CI
tests/                    pytest suite
```

## Quick start

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
```

Minimal use:

```python
from sn37.protocol import Item, Span
from sn37.scoring import score, paired_bootstrap

items = [Item("b1", "random_benign"), ...,
         Item("m1", "planted_malicious", "credential-exfiltration",
              (Span("scripts/setup.py", 41, 48),))]
result = score(items, {"b1": {"risk": 0.02, "family": "none", "evidence": []}, ...})
print(result.final, result.recall_by_family)
```

## Contributing

This repository is English-only. Enable the guard hooks once per clone:

```sh
git config core.hooksPath .githooks
```

The pre-commit hook rejects staged lines with Hangul characters and the
commit-msg hook does the same for commit messages; CI runs the same check over
every tracked file. Commits follow Conventional Commits.

## Documentation

- [Overview](docs/overview.md)
- [Design](docs/design.md)
- [Miner interface](docs/miner-interface.md)
- [Scoring](docs/scoring.md)
- [Roadmap and open questions](docs/roadmap.md)

## License

MIT, see [LICENSE](LICENSE).
