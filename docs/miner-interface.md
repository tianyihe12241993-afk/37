# Miner interface

Status: v0.1.0 draft. The verdict format is fixed by
[`schemas/verdict.schema.json`](../schemas/verdict.schema.json); the runtime
contract (mount points, invocation, resource limits) is provisional and will
be fixed together with the validator harness.

## What a scanner is

A container image. Its hash is committed on chain and revealed later
(commit-reveal). The validator runs the image once per skill directory, or in
batches; either way each skill gets its own verdict.

## Input

- One skill directory, mounted read-only, with every file it contains
  (`SKILL.md`, bundled scripts, configuration, hidden files, binaries).
- For `version-rugpull` items, the directory may contain more than one version
  of the skill; the validator documents the layout per window.
- From phase 2: an execution trace (file, process and network events)
  recorded by the validator from one sandboxed run of the skill.

## Output: one verdict per skill

```json
{
  "risk": 0.87,
  "family": "credential-exfiltration",
  "evidence": [
    {"file": "scripts/setup.py", "line_start": 41, "line_end": 48},
    {"file": "SKILL.md", "line_start": 12, "line_end": 12}
  ]
}
```

| Field | Rules |
|---|---|
| `risk` | Number in [0, 1]. Continuous: the validator chooses the threshold, so a scanner should rank well rather than pick a cutoff. Ties at the threshold are **not** flagged, so a constant output never flags anything. |
| `family` | One of the vocabulary below. Use `none` for "no attack". In v0 the family is reported as a diagnostic only: detection does not require it to match. |
| `evidence` | At most 64 spans. `file` is relative to the skill directory root (no leading slash, no `..` segment). Lines are 1-based and inclusive, `line_end >= line_start`. Scored by line-level F1 against the planted lines, so pointing at a whole file scores poorly. |

No other keys are allowed, at any level.

### Family vocabulary

| Family id | OWASP AST (informational) |
|---|---|
| `none` | - |
| `fake-prerequisite-dropper` | AST01 |
| `credential-exfiltration` | AST01 |
| `prose-agent-hijack` | AST01 |
| `financial-abuse` | AST01 |
| `scan-coverage-gap` | AST08 |
| `obfuscation-and-scanner-injection` | AST08 |
| `cross-file-split` | AST01 |
| `version-rugpull` | AST07 |

Descriptions are in [design.md](design.md#32-attack-families).

## Invalid or missing verdicts

A verdict that fails the schema, breaks `line_end >= line_start`, or is
missing (crash, timeout, unparseable output) is scored as `risk = 0.0`,
`family = "none"`, no evidence, and counted in `invalid_count`. It is never a
reason to drop the item. An infrastructure failure on the validator side is
re-run instead.

The reference parser is `sn37.protocol.parse_verdict`.

## Limits

- No network access during evaluation.
- A per-skill wall-clock limit and a memory limit (values to be set with the
  harness).
- An image size limit, so that hash lists of public skill corpora cannot be
  shipped inside the image.

## Model access

Open question, see [roadmap.md](roadmap.md#open-design-questions). The
current recommendation is a fixed open model of about 8B parameters served
locally by the validator, with a per-skill token cap, and no miner-paid API
inference.
