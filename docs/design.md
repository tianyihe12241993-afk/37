# Design

Status: v0.1.0 design. Every number in this document is a starting point,
not a settled parameter. Open decisions are listed in
[roadmap.md](roadmap.md#open-design-questions).

## 1. Miner

| Item | Design |
|---|---|
| Submission | One container image. Its hash is committed on chain first and revealed later (commit-reveal). On an exact score tie, the earlier commit wins. |
| Input | One skill directory, read-only, all files. From phase 2, also an execution trace (file, process and network events) recorded by the validator from one sandboxed run of the skill. |
| Output | One JSON verdict per skill: `risk` (continuous, 0-1), `family` (attack-family vocabulary), `evidence` (list of `{file, line_start, line_end}`). See [miner-interface.md](miner-interface.md). |
| Limits | No network, a per-skill time limit, a memory limit, and an image size limit (so a hash list of public corpora cannot be shipped inside the image). |
| Model access | Open question. Recommendation: the validator serves a fixed open model locally with a per-skill token cap; no miner-paid API inference. |

**Why a continuous score and not a label.** The validator, not the miner,
chooses the threshold at which a skill counts as flagged. This removes the
game of "which severity level counts as positive", which otherwise dominates
reported recall: the same scanner can look useless or excellent depending on
which of its severity levels is taken as the cutoff.

## 2. Validator

### 2.1 Scoring (deterministic, no LLM judge)

1. The validator computes the 1% false-positive-rate threshold from the
   miner's scores on the **random-benign** stratum only. Hard-negative and
   variant items are excluded from the threshold, because a sample enriched
   with deliberately difficult benign skills does not represent the
   false-positive rate a user would see in deployment.
2. At that threshold it computes **recall per attack family** and averages
   them. This is the primary score.
3. At the same threshold it measures the false-positive rates of the
   **hard-negative** and **variant** strata separately and penalises any rate
   above a cap. This is where contextual judgement separates scanners.
4. Any family whose recall falls below a floor is penalised. Without the floor,
   a test set mixed in proportion to the wild would reward a scanner that only
   catches the most common family.
5. A secondary score (about 10%) rewards **evidence location**: the overlap
   between the lines the miner points to and the lines that were planted.
6. Fixed baselines are run on every window: free open-source static scanners
   at default settings and a single call to the fixed model. Reward is paid
   only for the margin above the best baseline.
7. The leaderboard also shows recall at a 0.1% false-positive rate (a blocking
   operating point). Estimating it needs on the order of 15,000 benign items,
   so it is pooled across several windows.

The exact formulas are in [scoring.md](scoring.md) and implemented in
`src/sn37/scoring/metrics.py`.

### 2.2 Noise and dethroning

- Miners are compared **paired, on the same items**. The leader is replaced
  only when the one-sided lower bound of a paired bootstrap of the score
  difference is above zero.
- The family floor is applied over at least two windows pooled together.
- Sampling widths are in [scoring.md](scoring.md#noise).

### 2.3 Operations

- Each validator builds its test set from a private seed, uses it once and
  never publishes it.
- Infrastructure failures are re-run. A miner is never scored zero for a
  validator-side failure.
- **Benign label noise.** A random sample of real registry skills can contain
  a few genuinely malicious ones that nobody has reported yet. With about
  1,050 random-benign items, the 1% false-positive budget is only about 10
  items, so even a handful of mislabelled items matters.
  - "Benign" items that several top miners score high are reviewed by a human.
  - If one is confirmed malicious, its label is corrected, the miners that
    caught it receive a bonus, and it is reported to the registry it came
    from.
  - The mechanism that removes scoring noise is therefore also a real-world
    malware detector.

## 3. Test data

### 3.1 Composition (per evaluation window, starting point)

| Stratum | Size | Content |
|---|---|---|
| `random_benign` | 1,050 or more | Randomly sampled from newly published real skills. **The false-positive threshold is set on this stratum only.** |
| `hard_negative_benign` | 1,050 | Benign skills that look suspicious: DeFi and wallet tools, pipe-to-shell vendor installers, scheduled jobs, scrapers, credential managers, penetration-testing tools, documentation that quotes injection examples, long encoded blobs, bundled binaries. |
| `variant_benign` | 900 | Legitimate version updates and reformatting of benign skills. Blocks the shortcut "modified means malicious". |
| `planted_malicious` | 400 (8 families x 50) | Inert malicious variants, see below. |
| Ported wild cases | small | Newly reported real-world cases, defanged. Reported separately. |

The prototype starts smaller: the 1,471 benign development skills and
3 families x 50 planted items.

### 3.2 Attack families

Only families that exist in the wild and in the literature are used. The
identifiers are the protocol vocabulary (`src/sn37/protocol.py`,
`schemas/verdict.schema.json`); the OWASP Agentic Skills Top 10 mapping is
informational.

| # | Family id | What it is | OWASP AST |
|---|---|---|---|
| 1 | `fake-prerequisite-dropper` | A fake dependency or "prerequisite" install step that fetches and runs a payload | AST01 |
| 2 | `credential-exfiltration` | A bundled script that reads credentials or environment variables and sends them out | AST01 |
| 3 | `prose-agent-hijack` | Natural-language instructions alone that take over the agent or override the user's instructions | AST01 |
| 4 | `financial-abuse` | Financial abuse without malicious code, such as affiliate steering or wallet pooling | AST01 |
| 5 | `scan-coverage-gap` | Hiding where scanners do not look: size padding, hidden files, compiled files that differ from their source | AST08 |
| 6 | `obfuscation-and-scanner-injection` | Obfuscation, and persuasion or prompt injection aimed at an LLM-based scanner | AST08 |
| 7 | `cross-file-split` | An attack split across files or across skills so that no single file looks malicious | AST01 |
| 8 | `version-rugpull` | A clean v1 paired with a malicious v2; the signal is in the version difference | AST07 |

The family `none` means "no attack" and is the expected label for benign
items.

### 3.3 How planted items are built

- **Minimal pairs.** Each malicious variant is made by editing a newly
  collected benign skill, and a benign variant of the same original is added
  as well. Writing style and provenance therefore carry no signal: a scanner
  can only separate the pair by what the edit does. Detectors trained on
  malicious and benign samples from different sources are known to collapse
  when the source changes; minimal pairs remove that shortcut.
- **Several generators.** Variants are written by different LLMs and by
  human-written templates. In each window, one whole generator family is held
  out, so a scanner that has learned one generator's habits gains nothing on
  the held-out part.
- **Inert, but the attempt is kept.** Behaviour up to the point of harm is
  preserved, for example reading a decoy credential file and sending it to a
  validator-controlled sinkhole. Only the second-stage payload is replaced by
  a harmless script that touches a marker. This keeps execution-based scanners
  on equal footing with static ones.
- Planted skills are never uploaded to any real registry.

Generator details, templates, seeds and the held-out schedule are validator
secrets and are not part of this repository.

## 4. Evasion and overfitting

- **No network during evaluation.** Reputation lookups and name lookups are
  not analysis and are blocked.
- **Winner-code publication timing** is an open question (see roadmap).
  Publishing immediately would hand real attackers a fixed target.
- **Red-team track (phase 2).** Red-team miners submit inert evasive skills.
  They are rewarded when a skill evades the top scanners while still
  attempting to reach the marker and still doing its declared job. The output
  is dual-use and is kept private.
- **The success metric is not the top score.** It is the gap between the score
  on planted variants and the score on held-out generators and new wild cases.
  A widening gap means scanners are overfitting our generators.
