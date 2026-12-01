# Overview

## The problem

Agent skills are directories that an AI agent loads to gain a capability: a
`SKILL.md` file with instructions in natural language, often with bundled
scripts, configuration and assets. Installing a skill means letting its text
steer the agent and letting its code run with the agent's permissions.

The task this subnet solves is to decide **whether what a skill asks the agent
to do matches the purpose it declares**, and to do so **at a low false-positive
rate**.

The second half matters as much as the first. Most real attacks are not
"malicious code" in the classic sense. They are natural-language lures: a
prerequisite to download and run, a setup step that reads credentials, an
instruction that quietly overrides the user. The same surface features
(install commands, network calls, environment variables, encoded blobs) are
common in perfectly legitimate skills. A scanner that keys on those features
blocks large amounts of benign work; a scanner that ignores them misses the
attacks. The hard part is judging intent from context.

## Why this is open

In an internal measurement over 1,471 benign skills from 22 public
repositories, five free open-source skill scanners at default settings blocked
3.3%-26.6% of benign skills; at least one of them blocked 38.4%. A hand check
of 30 flagged skills found no real risk.

Beyond the false-positive problem, nobody publishes the error rates of the
gates they run. Measuring recall at a low false-positive rate is not new in
itself. What this subnet adds is the **test set**: hidden, rebuilt every
evaluation window, filled with newly published real skills, and scored at an
operating point fixed in advance. A scanner cannot be tuned to a set it never
sees, and a published leaderboard on such a set gives an honest estimate of how
a scanner behaves on tomorrow's skills.

## How the competition works

- **Miners** submit scanner code as a container image. For each skill
  directory the scanner returns a continuous risk score, the most likely attack
  family, and the line ranges that support its verdict.
- **Validators** run every scanner on a hidden mix of real benign skills and
  planted, inert malicious variants of those same skills (minimal pairs).
- **Scoring is deterministic.** The validator sets the threshold at a 1%
  false-positive rate on randomly sampled benign skills, then measures recall
  per attack family at that threshold. False positives on deliberately hard
  benign skills and on benign edits are measured separately and penalised.
  There is no LLM judge anywhere in the scoring path.
- **The leader changes only on evidence.** Challengers and the current leader
  are compared on the same items with a paired bootstrap; the leader is
  replaced only when the lower confidence bound of the improvement is above
  zero.

See [design.md](design.md) for the full design, [scoring.md](scoring.md) for
the exact scoring rules, and [miner-interface.md](miner-interface.md) for what
a scanner receives and must return.
