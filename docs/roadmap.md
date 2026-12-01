# Roadmap

## Done in v0.1.0

- Design documents (this folder).
- Verdict JSON schema and protocol definitions.
- Scoring reference: threshold at fixed FPR, per-family recall, penalties,
  evidence span F1, paired bootstrap for dethroning.

## Next: prototype

1. **Inert variant generator v0.** Three families (fake-prerequisite dropper,
   credential exfiltration, prose-only agent hijack), 50 minimal pairs each.
   The generator stays private to validators.
2. **Scorer v0.** Recall at 1% FPR, family floor, paired bootstrap (this
   repository).
3. **Baseline run.** Run free open-source static scanners on the 1,471 benign
   development skills plus the 150 planted variants, and check three things:
   - Does the metric separate the scanners?
   - How wide is the noise in practice?
   - Does a very simple rule-based scanner beat the baselines? If it does,
     the test set is too easy.
4. **Report and freeze the design** for the first public evaluation window.

## Later phases

- Remaining five attack families and the full window size (see
  [design.md](design.md#31-composition-per-evaluation-window-starting-point)).
- Phase 2: execution traces as an extra scanner input; red-team track for
  inert evasive skills.
- Recall at 0.1% FPR on the leaderboard, pooled across windows.
- Human review loop for high-scored "benign" items (label noise).

## Open design questions

1. **Miner model access.** Recommendation: the validator serves a fixed open
   model of about 8B parameters locally, with a per-skill token cap; no
   miner-paid API inference. Reason: without any model, a code-only
   competition may end up below a single call to a free LLM, while small open
   models appear sufficient for a real competition. Cost: validator GPU time,
   estimated at tens of GPU-minutes per miner per window (not measured).
2. **Use of real registry data.** Newly published skills from public
   registries are the core of the random-benign stratum, but registries also
   host malicious skills. Recommendation: allow downloading into a quarantine
   directory, read as text only, never execute.
3. **Winner-code publication timing.** Publishing the leading scanner
   immediately gives real attackers a fixed target. Recommendation: publish
   after it has been dethroned.
4. **Paid baselines.** Free static-scanner baselines can run now. Running the
   fixed-model or a frontier-LLM baseline in the prototype costs money and
   needs approval.
