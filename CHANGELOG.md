# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-01

### Added

- Design documents: overview, design, miner interface, scoring, roadmap with
  open design questions.
- Verdict JSON Schema (2020-12) with the attack-family vocabulary and an
  informational OWASP Agentic Skills Top 10 mapping.
- `sn37.protocol`: verdict, item, family and stratum definitions; invalid or
  missing verdicts are scored as risk 0.0 and counted.
- `sn37.scoring`: threshold at fixed FPR on random benign items, per-family
  recall, hard-negative and variant FPR penalties, family floor, evidence span
  F1, final score, and a stratified paired bootstrap for dethroning.
- English-only guard (`scripts/check_no_hangul.py`), git hooks and CI.
