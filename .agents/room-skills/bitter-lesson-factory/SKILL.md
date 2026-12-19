---
name: bitter-lesson-factory
description: >-
  Use when running the reusable Bitter-Lesson Factory loop to find the biggest
  guess-based heuristic cluster, deliberate a 3-seat inversion blueprint, build
  and verify the replacement primitive at $0, shrink the heuristic ratchet, and
  pull the next cluster.
---

# Bitter-Lesson Factory

Reusable loop that ranks the largest guess-based heuristic cluster and replaces it with a universal host primitive. Link and follow the owning docs rather than restating their rules.

## Procedure

1. **Rank (`$0`):** run `node scripts/bitter-lesson-factory.mts --rank --json` to select the top heuristic cluster; render the live view with `node scripts/bitter-lesson-factory.mts --render-live <path>`.
2. **Deliberate:** run the council-plan [`bitter-lesson-3` variant](../council-plan/SKILL.md#the-5-seat-council-one-seat-per-model-never-duplicated-all-5-mandatory) plus its Step 4b falsification re-audit, structured around the 4-question inversion template:
   - What does the heuristic guess?
   - What universal wire, canary, or AST fact replaces the guess?
   - What `0.0%`-FP invariants and rejecting pins hold?
   - What legacy code is deleted and how does the ratchet shrink?
3. **Approve & build:** emit one 1-tap `<pino-action>` card (except the overnight auto-start below) per [human-only-decisions.md](../room-manager/rules/human-only-decisions.md) (wire-verifiable premise upgrades and wordlist replacements keep `recommended` per [Explicitly NOT human-only](../room-manager/rules/human-only-decisions.md#explicitly-not-human-only-never-tag-humansignoff-true-or-omit-recommended)), then dispatch a disjoint-lease DAG; route any kernel files through [R3-05](../../rules/r3-05-kernel-review.md).
4. **Verify (`$0`):** run `node scripts/replay-gate2-transcripts.mts --run-dir <dir> --json --fail-on-regression` and require `0` regressions and `0` FP; record the wave with `node scripts/bitter-lesson-factory.mts --record-wave --id <id> --cluster <c> --sha <sha> --replay-json <path>`; then shrink the ratchet via `node scripts/check-bl-heuristic-ratchet.mts --write-baseline` (its default invocation runs the ratchet check).
5. **Loop:** automatically pull the next top-ranked cluster from Step 1.

## Locked Speedups

- **Bulk AST codemods:** land one bulk AST codemod PR per heuristic class rather than one PR per call site.
- **Coupled kernel waves:** land coupled kernel + host seams as one atomic cutover branch ([`parallelism-and-merging.md`](../room-manager/rules/parallelism-and-merging.md), stream limit in [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md)).
- **Overnight auto-start:** a non-kernel Wave 0 starts without an approval card when all 3 seats pass Step 4b and nothing triggers [human-only-decisions.md](../room-manager/rules/human-only-decisions.md). Kernel waves still require [R3-05](../../rules/r3-05-kernel-review.md).
