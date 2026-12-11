# BL-DELETE-POLICY-JUDGE-AND-FIX-PREDICATE: delete the dead Tier-2 judge, 0-LLM Verify Fix predicate, and agent-script retest classifiers

- Date: 2026-12-11
- Stream: `bl-w8-k2` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`)
- Scope: dead-path deletion only. No verdict path is added, changed, or relaxed. In the kernel files
  (`composite-receipt.ts`, `terminal-oracle-registry.ts`, `retry-governor.ts`), the only changes are the removal of
  never-assigned optional hooks/fields and of zero-caller predicates.

## Audit IDs

### BL-DELETE-POLICY-JUDGE-AND-FIX-PREDICATE

- **Surface (A): Tier-2 policy judge.** `src/server/policy-judge.ts` (499 LOC) and `src/server/verify/policy-loader.ts`
  (112 LOC). `evaluatePolicyJudge` had no production caller. `CompositeVerifyOptions.policyJudge` and
  `TerminalOraclePolicyContext.policyJudgeEvaluator` were never assigned; the registry had stopped invoking the
  evaluator back when the reject-side Tier-2 re-judge was retired. The only reference was
  `patch-workflow-composite.ts` wrapping an always-absent `policyJudge` option.
- **Surface (B): compiled Verify Fix predicate.** `src/server/verify-fix-predicate.ts` (477 LOC). Nothing in `src/`,
  `scripts/`, or `worker/` ever assigned `TerminalOraclePolicyContext.compileFixPredicate`, so no proof receipt
  carried a `compiledPredicate`. `exec-verify-replay.ts` now always calls `retestReplaySpec`. A historical
  `proof_receipt` JSON row that still holds a `compiledPredicate` key is opaque data: it round-trips unchanged, and
  its retest goes through the same `retestReplaySpec` path. The UI's "0-LLM predicate" tag and predicate-sha
  provenance segment were removed with it, because they advertised a path that no longer runs.
- **Surface (C): agent-script retest classifiers.** `buildAgentScriptRetestInputs`, `classifyAgentScriptOracleFailure`
  and their exclusive helpers in `retest-health.ts` were removed, along with `src/server/retest-class-boundary.ts`,
  whose only caller was `buildAgentScriptRetestInputs`. The verify-fix-only `encode/decodeRetestOutcomesAsStatuses`
  and `isDeniedRetestOutcome` went too. In `retry-governor.ts`, the following were removed:
  `isCompositeRejectedOracleCode`, `isUnbuildableReceiptOracleCode`, `isPositiveRemediationOracleCode`, and
  `isTypedOracleRemediationCode`, which was already parked as unwired. Their private code tables went with them.
- **Surface (D): own-org shim.** `src/server/own-org-terminal-guard.ts` (47 LOC) was a re-export shim with no `src/`
  importer. Its four test importers now import directly from `v8-oracle-families.ts`, `v8-oracle-hydrate.ts`, and
  `kernel/invariants/state-witness.ts`.
- **Cascade, ticketed rather than expanded:** `BL-DELETE-POLICY-JUDGE-AND-FIX-PREDICATE-CASCADE`.
  - `v8-oracle-families.ts::evaluateUniversalPrimitive` is in a kernel manifest file and is now test-only.
  - `retest-health.ts::observeRetestArm` is the C8-S2 semantic arm builder. The live
    `checkCompositeRetestHealth` builds status-only arms. The follow-up should either wire it there or delete the
    semantic classifier.
- **Corpus:** the historical parity cases that cite `policy-judge.ts` / `verify-fix-predicate.ts` are untouched. The
  paths move from `C2_EJECTED_KERNEL_FILES` to `DELETED_KERNEL_FILES` in `tests/check-contract-change-history.test.ts`.
  `retest-declarative-all-arms-404-fp` is now pinned directly against `assessRetestHealth` instead of the deleted
  agent-script adapter.
- **Pin:** `tests/retired-policy-judge-and-fix-predicate.test.ts` checks that the modules are absent. The retired
  identifiers are absolute tombstones in `scripts/semantic-regex-ratchet.json`.
