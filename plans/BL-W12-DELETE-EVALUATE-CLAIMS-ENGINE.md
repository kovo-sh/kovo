# BL-W12-DELETE-EVALUATE-CLAIMS-ENGINE

Bitter-lesson kernel deletion, BL Wave-12 Step 2 (stream `bl-w12-k2-delete-evaluate-claims-engine`).

## Defect

- `src/server/verify-claims.ts::evaluateClaims` (the legacy structured-claim confirmation engine, its claim types,
  `evaluateClaim`, `describeMissingEvidence`, `inferInjectionFamily`, `detectIntermediateStub`, `mannWhitneyU`,
  `evaluateJsonPath` and the import-time OracleSpec claim-evaluator registration) had zero production callers. Live
  verification runs through `verifyReceipt`, `verifyCompositeReceipt` and `evaluateTerminalOracle`. Step 1
  (`511471cb69`) ported its uncovered bypass pins to live kernel oracles and retired its claims-only test callers.

## Fix

- Delete the engine (`verify-claims.ts` 2833 -> 360 lines). `TranscriptStore`, its record types and `asRecord`
  stay.
- Drop the `evaluateClaims` binding from the kernel facade (`kernel/index.ts`) and SPI (`kernel/spi.ts`), from
  `KERNEL_EXPORT_RE`, from the verdict-tripwire prefilter and from the manifest call-graph root files; regenerate
  `scripts/kernel-manifest.json`. Prune the deleted claim sites from `scripts/evidence-binding-baseline.json`.
- Guard: `tests/verify-claims-dead-surface.test.ts` lists `evaluateClaims` and its helpers as deleted exports, and
  `tests/arch-w4b1-kernel-registry.test.ts` pins that the kernel facade binds no `evaluateClaims`.

## Soundness (strict 0.0% FP)

- Deletion only. No live confirmation path called the engine, so no verdict can change. `kernel-parity-pin`
  (every non-retest corpus case still matches its expected verdict and FP signature), the arch-w4b1 facade
  suite and the evidence-binding coverage guard pass unchanged.

## Open follow-ups (outside this lease)

- `BL-W12-K3-PRUNE-CLAIMS-ENGINE-ORPHANS`: 18 exports whose only product caller was the engine are parked in
  `scripts/unwired-baseline.json` with a ticket and should be deleted with their tests: `host-fact-log.ts`
  (`deriveRecordAuthMeta`, `stepHasRedactedRequestPlane`), `kernel/oracles/query-differential.ts`
  (`pairedOperandsRepeat`), `kernel/support/conversion-guards.ts` (`isSelfMintedAuthBypassProbe`),
  `kernel/support/evidence-binding.ts` (`recordsBindDifferential`), `kernel/support/missing-authentication.ts`
  (`assessMissingAuthenticationClaim`), `kernel/support/structural-diff.ts` (`assessStructuralDifferential`,
  `normalizeStructuralTokens`, `MAX_STRUCTURAL_NORMALIZE_BYTES`), `oracle-invariants.ts` (`ACTIVE_MARKUP_RE`,
  `assessBoundary`, `classifyImpactDescriptor`, `injectionFamilyFromTyped`), `oracle-spec.ts` (the claim-evaluator
  registry: `registerOracleClaimEvaluator`, `sealOracleClaimEvaluators`, `evaluateRegisteredOracleClaim`),
  `proof-kernel/control-legitimacy.ts` (`impactStepToControlExchange`) and `proof-receipt.ts`
  (`buildRaceConservationReceipt`). The `claimKinds` OracleSpec field and
  `terminal-oracle-registry.ts::claimEvaluatorSpecsFor` lost their reader too.
- 532 parity corpus cases still carry an inert `"paths": { "evaluateClaims": true }` flag (path-parity no longer
  reads it).
