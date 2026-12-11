# BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF: trim prod-dead `composite-host.ts` + `structural-diff.ts` exports

- Date: 2026-12-10
- Stream: `bl-del-k4` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`, R3-05 `--kernel-review`)
- Scope: confirmation-kernel deletions only. There are no new or changed verdict paths and no behavioral relaxation.
  Every surviving kernel export keeps byte-identical logic.

## Audit IDs

### BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF

- **Surface (C):** `src/server/kernel/receipts/composite-host.ts`. `verify/inline/exec-verify.ts` was the only
  production importer, and it used only `normalizeMethodToken` and the `HostRecordedExchangeView` type.
  `inspectCompositeHostOrigin`, `resolveAgentProofPersistenceGate`, `resolveCompositeTerminalExchange` (a wrapper over
  the canonical `composite-terminal.ts` resolver), `resolveVerifiedProofTerminal`, `selectCitedReceiptExchange` and
  `CompositeProofBundleView` were imported only to be re-exported for tests. Composite verdicts run through
  `composite-receipt.ts`, which uses `verifyHopTargetsAgainstExchanges` and the canonical terminal resolver.
- **Surface (D):** `src/server/kernel/support/structural-diff.ts`. Its only production importer,
  `verify-claims.ts::evaluateStructuralDiffClaim`, uses only `assessStructuralDifferential` and `StructuralRead`.
  `structuralDiff`, `structuralDiffNormalized`, `assessStructuralEquivalence`, `evaluateWorkerStructuralDiff` and
  `computeWorkerVisibleBodyDigest` (with `StructuralDiff` / `WorkerStructuralDiffResult`) had no production caller.
- **Fix:**
  - The dead exports, the `exec-verify.ts` re-exports and the now-unused imports (`node:crypto`,
    `responseSimilarity`, oracle-spec, v8 origin parity) are deleted.
  - `CONFIRMATION_ENTRY_ROOTS` now names only the live roots: `normalizeMethodToken` and
    `assessStructuralDifferential`.
  - `scripts/kernel-manifest.json` is regenerated (118 -> 117). `core/text/response-similarity.ts` leaves the manifest
    because its only kernel caller was `structuralDiffNormalized`. Its historical corpus covers stay valid (C2 ejected
    set in `check-contract-change-history`, `DELETED_KERNEL_FILES` in the W4-A3 suite).
  - Unwired baseline keys for the deleted exports are pruned. `RETIRED_KERNEL_EXPORTS_PENDING_DELETION` in
    `sys-contract-canary` is removed now that it is empty.
- **Tests:** suites that exercised only the deleted helpers are trimmed. Structural FP pins that went through
  `evaluateWorkerStructuralDiff` (round-robin, clock carry, slot-straddling banner, ABBA ticks, token swap) now run
  `assessStructuralDifferential` with the live `verify-claims` default predicate. That keeps FP coverage on the real
  verdict path. The mixed-origin composite pins stay on `verifyHopTargetsAgainstExchanges` / `verifyCompositeReceipt`.
- **Pin:** `tests/kernel-dead-host-structural-exports-retired.test.ts` (<1s). Both files keep exactly their live
  runtime exports, and no module under `src/server/kernel/` exports any retired symbol.

### BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF-ORPHANS (follow-up)

The deletion orphans two exports, now ticketed in `scripts/unwired-baseline.json` (expires 2027-01-31):
`core/text/response-similarity.ts::responseSimilarity` (test-only after this change) and
`oracle-spec.ts::resolveProofChainShape` (its sole caller was `resolveAgentProofPersistenceGate`). A follow-up stream
deletes them with their test-only consumers. `oracle-spec.ts` is a kernel file, so that stream needs the R3-05 lane.
