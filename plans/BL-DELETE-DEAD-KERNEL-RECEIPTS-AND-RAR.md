# BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR: delete prod-dead kernel receipt cores + unregistered RAR oracle

- Date: 2026-12-10
- Stream: `bl-del-k1` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`)
- Scope: confirmation-kernel deletions only. There are no new or changed verdict paths and no behavioral relaxation.
  Every remaining kernel file keeps byte-identical logic.

## Audit IDs

### BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR

- **Surface (A):** `src/server/kernel/receipts/script-replay.ts` (562 LOC) and
  `src/server/kernel/receipts/composite-script.ts` (210 LOC). These were the verdict halves of the `kovo_verify`
  runner and the agent-script-proof runner, and both runners were deleted by DEL-LEGACY. Their only production import
  was `import type { V8CompositeProofBundle }` in `verify/inline/exec-verify.ts`. `script-replay.ts` was imported only
  by `composite-script.ts`. Every exported function was already parked in `scripts/unwired-baseline.json`.
- **Surface (B):** `src/server/kernel/oracles/rotated-artifact-replay.ts` (620 LOC). Its only reference was the
  `createKernel()` facade binding in `kernel/index.ts`. No terminal-oracle registry entry or `src/` / `scripts/`
  caller ever invoked it.
- **Fix:**
  - `V8CompositeProofBundle` moves verbatim to the non-kernel `verify/inline/exec-verify-exchange.ts`.
    `exec-verify.ts` changes only an import, so its path-moves AST fingerprint is unchanged.
  - The three files are deleted, along with their facade wiring and `CONFIRMATION_ENTRY_ROOTS` roots.
  - `scripts/kernel-manifest.json` is regenerated. Only the 3 entries drop, with no `reachableFrom` drift.
  - Unwired, status-literal, brand-cast and fast-test-timing baseline keys are pruned.
  - Tests that exercised only these files are deleted or trimmed.
- **Corpus:** historical parity cases citing the deleted paths stay untouched and keep pinning `confirmed: false`
  through the live paths. The paths join `DELETED_KERNEL_FILES` in `tests/check-contract-change-history.test.ts`.
- **Pin:** `tests/kernel-dead-receipt-cores-retired.test.ts`. It checks that the files are absent, outside the
  manifest and roots, missing from the facade, and imported by no `src/` or `worker/` edge.
