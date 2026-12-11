# BL-DELETE-DUAL-PRINCIPAL-BINDING: delete the unregistered K4 dual-principal binding oracle

- Date: 2026-12-11
- Stream: `bl-w6-k1-delete-dual-principal-binding` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`)
- Scope: confirmation-kernel deletion only. There are no new or changed verdict paths and no behavioral relaxation.
  Every remaining kernel file keeps byte-identical logic.

## Audit IDs

### BL-DELETE-DUAL-PRINCIPAL-BINDING

- **Surface:** `src/server/kernel/oracles/dual-principal-binding.ts` (856 LOC, `evaluateDualPrincipalBindingOracle`).
  `scripts/kernel-manifest.json` already recorded `reachableFrom: []`. Its only references were the `createKernel()`
  facade binding and the `export *` re-export in `kernel/index.ts`, the golden-corpus replay script, and tests. No
  terminal-oracle registry entry or `src/` / `worker/` caller ever invoked it. Its helper imports (`identity-binding`,
  `wire-leaves`, `typed-outcome`, `fact-graph/predicates`) all keep other live callers.
- **Fix:**
  - The oracle and its facade wiring are deleted.
  - `scripts/kernel-manifest.json` is regenerated. Only its entry and the facade `::re-export` edge drop, with no
    `reachableFrom` drift.
  - The oracle-only suite `tests/kernel-dual-principal-binding.test.ts` is deleted, along with its timing key.
  - The golden corpus drops the `dual_principal_binding` oracle and its 4 fixtures:
    `invite-token-redeemed-by-other-principal-{tp,fp}` and `oauth-state-account-link-swap-{tp,fp}`.
  - Both ledger archetypes are demoted to `requiredPrimitive: K4` with `S4` blocking and `hasFixture: false`, so
    `kernelReady` goes from 27 to 25.
  - The metamorphic K4 ablations, the clean-world sim binder/liveness rows, and the outcome census pins for the deleted
    file are removed.
  - Reject codes emitted only by the deleted oracle are pruned: 2 from `KERNEL_CODE_CLASS` in `reject-lattice.ts` and
    20 from `refuted-reject-codes.ts`. Unclassified codes still fail closed to `refuted`.
- **Corpus:** the 12 historical `r305-k4-*-fp` parity cases citing the deleted path stay untouched. They keep pinning
  `confirmed: false` through the live `proof_receipt/*` path. The path joins `DELETED_KERNEL_FILES` in
  `tests/check-contract-change-history.test.ts`.
- **Pin:**
  - New rejecting FP case `r305-bl-del-k4-dual-principal-retired-fp`. It is the complete TP-shaped invite-hijack
    transcript relabelled as a BOLA claim on the grantor's own read, and it rejects via
    `proof_receipt/impact:oracle_disagreement`.
  - `tests/kernel-dead-receipt-cores-retired.test.ts` checks that the file is absent, outside the manifest and roots,
    missing from the `createKernel()` facade, and imported by no `src/` or `worker/` edge.
