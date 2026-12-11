# BL-PROOF-RECEIPT-DEAD-AND-CROSS-TENANT

Bitter-lesson R3-05 kernel cleanup (`bl-del-k5`).

## Dead paths deleted

- `validateReplayRecipeEnvelope` (`src/server/proof-receipt.ts`, 0 callers) and its sole dependency
  `isKernelRecipeAllowedForSpecKind` + `KERNEL_ALLOWED_RECIPES_BY_SPEC_KIND`
  (`src/server/kernel/support/conversion-guards.ts`, test-only after the floor-recipe purge).
- `isPureJobOrHandleStubChain` (test-only; superseded by the live `isUnverifiedTargetProbeStub` gate,
  orphan ticket `BLK-P1-FLOOR-VERDICTS-CASCADE-ORPHANS`). Tests now pin the live predicate on the
  receipt-cited exchanges.
- `scripts/unwired-baseline.json` entries for both proof-receipt exports pruned.

## Drifted cross-tenant class lists unified

Three verifier-local lists disagreed on which vuln classes are cross-tenant:

| site                                      | old list                                            | drift                                                                                                      |
| ----------------------------------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `verifyReceipt` stub gate                 | `CROSS_TENANT_LABEL_RE`                             | missed `abac`, `cache_*`, `export_*`, `presign`, `cwe_639` (own-tenant readback cleared the stub gate: FP) |
| `verifyCompositeReceipt` `isCross`        | `CROSS_TENANT_CLASS_RES`                            | missed hyphenated `cross-tenant` (FN)                                                                      |
| `verifyReceipt` bare-collection GET guard | exact `bola\|idor\|cross_tenant\|cross_tenant_read` | missed `idor_*`, `bola_*`, `cross_tenant_*`                                                                |

All three now call ONE `isCrossTenantClass(cls)` exported from `conversion-guards.ts` (union of all
lists; `-`/`_` interchangeable). Every call site only tightens a gate when it matches, so widening
the union can only reject, never confirm.

## Guards

`tests/cross-tenant-class-predicate-parity.test.ts` (<1s): union coverage, identical rejection of an
own-tenant-only stub labelled `presign_leak` / `cache_bleed` on both kernels (with a `bfla`
discriminator proving the flag matters), own-tenant bare collection GET rejection for
`idor_collection` / `bola_list` / `cross_tenant_export`, and a static absence scan under `src/`.
