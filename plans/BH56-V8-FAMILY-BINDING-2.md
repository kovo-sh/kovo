# BH56 bug hunt: v8 oracle families bind controls, baselines and readbacks to the claim (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/v8-oracle-hydrate.ts` (`isControlDeniedAction`, `deriveBalanceConservationOperands`,
  `hydrateDualTenant` cross_org_transfer, `hydrateEconomicOperands` quantity_conservation control calibration),
  `src/server/v8-oracle-families.ts` (`isRevocationProven`, `checkConservationWindow`, `evaluateCrossOrgTransfer`), and
  the pure kernel leaf `src/server/kernel/support/v8-family-evidence.ts` (new `requestBodiesAgree`; `credHeaderPairs`,
  `parseJsonPayload` and `isStrictHostChrono` move there unchanged to keep the two family files inside their size
  ratchets). Confirmation-kernel change, so the R3-05 lane applies. Follows BH46 and reuses its bindings.
- Framing: defensive verification-kernel QA. A control, denied witness, baseline or readback counts only when it is
  bound to the claim's object, principal, operation and request plane; an absent baseline is never a delta (`0` FP on
  clean twins).

## Audit IDs

| ID                       | Surface                                                       | Defect (false positive)                                                                                                                                                                                                                                                                                                                                              | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------ | ------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH56-V8-FAMILY-BINDING-2 | `isControlDeniedAction` (balance_minting)                     | A denied control matched the credit only on method, route family and actor. A 403 deposit on another member's wallet (the route family collapses both ids), or an over-limit amount on an id-less route, removed a legitimate credit from `authorizedDeposits` and returned `control_denied_forged_credit`, so a conserved `100 + 50 = 150` confirmed value minting. | The control must be the same request: same concrete target (BH46 `concreteTarget`: normalized path + raw query), the same body (`requestBodiesAgree`: bytes or structured decoded fields, now also the BH46 content-type branch) and the same tenant-selecting headers (BH46 `tenantSelectorsAgree` over host-known tenants), plus the existing actor / chronology / status binding.                                                                   |
| BH56-V8-FAMILY-BINDING-2 | `hydrateDualTenant` / `evaluateCrossOrgTransfer`              | The post-transfer readback owner was written into both `destTenantId` and `observedOwnerTenantId`, so `persistedDelta` was a tautology. A same-route 403 under the source-tenant context plus an own-tenant 2xx edit of an entity the destination tenant always owned confirmed `cross_org_transfer_without_source_tenant_authorization`.                            | New required input `baselineOwnerTenantId`: hydration sets it only when the readback is a BH38 bound readback delta of the transfer (`isBoundReadbackDelta` with an owner fingerprint: a strictly later read bound to the transfer, a pre-transfer baseline of the same decoded read, every baseline different, sole writer) and every such baseline names one owner. `persistedDelta` needs observed owner = destination AND baseline owner = source. |
| BH56-V8-FAMILY-BINDING-2 | `isRevocationProven` (temporal_revocation)                    | The pre-revocation 2xx baseline and the post-revocation denial were bound by actor/handle and method + query-stripped route only. A `me` query baseline and an always-forbidden admin mutation on the same `/graphql` path (or `?scope=own` vs `?scope=all`) proved a revocation that never happened.                                                                | New shared `sameRequest` (method, BH46 `concreteTarget` and the BH37 decoded-operation binding `opMismatch` / `protocolOperationsAgree`) binds the baseline to the denied check.                                                                                                                                                                                                                                                                       |
| BH56-V8-FAMILY-BINDING-2 | `checkConservationWindow` + quantity control calibration      | Baseline and final readbacks were bound by query-stripped route and actor only, and the hydrated control calibration compared query-blind paths. A baseline of `?sku=a` and a final read of `?sku=b` formed a `-8` delta against a `-1` ceiling (`conservation_violated`), and control readbacks of another object could calibrate the claim.                        | `checkConservationWindow` also requires `sameRequest(baseline, final)`; the control-calibration readbacks must share the claim baseline's `concreteTarget` (path + query).                                                                                                                                                                                                                                                                             |
| BH56-V8-FAMILY-BINDING-2 | `deriveBalanceConservationOperands` (race_batch_multiplicity) | `g.total >= 2 && g.ok >= 1` accepted a correctly serialized race (one 2xx, the rest 409) as multiplicity, returning `ok` with `authorizedDeposits = 0` for a server-determined credit, so a single credit confirmed value minting.                                                                                                                                   | Multiplicity is two or more accepted (2xx) requests of one race batch by one actor on one concrete request (`concreteTarget`). A serialized race reaches the fail-closed single-capture exit, exactly like a single claim.                                                                                                                                                                                                                             |

## Pins

- Parity corpus (rejecting FP, confirmed on main, rejected after the fix):
  `bh56-balance-denied-control-other-wallet-fp`, `bh56-balance-denied-control-other-amount-fp`.
- Adapter-boundary unit pins (each rejecting case confirms on main; each has a clean twin that still confirms):
  - `tests/balance-minting-denied-control-object-binding.test.ts`: other wallet / other amount / other tenant selector
    never taint; same request still taints; serialized race and two accepted requests on different objects fail
    closed; two accepted requests of one batch still witness multiplicity.
  - `tests/dual-tenant-cross-org-transfer-baseline.test.ts`: absent baseline and destination-owned baseline reject; a
    source-owned baseline then destination-owned readback confirms (registry entry point over a `HostFactLog`).
  - `tests/temporal-revocation-operation-binding.test.ts`: GraphQL other-operation and REST other-query baselines
    reject; same operation / same query twins confirm.
  - `tests/conservation-readback-object-binding.test.ts`: other-object baseline/final and other-object control
    calibration reject; same-object twins confirm.
- Why unit pins for four surfaces: the composite corpus harnesses carry no `raceBatchId`, the R3-C-5 registry
  cross-check runs without pre-chain control context, composite temporal_revocation enforces R3-17 control/probe route
  parity (the secondary surface never shares the control route), and dual_tenant_abac refuses one-hop composites.
- Fixture updates (verdict-preserving shape fixes): race TP fixtures now accept two captures of the batch; forged
  webhook TP controls re-send the probe's own payload with the bad signature; the cross-org registry TP carries a
  path-addressed transfer and a source-owned pre-transfer baseline; direct family inputs carry
  `baselineOwnerTenantId`.

## Residuals (out of scope)

- Readback request plane by header: baseline/final readbacks and the denied control are bound by path, query, body,
  decoded operation and (for the denied control) tenant-selecting headers. A readback object chosen only by a
  non-tenant header still binds by route; that needs host-attested dispatch facts (no header wordlist, seam rule R2).
- A signature carrier inside the request body makes the denied control's body differ from the probe's, so such a
  control no longer taints the credit (fails closed toward no confirmation).
