# C-BIND-2E-ORACLES-B: RBAC, protocol-state, query and tenancy oracles bind evidence (slice 2, audit ID ledger)

- Date: 2026-12-11
- Scope: control / denied-witness / arm operation selection in `intra-tenant-rbac.ts` `evaluateIntraTenantRbac`,
  `protocol-state.ts` `evaluateProtocolStateOracle` (JWT / CSRF / step-up controls, via `protocol-state-readback.ts`),
  `query-differential.ts` `evaluateQueryDifferentialOracle` and `tenancy-canary.ts` `evaluateTenancyCanary`, routed
  through `bindEvidence` (`src/server/kernel/support/evidence-binding.ts`); one additive primitive export
  (`operationBindingSuffix`); reject codes in `verify/leads/{refuted-reject-codes,reject-lattice}.ts`; the regenerated
  `scripts/kernel-manifest.json`; four entries pruned from `scripts/evidence-binding-baseline.json`. Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. Each site compared a pre-decoded `operationKey` string (or a local
  4-marker opaque list). A codec sentinel opId shared by both sides, or a body that repeats an operation-selector
  key (folded last-wins by the codec while a first-wins server routes on the shadowed value), therefore "bound" a
  control that names no single observed operation. Query-differential bound arms by method + path only.

## Audit IDs

| ID                                   | Surface                                                     | Defect (false positive)                                                                                                                                                   | Guard                                                                                                                                                                                                                                                                                                                                     |
| ------------------------------------ | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-2E-ORACLES-B                  | migration (4 evaluators)                                    | Local operation binding beside the shared primitive (dual path).                                                                                                          | Every site below calls `bindEvidence` (`operation` dimension); `tests/kernel-evidence-binding-coverage.test.ts` with the four baseline entries pruned.                                                                                                                                                                                    |
| C-BIND-2E-PROTOCOL-CONTROL-OPERATION | `protocol-state.ts` `controlOp` (was `sameOperation`, BH51) | The 4-marker local opaque list missed `gql:persisted:unknown`; a repeated `query` key was folded last-wins. JWT / CSRF controls that ran no observed operation confirmed. | Route parity (`sameRoute`: target, canonical query, no batch) stays local; operation identity goes through `bindEvidence` + `operationBindingSuffix`. Contradiction: `<oracle>_operation_unbound` (refuted); undecoded: `<oracle>_operation_unobserved` (flash_suppliable). Corpus `c13-fp-protocol-cbind2-control-operation-unobserved`. |
| C-BIND-2E-QUERY-ARM-OPERATION        | `query-differential.ts` arm binding                         | Arms were bound by method + path only. On one `/graphql` route, false arms that ran another root field diverged from true arms and confirmed `sqli_boolean`.              | Every arm binds the baseline's decoded operation: `operation_unbound` / `operation_unobserved`. Corpus `c13-fp-compute-query-cbind2-arm-operation-unbound` (FP + same-operation clean twin).                                                                                                                                              |
| C-BIND-2E-RBAC-ANON-CONTROL          | `intra-tenant-rbac.ts` anon denied-control selection        | `operationKey` string equality selected an anonymous 401 whose body repeated the GraphQL `query` key, so the denial proved nothing about the probe's operation.           | Selection requires a bound `operation`; none selected -> `missing_anon_denied_control` (flash_suppliable). Corpus `v10-intra-tenant-rbac-cbind2-anon-control-repeated-operation-key-fp`; clean twin `v10-intra-tenant-rbac-graphql-create-marker-swap-tp`.                                                                                |
| C-BIND-2E-TENANCY-DENIED-CONTROL     | `tenancy-canary.ts` `findDeniedControl`                     | Same as above for the cross-tenant denied control.                                                                                                                        | Selection requires a bound `operation`; none selected -> `missing_same_operation_denied_control` (flash_suppliable). Corpus `v10-tenancy-canary-cbind2-denied-control-repeated-operation-key-fp` + GraphQL clean twin `v10-tenancy-canary-cbind2-graphql-denied-control-tp`.                                                              |

## Notes

- Every new FP pin confirms on the pre-migration kernel and rejects after it; each clean twin confirms on both.
- Existing pins `c13-fp-protocol-bh51-control-operation-unbound`, `c13-fp-protocol-r305-bh51-opaque-operation-sentinel`
  and `c21-r305-stepup-graphql-cross-op-fp` still reject. Their pinned `expectedRejectedBy` moved from
  `*_target_mismatch` to the shared-mapper codes (`*_operation_unbound` for a decoded other operation,
  `*_operation_unobserved` for an ambiguous document). A route or query mismatch still rejects as `*_target_mismatch`.
- Not migrated (stay in the baseline, residual): `oob-custody.ts` `evaluateOobCustody` and `timing-dose.ts`
  `evaluateTimingDose`. Their inputs carry no recorded request: `OobCarrierArm` has origin / method / `pathTemplate` /
  `carrierSlot` only, and `TimingDoseTrial` has seq / dose / latency / carrier args. No dimension of `bindEvidence`
  can be evaluated, so a call would be hollow wiring (seam R1). Follow-up: the host adapters
  (`verify/inline/non-authz-dispatch.ts`, prove OOB / timing settlement) must forward each arm's recorded request plane
  (`pathAndQuery`, headers, body) into these inputs; then bind inert control vs probe (OOB) and every trial vs the first
  (timing) on `operation` + `requestPlane`.
- Left as local checks (not 1:1 with a primitive dimension; follow-up): principal checks that require DIFFERENT
  principals or read host persona / fingerprint fields (`credParity`, `sameCred`, protocol `fingerprint`), the
  tenancy `sameRequestPlane` (also compares credential headers, host, accept, accept-language and query conflicts),
  the RBAC public-operation veto (a veto must not be narrowed: that is the permissive polarity), and readback
  `sameConcreteTarget` object checks. Migrating them needs additive primitive dimensions (distinct principal, strict
  request plane), out of this slice.
- Query-differential: an arm without a recorded origin binds as the empty origin, the same on every arm (the input
  contract keeps `origin` optional). A mix of present and absent origins is a contradiction.
