# BH50 bug hunt: baselines, readbacks and state witnesses bind operation and object (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/kernel/invariants/crypto-forgery.ts` (`preProbeBaselineFingerprints`, `isReadbackBoundToTarget`,
  `isBoundReadbackDelta`) and `src/server/kernel/invariants/state-witness.ts` (`verifyStateTransitionWitness`).
  This is a confirmation-kernel change, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A baseline, readback or ablation control counts only when it is bound
  to the claim's operation, object and principal. A route family or endpoint match alone is never enough. Clean
  twins stay confirmed (`0` FP, `0` FN on the clean path).

## Audit IDs

| ID                                               | Surface                                                                                 | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                    | Guard                                                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------------------ | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH50-BASELINE-READBACK-WITNESS (baseline)        | `preProbeBaselineFingerprints` -> `hasBracketingBaselineDelta` / `isBoundReadbackDelta` | A baseline was matched only on origin, method, actor and `canonicalReadbackRouteKey`, which is path and query only and ignores the request body. On a GraphQL or JSON-RPC endpoint, a read of any operation therefore became the baseline of any other read. A missing same-operation baseline then looked like a persisted delta: op X read, a mutation that never landed, op Y readback. | A baseline must also be the same decoded read (`sameReadRequest`): the shared `protocolOperationsAgree` on the decoded requests, an equal `opId`, and an equal key-sorted request body (GraphQL query text, variables and operation name; RPC params; body-addressed REST reads). No request member is dropped, because any member may address the object.           |
| BH50-BASELINE-READBACK-WITNESS (readback object) | `isReadbackBoundToTarget`                                                               | The route-family check (exact or parent/child, no `:id` conflict) returned true before the entity-id check ran. A single-endpoint transport has no `:id` segments, so any readback on `/graphql` was bound to any target.                                                                                                                                                                  | Route-family binding now applies only when both exchanges decode as REST (`routeFamilyBinds`, extracted unchanged). On a multiplexed transport, only the target's exact entity id binds. The sole-writer veto in `isBoundReadbackDelta` keeps the wider route-or-entity binding, so the veto can only get stronger.                                                  |
| BH50-BASELINE-READBACK-WITNESS (ablation)        | `verifyStateTransitionWitness` (non-2xx cited ablation)                                 | A cited denied ablation was accepted without checking method, non-auth query or decoded operation against the toHop. The canonical `selectAblationControls` checks all three. Also, on the non-logical-fallback path, an ablation with a null actor skipped the principal check for an authenticated toHop.                                                                                | The cited ablation must match the toHop's method, `canonicalNonAuthQuery` and decoded operation (`protocolOperationsAgree`); otherwise it is skipped with diagnostic `operation_mismatch`. For an authenticated toHop, `sameCredIdentity` now always applies. An anonymous 401 proves only that authentication is required, so it is never a principal-bound denial. |

## Pins

- Corpus (FP, confirms on main, rejects after the fix): `bh50-gql-readback-other-operation-baseline-fp`. This is a
  GraphQL two-persona write IDOR whose only baseline is another operation (`ListTags`) on `/graphql`. It now rejects
  at `terminal_impact/terminal_impact_unproven`.
- Corpus (TP clean twin, confirms before and after): `bh50-gql-readback-same-operation-baseline-tp`. Here the
  readback has a same-operation, same-argument baseline.
- Unit pins:
  - `tests/kernel-readback-baseline-operation-binding.test.ts`: other-operation baseline, same operation on another
    object, and a same-operation clean twin.
  - `tests/kernel-crypto-readback-single-endpoint-binding.test.ts`: an unrelated GraphQL query is unbound; an
    entity-id twin binds; REST family binding is unchanged.
  - `tests/state-transition-ablation-operation-binding.test.ts`: DELETE ablation for a GET toHop, query-shifted
    ablation, and an anonymous 401 for an authenticated toHop; a same-credential GET clean twin still verifies.

## Notes

- The readback-object and ablation items have no corpus pin and are pinned at the primitive boundary instead.
  - Readback object: the victim-setup path already requires a minted-id token in non-REST readbacks. The crypto
    scope path rejects a `/graphql` replay at `same_principal_not_replay` before `persistedImpact` matters. No
    Mode-B GraphQL TP exists to derive a pin from.
  - Ablation: per the held proof, end to end the composite still rejects at `terminal_impact` (method mismatch,
    anonymous 401 for an authenticated terminal), so the witness defect is masked there.
- Residual (out of scope): request-header-dispatched operations (method-override or RPC-target headers) are not part
  of `sameReadRequest`. Choosing identity headers without a wordlist (seam rule R2) needs host-attested dispatch facts.
