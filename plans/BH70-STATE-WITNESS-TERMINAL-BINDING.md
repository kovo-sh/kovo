# BH70 bug hunt: state-witness readbacks and ablation rescues bind to the terminal (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/kernel/invariants/state-witness.ts` (`isReadbackBoundToTerminal`, `verifyStateTransitionWitness`).
  This is a confirmation-kernel change, so the R3-05 lane applies. `v8-oracle-families.ts` (`findPreMutationDeniedControl`
  / `selectAblationControls`) and `v8-oracle-hydrate.ts` are leased by in-flight BH61/BH62 and stay untouched.
- Framing: defensive verification-kernel QA. A post-mutation readback or ablation control counts only when it is bound
  to the terminal's object, operation and principal. Clean twins stay confirmed (`0` FP, `0` FN on the clean path).

## Audit IDs

| ID                                             | Surface                                                      | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                        | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ---------------------------------------------- | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH70-STATE-WITNESS-TERMINAL-BINDING (readback) | `isReadbackBoundToTerminal` (`readback-not-bound-to-object`) | `hasBracketingBaselineDelta` alone bound any later read whose same-route/method/actor baseline changed, with no check against the terminal's object, route or family. Examples: a nonce-bearing HTML page (its text always differs), a self-profile an upstream hop rewrote, or an activity feed that moved. Each became `postMutRb` and lifted the stub / own-tenant / `dual_tenant_abac` (`foreignData \|\| postMutRb`) gates for a terminal with no effect. | A baseline delta alone binds nothing. Reads of the terminal's object bind through object binding (`isReadbackOnTerminalObject`). A route-family relation is not enough: `routeFamilyBinds` also admits parent routes (`GET /api`, a scope collection), so admitting it again would undo the object guards (R3-05 review). Outside cross-tenant classes, the delta still binds an aggregate quantity read (`isAggregateQuantityDelta`): every same-request baseline equals the readback once every JSON number is masked, so only quantities changed. This keeps the economic balance witness that its own oracle verifies (C-BIND-2C residual). It uses the same single baseline selector (`preProbeBaselineFingerprints`) with a masked state slice. A text page or a changed string or shape never counts. |
| BH70-STATE-WITNESS-TERMINAL-BINDING (ablation) | `verifyStateTransitionWitness` 2xx-ablation rescue           | When a cited ablation returned 2xx, the host-selected pre-mutation denial (`findPreMutationDeniedControl`) set `validAblation` and `continue`d before the BH50 operation check (`protocolOperationsAgree`) and the anonymous-toHop principal check. A denied `adminAuditLog` GraphQL control rescued a `getDoc` toHop, and a credentialed persona's 403 rescued an anonymous public read.                                                                      | One operation check (`opMismatch`) and one principal check (`principalErr`) now serve both the cited-denial path and the rescue path. A rescue candidate that fails either one is added to `excludedIds` and selection reruns, so a later bound denial still rescues (no FN). Selection stops when no candidate is left.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

## Pins

- Corpus (FP, each confirms on main and rejects after the fix at `terminal_impact/terminal_impact_unproven`):
  - `bh70-composite-readback-unrelated-feed-baseline-delta-fp`: the C-BIND-2C activity-feed FP plus a pre-terminal
    baseline of the same feed (a new event moved it).
  - `bh70-composite-readback-nonce-page-baseline-delta-fp`: an HTML dashboard carrying a per-request form nonce.
  - `bh70-composite-readback-cross-tenant-quantity-delta-fp`: a cross-tenant class whose only readback is the
    caller's own numeric-only usage counter (the cross-tenant class gate).
  - Review round (independent `claude-opus-5-5` R3-05 session; the first draft also bound route-family deltas):
    `r305-bh70-composite-readback-shared-graphql-announcements-delta-fp` (a shared GraphQL list that gained an
    entry, cross-tenant class), `r305-bh70-composite-readback-ancestor-route-nonce-page-delta-fp` (the nonce page
    on the ancestor `GET /api`) and `r305-bh70-composite-readback-ancestor-orgs-collection-xt-delta-fp` (the
    caller's own org list, an ancestor scope collection). Each confirms on main and on the first draft.
  - Final review (fresh `claude-opus-5-5` R3-05 session, APPROVE):
    `r305-bh70-review2-composite-readback-same-family-sibling-written-value-delta-fp`. Under a non-cross-tenant
    class, a sibling object in the terminal's own route family (the caller's own project settings) moves to the exact
    value the terminal wrote. Neither a route-family relation nor the written value turning up on another object
    binds. It confirms on main.
  - Review 3 (fresh `claude-opus-5-5` R3-05 session, APPROVE):
    `r305-bh70-review3-composite-readback-mixed-boolean-quantity-delta-fp`. Under a non-cross-tenant class, the
    caller's own preferences read moves a numeric counter and also flips a boolean. The quantity mask hides only
    numbers, so a mixed delta is no aggregate quantity read. It confirms on main. A numbers-only twin of it still
    confirms at HEAD: that is BH70-R1 below.
- Corpus TP clean twins (confirm before and after): `cbind2c-composite-post-mutation-readback-object-tp`, and the
  economic balance cases (`race-conserved-balance-tp` and siblings).
- Unit pins:
  - `tests/state-witness-readback-terminal-binding.test.ts`: a nonce page (any class), a string-delta self-profile
    (any class), a numeric self-profile under a cross-tenant class, and ancestor routes (`/api`, `/api/v1`, a scope
    collection) all reject. Clean twins: a terminal-object read (cross-tenant) and an aggregate balance delta
    (non-cross-tenant) still bind.
  - `tests/state-transition-ablation-operation-binding.test.ts`: a pre-mutation denial of another decoded GraphQL
    operation and a credentialed denial for an anonymous toHop no longer rescue a 2xx ablation. Clean twins: a
    same-operation denial still rescues even when an earlier other-operation denial is selected first (exclusion
    retry), and so does an anonymous denial for an anonymous toHop.
  - `tests/impact-step-object-binding.test.ts`: the old "same-route pre-terminal baseline delta" clean twin bound an
    unrelated feed for a cross-tenant terminal. It now rejects, an ancestor-route delta rejects, and an aggregate
    quantity twin (non-cross-tenant) binds.
  - `tests/v9-formal-microkernel.test.ts`: the canonical-order fixture's readback was an unrelated project read cited
    for a webhook terminal. It is now an aggregate balance read, and the verdicts are unchanged. Verdict flip in the
    R3-05 #34 decoy-anchor test: a moved baseline of the parent resource of a sub-action anchor (`POST .../stars`)
    no longer binds. C-BIND-2C already rejects that parent read unless the terminal returned the record, and the
    baseline delta was the way around it.
- Signature moves (`proof_receipt/impact:oracle_disagreement` -> `...:terminal_impact_unproven`, the proof-receipt
  stub veto now fires as well): `c13-fp-protocol-bh51-control-operation-unbound`,
  `c13-fp-protocol-cbind2-control-operation-unobserved`, `c13-fp-protocol-r305-bh51-opaque-operation-sentinel`,
  `c21-rbac-tenant-admin-no-sibling-guard-fp`, `c21-rbac-tenant-admin-self-pref-fp`,
  `r305-c32-fp-t2d-422-validation-sibling-denial`, `r305-c32-review-c49-401-in-session-stepup-fp`,
  `r305-c32-review-c49-401-redirect-reauth-fp` and `r305-c32-review-c49-401-unattested-custom-carrier-fp`. Their
  readbacks were bound only by a baseline delta.

## Notes

- Ablation items have no corpus pin. The composite's other `state_transition_binding` gates mask the rescue path, so
  they are pinned at the witness boundary (`verifyStateTransitionWitness`), as in BH50.
- Residual (ticket BH70-R1, out of lease): outside cross-tenant classes, any read whose numbers alone moved still binds
  as a quantity delta. Examples: an API-usage counter, an unread or view count, a numeric field of a shared GraphQL
  read. This includes `broken_access_control`, which `isCrossTenantClass` treats as non-cross-tenant even with a
  CWE-639 label, so the residual covers the most common access-control class, not only economic terminals (R3-05
  review controls confirm at HEAD). Only the economic oracle
  verifies an aggregate read soundly. The fix is to plumb an economic-family flag into `StateWitnessInput` from
  `composite-receipt.ts` (0 lines of headroom) and `proof-receipt.ts`, so the quantity relation runs only for economic
  terminals. An explicit `oracleFamily: dual_tenant_abac` under a non-cross-tenant class is covered only by that
  quantity gate until then.
- TP-loss risk (fail closed by design, ticket BH70-R2): on a shared-endpoint transport (GraphQL, RPC) a stub-ack
  mutation's feed readback that carries no entity id no longer binds through a baseline delta (BH50: the shared path
  never addresses the object). A future relation could treat "the readback's delta carries a value only the terminal's
  request wrote" as object binding. That needs its own review.
- BH70-R1 priority (final review): a global non-volatile counter (a status `queue_depth`) under
  `broken_access_control` also binds, so R1 goes first in the follow-up queue.
- TP-loss risk (final review): under a cross-tenant class, a cross-route read of the victim's balance with a numbers-only
  delta no longer binds. It matters only when the terminal is a stub, own-tenant-only or `dual_tenant_abac`.
- TP-loss risk: a cross-route balance read whose delta is not numbers alone (money as JSON strings such as `"12.50"`,
  a new ledger row, a `last_txn` id) needs object binding. No corpus or unit TP depends on it
  (`race-conserved-balance-tp` and the economic unit suites still confirm). The same holds for any read of a REST
  terminal that is not object-bound, such as a parent route of a sub-action terminal.
