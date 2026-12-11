# BH43 bug hunt: tenancy write after-read binds the mutation canary to the target object itself (audit ID ledger)

- Date: 2026-12-10
- Scope: the `tenancy_canary` write-mode after-read binding (`kernel/oracles/tenancy-context-swap.ts`
  `objectBoundCanary`, with `hasAnyRecordId` exported from `kernel/oracles/tenancy-secondary-fk.ts`). Both are
  confirmation-kernel files, so the R3-05 lane applies.
- Framing: defensive verification-kernel QA. A cross-tenant write is evidence only when the attacker's mutation canary
  lands on the victim object, not on a child record the attacker was allowed to create (`0` FP on clean twins).

## Audit IDs

| ID                        | Surface                                                 | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                 | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH43-TENANCY-ANON-CONTROL | `objectBoundCanary` (write after-read, seed collection) | `objectBoundCanary` accepted the canary anywhere in the subtree of the record whose id matched the victim id. A login-gated child create on the victim object (attacker 201, anonymous 401 as the control) embeds the new child record in the victim's after-read, so write mode confirmed a cross-tenant write on an app that lets any signed-in user add a child (for example a comment or question). | The canary must sit on the record itself: the walk descends through id-less containers, arrays and same-id wrappers, and never into an embedded object that carries a different record id (`hasAnyRecordId && !hasOwnId`). Pins: `tests/tenancy-canary-write-anon-control-subtree.test.ts` and corpus `bh43-tenancy-write-child-create-subtree-canary-fp` (confirm on main, reject with `mutation_canary_not_in_bound_object` after the fix). Clean positives: direct overwrites, id-less nested containers, scalar arrays, and same-id wrappers still confirm. |

## Notes

- The tenancy/witness/prove-host sweep (111 test files, 1366 tests) shows no verdict change beyond the new pins.
- Not done here (needs a wider lease and sign-off): the brief also asked that an anonymous denial never be the
  sole write/delete denied control in `findDeniedControl`. Doing that flips about 100 TP assertions in 22 test files
  (mostly outside this lease, including the real prove-host tenant choreography). Host choreography supplies only
  anonymous controls, and 2-tenant runs have no third tenant to deny, so cross-tenant write recall would drop to
  zero. It needs a choreography change that records a denied third-tenant (or other-principal) control on the
  probed object first. Track it as a follow-up.
- Residual (outside the oracle): the generic proof-receipt `bola` path (`verifyReceipt`, persisted field delta)
  still confirms the child-create corpus transcript when it is fed as a plain receipt. The parity pin routes the case
  through `tenancy_canary` (`TENANCY_PINS`) and carries no `proofReceipt` block, so `path-parity` skips it.
- R3-05 review (claude-opus-5-5): the id-based skip alone still confirmed three child-create shapes: a child whose
  integer id collides with the parent id, an id-less child, and a child keyed by a non-`ID_KEY_RE` id (`questionId`). All
  three sit as object elements of an array field, so `ownCanary` now treats object elements of arrays as sub-records.
  Pins: corpus `bh43-r305-tenancy-write-child-id-collision-fp` (confirms before the review fix) and the array-child twin
  in `tests/tenancy-canary-write-anon-control-subtree.test.ts`. Known residual: a same-id embedded child under a plain
  object field (`latest: { id: <parent id>, ... }`) is structurally the same as a same-id wrapper and still confirms.
