# BH40 bug hunt: authorization impact controls bind to the claim object (audit ID ledger)

- Date: 2026-12-10
- Scope: `src/server/oracle-invariants.ts` (`assessAuthorizationImpact`, `assessReadDisclosure`) and a new shared
  predicate, `controlTargetsClaimObject`. This is a confirmation-kernel change, so the R3-05 review lane applies.
- Framing: defensive verification-kernel QA. Bug-hunt 3c091159d, class `control-not-bound-to-object`. The same class
  recurred earlier in proof-receipt `conservedBalance` (BH32). A control on the same route family as the claim proves
  nothing about the claim object.

## Audit IDs

| ID                          | Surface                                                               | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH40-CONTROL-OBJECT-BINDING | `assessAuthorizationImpact` (mutating branch), `assessReadDisclosure` | (1) `crossTenantControlRead` was true for any other-tenant 2xx read in the probe's route family (`relatedRoute` folds ids). That one flag skipped the authenticated-peer-denial guard and the protected-field requirement. So a tenant-a member editing its own document, next to a tenant-b read of the tenant-b member's own document (or own listing), confirmed as cross-tenant impact. (2) The read-disclosure "another principal" differential accepted a control by any other handle, on any object. In a single-tenant app, a peer's read of a sibling note id let field names alone (`title`, `body`) confirm disclosure. The same path is reachable through verify-claims `implicitReadDisclosure`. | One shared predicate, `controlTargetsClaimObject(control, target)`. It is true only for (a) the same normalized concrete target (path plus sorted query), (b) an item read on a concrete path prefix of the target, where the item serves the id in its own last segment and the target is at most one action segment below it (`/cases/3` binds `/cases/3/assign`), or (c) a parent listing directly above the target that serves the target's last segment as a resource id. A container read (`/projects/p` for `/projects/p/docs/d`) and a route-family match never bind. Mutating authorization claims count a cross-tenant control read only when it binds the written object. Read-only claims keep the route-family entry into the strict cross-tenant read branch: that branch binds the victim record itself (`crossTenantReadBindsVictimRecord`, same-route reference, publicness), and the default read path is weaker. In `assessReadDisclosure`, both the other-principal differential and the cross-tenant control read now require that predicate. |

## Pins

- Rejecting FP corpus pins. Each confirms on main through `evaluateClaims` and rejects after the fix:
  `tests/parity/corpus/bh40-authz-own-edit-unrelated-tenant-read-fp.json` and
  `tests/parity/corpus/bh40-read-disclosure-sibling-object-control-fp.json`.
- Unit pins with clean twins: `tests/authz-cross-tenant-control-object-binding.test.ts` and
  `tests/read-disclosure-control-object-binding.test.ts`.
  - Rejects: a sibling-object read, the other tenant's own listing, and a container ancestor.
  - Still confirm: a same-object readback by the other tenant, a parent listing that serves the id, and an item read
    above a single action segment.

## Notes

- The held proof branches (`agents/bh-proof-3c091159d-2` / `-3`) were not present locally, so the reproducing tests
  were re-authored from the item scenarios. Both failed on main before the fix.
- Object binding applies to cross-tenant reads only through the mutating claim object. Binding read-only claims too
  would send cross-tenant read claims out of the strict cross-tenant branch into the default read path, which confirms
  the public-item shape pinned in `tests/v7-publicness-oracle.test.ts`. That would be a new FP. The weaker
  default read path, where foreign tenant values plus an unrelated control can confirm, is a residual. It is out of
  scope here; ticket a follow-up.

## R3-05 independent review (claude-opus-5-5)

- The diff only narrows. `controlTargetsClaimObject` replaces `relatedRoute`, or is added as an extra conjunct, at
  every call site. In each case a false result falls back to a stricter branch: the authenticated-peer-denial or
  protected-field requirement for writes, and the same-tenant secret-field-only rule for reads.
- A residual near-miss (pre-existing on main): a write's other-tenant control _targets_ the written object but does not
  _bind it to that tenant_. In the case, the tenant-b member reads a shared tenant-a document that the tenant-a member
  then edits. The served record is scoped only to tenant-a, yet it counted as a cross-tenant victim read. The fix adds
  one conjunct in `isCrossTenantVictimRead`: for mutating probes, a control whose record is scoped to the prober's own
  tenant (`responseScopedToOwnTenant` from the publicness kernel) is not a victim read. The inline BH40 comment was
  folded into this note to stay within the `oracle-invariants.ts` size baseline.
- Pin: `tests/parity/corpus/bh40-r305-authz-own-edit-shared-own-tenant-object-read-fp.json` (confirms on main and on the
  unreviewed BH40 head, rejects after the fix), plus a unit pin in
  `tests/authz-cross-tenant-control-object-binding.test.ts`.
