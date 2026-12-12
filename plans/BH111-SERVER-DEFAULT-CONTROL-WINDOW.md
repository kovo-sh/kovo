# BH111 bug hunt: server-defaulted audience controls bound to the probe's own state (audit ID ledger)

- Date: 2026-12-11
- Scope: `serverDefaultedEnums` in `src/server/kernel/oracles/tenancy-visibility.ts` (C26 server-defaulted audience
  strip feeding the `victim_anchor_public_or_shared` veto in `tenancy-canary.ts`). Confirmation-kernel change, so the
  R3-05 lane applies.
- Framing: defensive verification-kernel QA. A denial that lets the kernel treat a server default as private must
  witness the object state the probe actually read (`0` FP on clean twins).

## Audit IDs

| ID                                  | Surface                                                     | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ----------------------------------- | ----------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH111-SERVER-DEFAULT-CONTROL-WINDOW | `serverDefaultedEnums` anon / authenticated-outsider credit | The anon-401 and outsider 403/404 controls that strip a server-defaulted audience enum were taken from any same-target exchange after the anchor. There was no bound at the probe, so a denial seen after the owner deleted or privatized the object counted as proof that the default was private. On a clean app whose default means "any signed-in user", that post-mutation outsider denial lifted the `victim_anchor_public_or_shared` veto and confirmed a cross-tenant read. | A crediting denial must witness the probe's own state. It either precedes the probe (host order via `precedes`; the anchor -> probe window decides), or no committed-or-uncertain mutation (`mutationMayHaveCommitted`) lies between the probe and the control (`mayLieInWindow`, which fails closed when host stamps are partial). A mutation counts when it hits the probed object (same path or a sub-path), comes from the victim tenant, or comes from an unattributed actor. This is the same window rule as the BH90 `probeStateBound`. Anon or outsider successes still veto from anywhere in the transcript. Pins: `tests/tenancy-server-default-control-window.test.ts` plus corpus `bh111-fp-tenancy-server-default-post-probe-{delete,privatize}-outsider-denial`. All of them confirm on main and reject with `victim_anchor_public_or_shared` after the fix. The clean twin (no owner mutation) still confirms. |

## Notes

- `serverDefaultedEnums` cannot import `bindEvidence`. The import closes a module cycle (`evidence-binding` ->
  `tenancy-secondary-fk` -> `tenancy-visibility`), and the existing `composite-terminal` TDZ then fires at load
  (`DUAL_TENANT_ABAC_MODES`). The controls are already bound to the probe's operation by `sameConcreteTarget`: same
  `operationKey`, path and query, and the same body off REST. So the fix binds the time window only.
- Residual (out of lease): the window reuses `probeStateBound`'s rule but not its code. `probeStateBound` lives in
  `tenancy-canary.ts` and keys exact-object mutations on the victim id. To hoist one shared predicate, both files must
  be leased together. Here the exact-object test is path-based, and victim-tenant or unattributed mutations count
  regardless of path.
- R3-05 review (claude-opus-5-5): the window missed a committed-or-uncertain mutation by a third named tenant that
  addresses the probed object only by id (request body, query, args or an alias route), e.g. a `202` async archive
  job. The outsider denial seen after that job still stripped the default and confirmed. Fix: such a mutation also
  counts when it references a probed-object id. The id is a probe path / query token that the anchor response echoes
  as a scalar. If no id resolves, every committed-or-uncertain mutation counts (fail closed). Pin: corpus
  `bh111-r305-fp-tenancy-server-default-third-tenant-body-id-mutation`, plus the unrelated-object twin in
  `tests/tenancy-server-default-control-window.test.ts`, which still confirms.
- Pre-merge review P1 (runtime-caps R3): `probedObjectIds` walked the anchor with an invented fixed depth and no
  truncation signal, so a shallow decoy token could resolve while the real id sat beyond the walk and a third-tenant
  mutation naming only that id fell outside the window. Fix: the walk runs on `walkJsonBounded` (registered
  `KERNEL_JSON_WALK_MAX_*` ceilings), and a ceiling hit returns unresolved (`null`), so every committed-or-uncertain
  mutation counts. Pins: corpus `bh111-r305-fp-tenancy-server-default-deep-id-shallow-decoy` (depth-9 id behind a
  shallow decoy; today the victim-object binder shares the depth-8 horizon and rejects first), plus the node-ceiling
  seam test in `tests/tenancy-server-default-control-window.test.ts` (confirms the strip on the old walk, `null` after).
  Residual (out of lease): `collectDefaults`, `innermostCanaryObject` and `subtreeContainsCanary` still use hand-rolled
  depth-8 horizons. They fail closed or reject today, but they should move to `walkJsonBounded` in their own stream.
- R3-05 delta review (claude-opus-5-5): resolving the id only from tokens the anchor echoes was still incomplete. A
  literal `+` in the probe path segment was form-decoded to a space (padded `char(n)` ids behaved the same), so only a
  shallow decoy token resolved, a third-tenant body-id job fell outside the window, and the read confirmed (reachable
  on HEAD and before the walk change). The deeper bounded walk also let a depth-9 decoy resolve where the old walk
  failed closed. Fix: `serverDefaultedEnums` takes the oracle-bound `victimId` (required) and always includes its raw
  spelling in the ids. A `null` victim id or a walk ceiling hit counts every committed mutation. Pin: corpus
  `bh111-r305b-fp-tenancy-server-default-plus-id-shallow-decoy`. Its unrelated-object twin (`fld+000000`) still
  confirms.
- R3-05 delta re-review (claude-opus-5-5, BLOCK): even with the bound `victimId`, a third-tenant job naming the object
  by a sibling identifier (`uuid`, slug, alias route) or a case variant still fell outside the window, and the read
  confirmed (also on main). This was the third id-spelling patch on the same window, so the failure class is fixed at
  the source instead: request text never proves that a committed mutation spares the probed object. Fix: every
  committed-or-uncertain (`mutationMayHaveCommitted`) non-read exchange between probe and control, by anyone, voids
  a post-probe crediting control. `probedObjectIds`, `mutationRefsId` and the `victimId` parameter are deleted, which
  also retires the walk the runtime-caps P1 flagged. Controls that precede the probe and refused (uncommitted)
  mutations are unaffected. Trade-off: a post-probe control after an unrelated committed mutation no longer credits
  the C26 strip (true-positive cost only on that path; `0` parity TP losses). Pin: corpus
  `bh111-r305c-fp-tenancy-server-default-sibling-uuid-alias-mutation`. Refused-mutation twin in
  `tests/tenancy-server-default-control-window.test.ts` still confirms.
- R3-05 final-window review (claude-opus-5-5, BLOCK): a pre-probe control was credited outright on the claim that the
  read-mode anchor -> probe window decides, but that window (`tenancy-canary.ts`) only vetoes exact-id mutations. An
  owner archive-by-uuid, then an outsider 404, then a restore-by-uuid before the probe confirmed (also on main). Fix:
  the window is symmetric. A committed-or-uncertain mutation between a control and the probe voids the control in
  either order. It is also anchored: a crediting control must be sent after the anchor completed (`precedes`). Success
  vetoes stay unbounded. Pins: corpus `bh111-r305d-fp-tenancy-server-default-pre-probe-control-alias-archive-restore`,
  plus the pre-probe clean twin in `tests/tenancy-server-default-control-window.test.ts`.
  Residual (shared primitives, out of lease, same assumptions as BH90 `probeStateBound`): `mutationMayHaveCommitted`
  treats every 4xx as uncommitted, so a 409/422 with side effects slips through. `isReadOperation` trusts method
  semantics, so a side-effecting GET doesn't count.
- R3-05 symmetric-window review (claude-opus-5-5): SIGN-OFF. No reachable false-confirm inside the window, and the
  diff only tightens. Two residuals, both out of lease and shared with BH90 `probeStateBound`, need their own tickets:
  - A host send that throws (timeout, abort, reset), or a dropped burst arm, is never recorded in `pool`. A mutation
    the server committed before the transport failed is then missing from the window. Not yet verified whether a
    proof script can catch the error and continue.
  - `mayLieInWindow` returns false for a stamped mutation against wholly unstamped window arms. The live prove host
    stamps every recorded exchange, so this is not considered reachable live.
