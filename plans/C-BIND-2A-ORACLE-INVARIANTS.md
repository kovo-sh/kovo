# C-BIND-2A: oracle-invariants readbacks and boundary controls bind the probe object (slice 2, audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/oracle-invariants.ts`: `findPersistence` (which backs `assessCsrfImpact`, `assessAuthorizationImpact`
  and `assessMassAssignmentImpact`) and `assessBoundaryForClass`. Both now bind through the cycle-free BH47 binding
  primitives in `kernel/invariants/impact-step-binding.ts` (`sameReadTarget`, `sameImpactTarget`, `readsCreatedObject`,
  `pathAddressesResource`). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. A readback, confounder bracket or denied control that is not bound to the
  probe's object and decoded operation is not evidence. Clean twins still confirm, so the clean path has 0 false
  negatives.

## Audit IDs

| ID                                                                                   | Surface                                    | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                      | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------------------ | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-2A-ORACLE-INVARIANTS                                                          | `findPersistence` readback pair, tombstone | `boundReadbackPair` tied before/after to each other, never to the probe. An unrelated counter or collection that changed around the write (GET /api/notifications unread 3->4 around a PATCH of an order) was credited as a persisted delta. For a DELETE, `sameReadTarget(step, before ?? step)` was trivially true, and a sibling object's 404 JSON envelope also passed as a field delta. | `readBindsProbe`: every post-probe readback and DELETE tombstone must be on the probe's exact target (`sameReadTarget`), the fresh object a create returned (`readsCreatedObject`, or `freshRecordId`: its own-id record carrying a probe-written field), the item an action acts on (`isActedOnItem`: one segment above, serving its own path id), or the collection directly above the probe item (`collectionItemId`). A collection / fresh-record delta is the delta of the ONE array record whose own id (`id` / `_id` / `uuid`) is the probe item (`recordById`, new kernel sibling `kernel/invariants/readback-record-binding.ts`): rows match by id, never by index or foreign key; a row gone after a DELETE is removed only when no scalar anywhere in the read still carries the id. Unit pins `tests/oracle-invariants-readback-object-binding.test.ts`, corpus `c-bind-2a-authz-unrelated-object-readback-fp`. |
| C-BIND-2A-ORACLE-INVARIANTS                                                          | `findPersistence` control-confounder veto  | Only the first control mutation was checked. Its bracket was the nearest reads of _any_ target, so a control write that landed the probe's value, bracketed by two identical unrelated reads, was credited to the probe.                                                                                                                                                                     | Every successful control mutation before the readback is checked. It confounds when it is a same-target write (`sameImpactTarget`) whose request carries the probe readback's value on a changed path (`writesProbeValue`), or when a bracket of probe-bound reads on one side of the probe lands that value (`landsProbeValue`). A removal (collection row gone, or a 404 tombstone) is unattributable after any successful control write on the probe target past the baseline. Unit pins plus corpus `c-bind-2a-review2-confounder-cross-target-bracket-fp` and `c-bind-2a-review4-second-control-confounder-fp`.                                                                                                                                                                                                                                                                                                        |
| `src/server/oracle-invariants.ts:assessCsrfImpact:readback-not-bound-to-object`      | `assessCsrfImpact` (via `findPersistence`) | A cross-site newsletter POST was confirmed from an unrelated GET /api/orders pair that gained a row (another persona's setup write). A CSRF DELETE /items/5 was confirmed from a 2xx-then-404 read of /items/7.                                                                                                                                                                              | Same `readBindsProbe` binding. Unit pins `tests/csrf-impact-readback-object-binding.test.ts` (2 rejecting + 2 clean twins).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `src/server/oracle-invariants.ts:findPersistence:readback-not-bound-to-object`       | `findPersistence`                          | See the first two rows (authorization, mass-assignment and CSRF callers).                                                                                                                                                                                                                                                                                                                    | See the first two rows.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `src/server/oracle-invariants.ts:assessBoundaryForClass:control-not-bound-to-object` | `assessBoundaryForClass` `crossed`         | Any successful probe sharing the denied control's `routeFamily` crossed it. A peer's 403 on /api/docs/1001 was "crossed" by the actor's own /api/docs/1002, and on /graphql by a different operation or a swapped `variables.id`. The `control_denied` arm then let `evaluateClaims` skip the implicit read-disclosure dismissal.                                                            | On an access claim the crossing probe must satisfy `sameImpactTarget(probe, control)`: the exact request target, the same decoded operation, and (on single-endpoint transports) the identical payload. Unit pins `tests/boundary-control-object-binding.test.ts` (4 rejecting + 2 clean twins), corpus `c-bind-2a-boundary-peer-sibling-object-403-fp`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

## Notes

- The held proof branches `agents/bh-proof-89bf5e4dc-{3,7,10}` were not in this clone, so the pins were re-authored
  from the item scenarios. Every rejecting unit pin (including the R3-05 review variants) fails on base `91414f8d9`,
  and every clean twin passes there.
- **Blocked: routing through `bindEvidence`.** `oracle-invariants.ts` cannot import
  `kernel/support/evidence-binding.ts`. That module's value imports (`composite-terminal.ts` for
  `matchesBoundTerminalControl`, and `kernel/invariants/crypto-forgery.ts` for `isReadbackBoundToTarget`) both import
  `oracle-invariants.ts`, so the edge adds 62 new import cycles (`check-unwired` new-cycle FAIL). It also caused a
  load-order TDZ (`DUAL_TENANT_ABAC_MODES` read during module evaluation) in 12 test files. This slice therefore binds
  through `impact-step-binding.ts`, the cycle-free BH47 binding path these assessors already use. Follow-up ticket
  C-BIND-2A-LAYERING (needs a lease on `composite-terminal.ts`, `crypto-forgery.ts` and `evidence-binding.ts`): move
  `routeFamily` and the readback / terminal-control matchers below `oracle-invariants.ts` (or make `evidence-binding.ts`
  a leaf), then swap `readBindsProbe` / `sameImpactTarget` for `bindEvidence` requirements. The final guard-widening
  stream hits the same cycle for every `assess*` site in this file.
- `scripts/evidence-binding-baseline.json` is unchanged: `oracle-invariants.ts` exports no `evaluate*` oracle.
- The `findPersistence` result loses its unread `clean` / `controlDelta` fields.
- R3-05 independent review (`claude-opus-5-5`, fresh session), round 1 REJECT on an earlier positional record scoping:
  an unrelated row prepended, removed or reordered ahead of the probe row; a sibling row whose foreign key named the
  probe id; a collection root carrying the probe id; and a fresh side record served after a non-create write all
  confirmed. Clean twins were lost for a DELETE read back through its collection and for a collection readback with a
  query. All are fixed by the own-id record projection above. Unit pins are in the `R3-05 review 2` block, and the
  reviewer-authored corpus cases are `c-bind-2a-review-collection-sibling-row-fp` and
  `c-bind-2a-review-collection-index-shift-fp`. Both confirm on base and reject on HEAD.
- R3-05 review round 2 (`claude-opus-5-5`, fresh session) REJECT. Still confirming: an unchanged row moving into the
  capped flatten window (16 rows / 256 leaves / depth 6) read as "added", including ambiguous or other-principal
  baselines; a confounder bracket compared across a list read and an item read; a nested child row; a `uuid`-only
  match. Fixed:
  - `recordById` walks collection rows completely: the root array, or an array under at most two object keys, never
    rows nested in rows. It matches a row's first own-id key only (`id` before `_id` before `uuid`).
  - A non-fresh collection delta needs its baseline row.
  - Freshness uses a full scalar walk.
  - The confounder compares the probe object's view of each bracket read (`probeView`).
  - Pins: unit block `R3-05 review 3`, plus corpus `c-bind-2a-review2-collection-flatten-window-fp`,
    `c-bind-2a-review2-confounder-cross-target-bracket-fp` and `c-bind-2a-review2-delete-row-past-flatten-window-fp`.
    All three confirm on base and reject on HEAD.
- R3-05 review round 3 (`claude-opus-5-5`, fresh session) REJECT. Findings: the BFLA self-promotion path read
  record-relative delta paths from the whole JSON (a list readback clean twin was lost); a line nested under an object
  record, or a compound-document `included` sibling, bound as the probe row; a revision or audit row named by
  `record_id` after a non-create write bound as a fresh record; and a DELETE page shift (same row count) could credit a
  removal. Fixed:
  - `PersistenceProof` carries `beforeFields` / `afterFields` in the probe view, and the BFLA path reads them. Mass
    assignment deliberately keeps whole-read paths, because its create-time branch owns record-scoped foreign-scope
    binding (pin `mass assignment: a caller-owned value ... is not foreign scope`).
  - `collectionRows` never descends into an object that carries its own id, and a body with more than one row array
    has no collection.
  - `freshRecordId` needs a POST whose response's own root id names the row.
  - A collection removal needs the row count to drop.
  - Pins: unit block `R3-05 review 4`, plus reviewer corpus `c-bind-2a-review3-underscore-id-precedence-fp` and
    `c-bind-2a-review3-delete-id-in-compound-sibling-fp` (both confirm on base and reject on HEAD).
- R3-05 review round 4 (`claude-opus-5-5`, fresh session) REJECT. Findings:
  - Two regressions against base: a removal read back through the collection returned before the confounder check,
    so the owner's own DELETE, or a control PATCH that moved the row out of a filtered list, was credited to the probe.
  - One clean-twin false negative: a control re-login after the probe, bracketed by a pre-probe and a post-probe
    read, looked like a confounder.
  - Shared with base: an owner same-value write followed only by a summary list read; the reviewer's second-control
    case (a session refresh first, then the owner's same-value PATCH with no read between it and the probe); a new row
    in a different collection binding as a create's fresh record; and a control DELETE before a 404 tombstone.

  Fixed:
  - Removals go through the same-target control-write check.
  - Confounder brackets must not span the probe.
  - A same-target control write that carries the probe readback's value confounds directly, without a bracket.
  - `freshRecordId` binds a row of another collection only when it carries every probe-written field. One written
    field still suffices on the collection the probe posted to, which keeps the BH47 feed-row twin.
  - Pins: unit block `R3-05 review 5`, reviewer corpus `c-bind-2a-review4-second-control-confounder-fp`, and corpus
    `c-bind-2a-review5-fresh-row-other-collection-fp` (both confirm on base and reject on HEAD). The 404-tombstone case
    is a unit pin only, because base already rejects its corpus form at the terminal stage.

- R3-05 review round 5 (`claude-opus-5-5`, fresh session) REJECT. Findings:
  - Regression: the no-span bracket rule dropped base's probe-spanning confounder. An owner same-value write on a
    query target (`?notify=0`), a bulk endpoint, or a form or JSON-Patch body was credited to the probe.
  - Regression: an owner DELETE before a 404 tombstone that has a JSON body.
  - Clean-twin false negative: the same-target check had no baseline window, so an owner write restored before the
    baseline vetoed the probe.
  - Shared with base: the every-field rule is met by low-entropy fields on a colliding integer id.
  - The access-class exact-target crossing (path spelling or an added query) is recorded below as an intended
    fail-closed residual.

  Fixed:
  - A bracket may span the probe when the control write was sent after the baseline and its request carries one of
    the probe readback's changed values (`requestCarriesValue`: a full JSON scalar walk under any key, or the decoded
    raw body). Such a same-target write also confounds without a bracket.
  - A DELETE-probe delta is unattributable after any probe-target control write past the baseline.
  - An integer id never binds a fresh row outside the posted collection.
  - Pins: unit block `R3-05 review 6`, plus reviewer corpus `c-bind-2a-review5-child-route-activity-readback-fp`
    (confirms on base, rejects on HEAD). A clean twin that base rejected now confirms: an owner write of another
    value across the probe.

- R3-05 review round 6 (`claude-opus-5-5`, fresh session) REJECT. Findings:
  - Regressions: the spanning bracket needed the changed value spelled out in the control request, so an owner
    write of an empty value, a bodiless action (`POST /c/<id>/approve`), a query-carried value, or another
    representation (`status_id`) was credited to the probe.
  - Paged-collection DELETE: the probe row merely moved to page 1, with or without an unrelated control delete.

  Fixed:
  - The first control write keeps base's veto: any bound bracket landing the probe value, spanning or not.
  - A later control write may span the probe only when it was sent after the baseline and touches the probe object
    (`touchesProbe`): the probe path or a route below it, or a request carrying the probe's last path segment or a
    changed value (empty values included; query string and decoded raw body scanned).
  - `removedRow` needs both collection reads unqueried.
  - Pins: unit block `R3-05 review 7`, plus reviewer corpus `c-bind-2a-review6-integer-id-low-entropy-row-fp`
    (confirms on base, rejects on HEAD). An owner write on the probe object across the probe now confounds whatever
    its body, as on base.

- R3-05 review round 7 (`claude-opus-5-5`, fresh session) REJECT. Finding (regression): a control write on a create's
  fresh object (`PATCH /api/users/<new id>` landing the probe value) was never checked. No pre-probe read binds the new
  object, so no bracket formed, and the direct check needed the probe's exact target. Fixed: the direct check accepts
  any late control write on the probe path or a route below it (`touchesProbe` with no values) whose request carries a
  changed value. Pins: unit block `R3-05 review 8`, plus reviewer corpus
  `c-bind-2a-review7-bulk-endpoint-second-control-fp` (confirms on base, rejects on HEAD).
- R3-05 review round 8 (`claude-opus-5-5`, fresh session) REJECT. Findings (regressions): a first control write on
  a create's fresh object through another route (`PATCH /api/admin/users/<id>`, or `POST /api/admin/promote
  {user_id}`), and an owner archive or `?hard=1` delete before a DELETE probe read back through the collection.

  Fixed systemically. Rounds 5–8 each found a base veto that a narrowed confounder dropped, so base's confounder is
  now kept as a floor (made fully verbatim in round 9): the first successful control write, bracketed by the nearest reads of ANY target,
  vetoes when the after read's whole-read value landed there. It also gates collection removals; exact-target
  removals skip it, as on base. The bound-read checks above only add vetoes on top of the floor, so no base
  confounder rejection can regress.
  - `readBindsProbe` moved into `readback-record-binding.ts`, and the size baseline was pruned to 5106.
  - Pins: unit block `R3-05 review 9`, plus reviewer corpus `c-bind-2a-review8-grandparent-sibling-line-fp`
    (confirms on base, rejects on HEAD).

- R3-05 review round 9 (`claude-opus-5-5`, fresh session) REJECT. Finding: the floor compared its bracket against
  HEAD's bound `after`, not base's. Where base's `after` was an unrelated read (audit reads around an admin role write
  on a created user), base vetoed and HEAD did not. Fixed: `baseConfounderFloor` (moved into
  `readback-record-binding.ts`) recomputes base's own any-target readback pair and whole-read delta. It applies only
  where base reached its confounder check (a changed, non-deleted delta), and it vetoes every persisted exit,
  including the DELETE tombstone and collection removals. Any base confounder rejection is therefore kept by
  construction.
  - Pins: unit block `R3-05 review 10`, plus reviewer corpus `c-bind-2a-review9-graphql-variables-sibling-denial-fp`
    (confirms on base, rejects on HEAD).
- R3-05 review round 10 (`claude-opus-5-5`, fresh session) REJECT. Finding (regression): for a DELETE probe, a 404
  on the parent collection (bodiless, enveloped, queried, or the member's own read) bound as the probe's tombstone.
  Fixed: a 404 / 410 tombstone must be on the probe's exact target, and `removedRow` needs a 2xx after-read. The
  second change also closes the reviewer's shared-with-base case, a collection baseline followed by an enveloped
  collection 404. Pins: unit block `R3-05 review 11`, plus reviewer corpus
  `c-bind-2a-review10-paged-collection-delete-row-shift-fp` (confirms on base, rejects on HEAD).
- R3-05 review round 11 (`claude-opus-5-5`, fresh session) REJECT. Finding (regression): an unchanged, unrelated
  read pair (`GET /api/me` twice) made base's own pair a no-op, which switched the floor off, while HEAD's bound pair
  confirmed a created user whose role was in fact set by an admin control write. Fixed: `baseConfounderFloor`
  evaluates base's first-control any-target bracket against both base's pair and the caller's own bound pair. The
  size baseline sits at 5110 (main 5122). Pins: unit block `R3-05 review 12`, plus reviewer corpus
  `c-bind-2a-review11-mass-assignment-sibling-user-readback-fp` (confirms on base, rejects on HEAD).
- R3-05 review round 12 (`claude-opus-5-5`, fresh session) REJECT, with no false positive reproduced. Finding: a
  clean-twin false negative. An owner write that was proved by a read and then reverted before the baseline still
  vetoed through a pre-probe bound bracket. Fixed: a bound bracket counts only for the first control write or a write
  after the baseline. Pins: unit block `R3-05 review 13`, plus reviewer corpus
  `c-bind-2a-review12-delete-sibling-tombstone-fp` (confirms on base, rejects on HEAD).
- R3-05 review round 13 (`claude-opus-5-5`, fresh session) REJECT. Finding (regression): on the bodiless-404 DELETE
  path, `before` is the unbound fallback baseline, so an owner DELETE followed by an unrelated read escaped the removal
  veto window. Fixed: a removal's window opens at the earlier of the baseline and the last pre-probe probe-bound read.
  When there is none, any probe-target control write counts. Pins: unit block
  `R3-05 review 14`, plus reviewer corpus `c-bind-2a-review13-owner-delete-before-tombstone-fp` (confirms on base,
  rejects on HEAD).
- R3-05 review round 14 (`claude-opus-5-5`, fresh session) REJECT. Findings:
  - Regression: an owner archive or `?hard=1` delete of a collection row past the flatten window was credited to the
    probe. The floor's capped whole-read diff saw nothing, and the removal veto counted only exact-target writes.
  - Shared with base: a stale pre-probe bound read already showing the object gone reopened the removal window.

  Fixed: the removal veto counts any control write touching the probe object (`touchesProbe` with no values). The
  window anchor must be a pre-probe bound read that still shows the object (2xx, its row present). The size baseline
  is 5119 (main 5122). Pins: unit block `R3-05 review 15`, plus reviewer corpus
  `c-bind-2a-review14-owner-delete-last-row-collection-fp` (confirms on base, rejects on HEAD).

- R3-05 review round 15 (`claude-opus-5-5`, fresh session) **APPROVE**. Every base rejection path in
  `findPersistence` was enumerated: no-before, no-after and confounder rejections carry over, and only base's
  idempotent no-op can flip, where the floor's own-pair check or a real record-level delta applies. No HEAD false
  positive and no regression were reproduced. Reviewer corpus: `c-bind-2a-review15-owner-bulk-delete-names-id-fp`
  (confirms on base, rejects on HEAD; the `Reviewed-by` case).
- R3-05 review round 16 (`claude-opus-5-5`, fresh session) **APPROVE with fix**. Finding (shared with base, inside
  HEAD's new late-write veto): when the readback binds the probe as the acted-on item (`GET /c/<id>` around
  `POST /c/<id>/<action>`), a late control write to a sibling action route under that item (`POST /c/<id>/notes`) was
  not counted as touching the probe. It neither spanned nor carried a value, so its counter change was credited to the
  probe. Fixed: `touchesProbeObject` also matches the acted-on item's own subtree, and is used at every `touchesProbe`
  call site in `findPersistence` (vetoes only). Pin: reviewer corpus
  `c-bind-2a-review16-acted-on-item-sibling-action-confounder-fp` (confirms on base and on round-15 HEAD, rejects
  now; the clean twin without the owner write still confirms).
- R3-05 review round 17 (`claude-opus-5-5`, fresh session) **APPROVE**, no code change. All three kernel-lane files
  were re-audited. The manifest only adds entries. `readback-record-binding.ts` is pure, and every binder there only
  narrows (exact target, acted-on item, own-id row, fresh create row). In `oracle-invariants.ts`, the verbatim base
  floor covers every persisted exit, and the boundary change only narrows. The only base rejection that can flip is
  still the idempotent no-op on an unrelated pair. The closest bypass reproduced is the documented shared-with-base
  residual: a later, non-first control write that changes the probe object through a route naming neither its id nor
  a changed value (`POST /api/orders/bulk-ship` with an unrelated body) still confirms on HEAD, as on base. Reviewer
  corpus: `c-bind-2a-review17-late-query-named-bulk-action-fp` pins the near-miss the late-write veto must keep
  rejecting. The same owner bulk action, sent after the probe, names the order only in its query string and carries
  no changed value. It confirms on base and rejects on HEAD, and its clean twin without the owner write confirms.
- Owning-gate moves (verdicts unchanged, still rejected):
  - `boundary-same-persona-sibling-object-403-fp` and `r305-rt-authz-review-bypass-fp` are now rejected first by the
    boundary gate, ahead of R3-17 control legitimacy (`tests/kernel-redteam-authz-fp-pins.test.ts`).
  - The fuzzer survivor `probe_soft_deny_denial_body::bfla-vertical-tp` now fails closed and is pruned from
    `KNOWN_SURVIVORS`.
- Residuals (follow-up):
  - Fail-closed false negatives: an acted-on item read that is enveloped (`{data:{id}}`) or carries no own id; an
    exact item readback carrying a read-side query (`?include=lines`); and envelope or compound-document collections.
  - Uncited window: `evaluateClaims` passes the oracle only the cited exchanges, so a control write the claim does not
    cite can never act as a confounder. This is a citation-completeness gap in `verify-claims.ts`, outside this lease.
    The corpus confounder pin cites the owner write.
  - A DELETE read back only through its collection fails closed when any scalar of the read equals the deleted id (for
    example a small numeric id colliding with `total: 5`). The exact-target 404 readback still confirms.
  - The acted-on item (`POST /c/<id>/<action>` read back at `/c/<id>`) is credited with its whole delta, as in BH40.
    Nothing ties the changed field to the action yet.
  - A probe carrying a query (`PATCH /c/<id>?notify=0`) read back without it does not bind (fail-closed false
    negative: the query may re-target the object).
  - Auth-class boundaries still cross on route family alone. A path-spelling bypass is a different exact target, and
    no operation-only binder exists on the cycle-free path, so a different GraphQL operation can still cross an
    auth-class denial.
  - `assessBusinessLogicImpact` still selects its readback pair with `boundReadbackPair` alone. Business-logic
    readbacks legitimately read another resource (wallet after transfer), so binding there needs a write-reflection or
    ledger edge first (see BH38).
  - Single-endpoint transports: a GraphQL readback is bound by its exact target (`/graphql`), so another object's query
    readback still binds. Closing this needs the entity-id binder from `crypto-forgery.ts` (the layering ticket).
  - Setup-arm and probe-arm writes are not yet persistence confounders; only control-arm mutations are.
  - Removal confounders are control writes touching the probe object (`touchesProbe`: the probe path with any query,
    a route below it, or a request carrying the probe id). A bulk or collection-endpoint delete that names neither,
    or a write through an unrelated route, is not yet one (round 14).
  - Unverified (reviewer round 4): mass assignment still matches whole-read paths, so a collection-shaped body (an
    array body or JSON Patch) could take a protected value from a different row than the confined delta. An action
    probe read back through the collection two levels up no longer binds (a possible fail-closed false negative).
  - Access-class boundaries cross only on the denied control's exact target (`sameImpactTarget`). A probe on the same
    object spelled differently (`/API/Docs/x`, `//`, or an added query) does not cross: a fail-closed false negative,
    because a query or path spelling can re-target the object.
  - Confounder values match on value, not key, so a control write that coincidentally carries the probe's value on
    another field vetoes the probe (fail closed).
  - A later (not first) control write that touches the probe object only indirectly (a bulk write naming neither the
    probe id nor the value, through another route) is not a spanning confounder. Base never checked later writes.
  - A DELETE read back only through a queried (paged or filtered) collection does not prove the removal (fail-closed
    false negative). The exact-target 404 readback and unqueried collections still confirm.
  - Shared with base (reviewer round 9): a control write on a created object, bracketed by an unrelated read with no
    pre-probe baseline (`GET /api/admin/stats`), is not a confounder. Closing it needs a fresh-object id binder for
    control writes.
  - Shared with base (reviewer round 12):
    - A control write that clears a field (it disappears from the read) is never a confounder, because brackets
      compare only changed or added paths.
    - A create read back on its exact collection credits any whole-collection delta.
    - A read-side query on the collection above the probe item could switch to another integer id space.
    - An exact-target 404 tombstone needs no earlier proof that the object existed.
  - Fail-closed, new in this diff (reviewer round 15): the removal veto's `touchesProbe` probe-id match is an exact
    JSON scalar or a raw query substring. With small integer ids, an unrelated control write whose query or body
    carries that digit vetoes a legitimate DELETE twin (`POST /api/login?v=1` around `DELETE /api/notes/1`).
    Follow-up: match whole query tokens.
  - Shared with base (reviewer round 15): before and after reads by different principals at the same target (the
    victim's list, then the member's scoped list) can credit a removal. Neither side checks the reader principal.
