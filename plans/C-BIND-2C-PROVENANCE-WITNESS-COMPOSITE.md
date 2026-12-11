# C-BIND-2C: provenance, state witness, impact step and composite cited-exchange binding (audit ID ledger)

- Date: 2026-12-11
- Scope: evidence-binding slice 2 over `src/server/evidence-provenance.ts`, `src/server/kernel/invariants/state-witness.ts`,
  `src/server/kernel/invariants/impact-step-binding.ts`, `src/server/composite-terminal.ts`, and one additive
  `bindEvidence` requirement variant in `src/server/kernel/support/evidence-binding.ts`. Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. A control, readback or cited exchange counts only when the host observed
  it bound to the claim it supports. Every rejecting pin has a clean twin that still confirms (`0` FP, `0` TP loss on the
  parity corpus).

## Audit IDs

| ID                                      | Surface                                                                                   | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                         | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-2C-PROVENANCE-WITNESS-COMPOSITE  | (umbrella)                                                                                | The four sites below accepted a citation not bound to the claim's object or operation.                                                                                                                                                                                                                                                                                          | See rows below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| C-BIND-2C-REQUIRED-ROLE-CONTROL-OBJECT  | `evidence-provenance.ts` `deriveHostObservedRequiredRole` (`control-not-bound-to-object`) | `requiredRole` came from any 2xx higher-role control whose `routeOf` equalled the probe's. `routeOf` strips the query and a GraphQL path names no operation, so an admin read of another object (`?user_id=7`) or another operation made a viewer's self read a vertical credential disclosure under a role differential.                                                       | The control must bind the probe through `bindEvidence` `{ dimension: 'object', via: 'impact_step' }` (same method, exact target, decoded operation, canonical arguments). The same binding replaces BH48 `sameOperationOnObject` in `isBoundPeerDenial` (deleted, one path). Corpus `cbind2c-disclosure-required-role-control-object-fp` (confirms on base) + twin `-tp`; unit pins in `tests/impact-step-object-binding.test.ts`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| C-BIND-2C-IMPACT-TARGET-REST-PAYLOAD    | `impact-step-binding.ts` `sameImpactTarget` (`control-not-bound-to-object`)               | For REST the request payload was skipped, so a refusal of another body-addressed object (`POST /redeem {couponId: B}` 409) became the single-use control for the first transition (coupon A), and `boundReadbackPair` paired `POST /records/get {id: X}` with `{id: Y}`. `sameImpactTarget` and BH48 `sameOperationOnObject` were two near-duplicate binders with the same gap. | One binder: same method, same normalized target AND byte-exact `exactResourceKey` (a host-stamped route template never folds two objects), same decoded operation, same canonical decoded arguments and identical raw payload on every transport (REST body and query included; an array, scalar or text body decodes to no arguments but still binds by payload). `bindEvidence` `impact_step` delegates to it. Corpus `cbind2c-repeated-transition-body-addressed-refusal-fp` (confirms on base) + twin `-tp`. Three legacy TP fixtures whose refusal refused a different code were rebound to the transitioned request (`Verdict-flip`).                                                                                                                                                                                                                                                                                                                                                                                 |
| C-BIND-2C-POST-MUTATION-READBACK-OBJECT | `state-witness.ts` `selectVerifiedPostMutationReadback` (`readback-not-bound-to-object`)  | `postMutRb` was any later 2xx non-stub, non-zero-delta read. An unrelated later `GET /api/v1/activity` (no same-route baseline, so never zero-delta) passed the stub veto for a no-effect `{ok:true}` cross-tenant PATCH; the same receipt without it rejects.                                                                                                                  | `isReadbackBoundToTerminal`: a host-observed relation to the terminal is required, namely object binding on the terminal's addressed object (`isReadbackOnTerminalObject` over `isReadbackBoundToTarget`, the readback half of the `bindEvidence` `delta` dimension), a same-route pre-terminal baseline delta (`hasBracketingBaselineDelta`), the same principal's 403 on the readback's exact request (same ImpactStep target, arguments, payload and request-shaping headers) before the terminal with no re-grant before it, explained by an upstream capability-emitting hop of that principal (non-cross-tenant classes, sole-writer window), or the terminal's own protocol-decoded response returning the readback's identified flat record (no nested value, an identifier-shaped string, on both sides) carrying an entry the terminal's request wrote. Corpus `cbind2c-composite-post-mutation-readback-object-fp` (confirms on base) + twin `-tp`. |
| C-BIND-2C-CITED-ACTION-PADDING          | `composite-terminal.ts` `collectCitedReceiptExchanges` (`lossy-adapter-fail-open`)        | The provenance walk visited only the first 64 raw array elements while hydrate maps and dedupes the whole array, so `[legitId x64, privId]` hid a forbidden-persona action from `checkEntry` and economic conservation credited it.                                                                                                                                             | The walk visits every element: it is linear in the already-parsed receipt, and the depth bound still stops recursion. End-to-end pin `fix-kernel-dual-econ.test.ts` (64 padded copies + an `admin_a` race action: confirms on base, rejects at `attacker_provenance` after; padded clean twin confirms) plus an adapter pin in `tests/impact-step-object-binding.test.ts`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

## Notes

- FP stage moves (verdict unchanged, still rejected): `wbcp-single-hop-cross-tenant-export-fp` and
  `wbcp-single-hop-tenant-scoped-cross-route-export-fp` now reject at `terminal_impact` (the archive read of another
  resource family is no post-mutation witness of the transfer) instead of `dag_topology`; the `broken_access_control`
  variant, whose impact holds without the readback, still reaches `multi_hop_chain_incomplete`.
- Residual (systemic ticket C-BIND-2-LEAF-PRIMITIVE): `state-witness.ts` and `impact-step-binding.ts` cannot import
  `bindEvidence` today. `evidence-binding.ts` value-imports `composite-terminal.ts` (`matchesBoundTerminalControl`) and
  `crypto-forgery.ts`, which reach `state-witness.ts` / `oracle-invariants.ts` -> `impact-step-binding.ts`, so the
  import adds 2 / 50 new runtime cycles (`check-unwired`). Those files therefore call the same delegate helpers
  `bindEvidence` uses (`isReadbackBoundToTarget`, `hasBracketingBaselineDelta`, `sameImpactTarget`), and
  `evidence-provenance.ts` routes through `bindEvidence` directly. Making the primitive a leaf (moving
  `matchesBoundTerminalControl` and the delta helpers behind it) needs leases on `crypto-forgery.ts`,
  `v8-oracle-families.ts` and `v8-oracle-hydrate.ts`. The final guard-widening stream must allow these delegate calls
  or land that ticket first.
- Independent R3-05 review (fresh `claude-opus-5-5` session) rejected the first draft of the readback binding with
  three live bypasses, all fixed and pinned (each confirms on base): a `{success,status}` envelope record shared with a
  stub ack (`r305-cbind2c-composite-readback-envelope-only-record-fp`, `-envelope-extra-scalar-fp`), a stale 401 of the
  same principal treated as a denied -> granted flip (`r305-cbind2c-composite-readback-stale-denial-fp`), and REST
  array / scalar / text bodies that decode to no arguments (unit pin). A second fresh review session rejected the
  next draft with two more: a 403 differing from the readback only in a tenant-selector header or body treated as the
  flip (`r305-cbind2c-composite-readback-header-shaped-denial-fp`, plus a unit pin for the body variant), and a shared
  flat `meta` sub-object binding an unrelated readback through the returned-record relation (unit pin on
  `selectVerifiedPostMutationReadback`). A third session found an object-less ancestor read (`GET /api/v1` for a PATCH
  under `/api/v1/orgs/org_b/projects/prj_58213`) binding through the parent / child route-family relation of
  `isReadbackBoundToTarget` (`r305-cbind2c-composite-readback-ancestor-route-fp`), and a fourth the same read one id
  slot deeper, at the enclosing team (`r305-cbind2c-composite-readback-enclosing-id-ancestor-fp`). A strict-ancestor
  read now binds only when it references the mutated object. A sixth session found the same class one step sideways: a
  same-family read of another object addressed by query or body (`?project_id=prj_11111` for a PATCH of
  `?project_id=prj_58213`, `r305-cbind2c-composite-readback-query-addressed-object-fp`). After that third hit the
  class was flushed, not patched: for a REST terminal, object binding (`isReadbackOnTerminalObject`) requires the
  readback to reference the object the terminal addressed (deepest path id, else identifier-shaped query values, else
  identifier-shaped body strings). A terminal addressing no object binds only same-family, non-ancestor reads, and
  non-REST terminals keep the entity-reference relation. A seventh session showed a short numeric object id
  (`/projects/7/`) stays literal in `routeFamily`; all-digit segments now count as object ids, and a short or all-digit
  id binds only through the readback's own path, query or request body, never a response count that equals it
  (`r305-cbind2c-composite-readback-short-id-ancestor-fp`). An eighth session used digit-free slugs
  (`?project_id=apollo` vs `hermes`, `r305-cbind2c-composite-readback-slug-addressed-object-fp`), and a ninth a read
  naming only a written value (`?visibility=public` after `{project_id: apollo, visibility: public}`,
  `r305-cbind2c-composite-readback-written-value-object-fp`). An address cannot be told from a written value without
  field semantics, so an argument-addressed terminal (no path id) now binds a readback only by consistency: no terminal
  argument key appears in the readback's request or response records with another value, and the readback names every
  argument value in its own request or returns a record carrying every argument pair. A path id is any digit-bearing
  non-version segment (`u-7` included) and counts only with at most one segment below it. A read of an entity the
  terminal itself created binds through the existing `isReadbackOfNewlyCreatedEntity` (creator === terminal), never
  through an id the ack merely echoed (a tenth session's bypass,
  `r305-cbind2c-composite-readback-echoed-parent-id-fp`). An eleventh session bound project `1` through `?page=1`
  (`r305-cbind2c-composite-readback-page-param-ancestor-fp`): a short or all-digit path id now binds only as the
  readback's own path segment at the id's position; arguments and response leaves count only for a distinctive id. A
  thirteenth session hid a body-addressed object behind an incidental `?api-version=`
  (`r305-cbind2c-composite-readback-incidental-query-object-fp`): request arguments are now the query and the body
  together, never one in place of the other. A fourteenth session used an id-shaped enclosing org (`org_b7`) so the
  path id stood in for the query-addressed project (`r305-cbind2c-composite-readback-scope-id-query-object-fp`); a
  path id now binds only together with argument consistency (no request-argument key contradicted in the readback's
  request or response records). The zero-delta veto still runs before the binding check, so an identical same-route
  readback keeps its zero-delta reason. A fifteenth session read a slug-addressed project (`/projects/apollo/settings`)
  through its parent listing (`r305-cbind2c-composite-readback-slug-path-ancestor-fp`); a terminal with no path id now
  binds only reads of its own route family or a child of it, never an ancestor. A sixteenth session read the query-addressed
  project at its id-shaped org (`GET /api/v1/orgs/org_b7`, `r305-cbind2c-composite-readback-scope-id-ancestor-fp`);
  with a path id, a read of an ancestor route must now also name the terminal's arguments (every value in its request,
  or a returned record carrying every pair). A seventeenth session read a sibling whose record mentions the object
  (`forked_from`, `r305-cbind2c-composite-readback-sibling-mentions-object-fp`). That closed the response-mention class
  in every branch: another value in the object's path slot never binds; a response leaf names a path object only for a
  read of an ancestor collection; a created entity binds only when the readback names its id in its own request; and a
  non-REST readback must not contradict the terminal's decoded operation arguments (unit pins). An eighteenth session used an
  owner/repo route (`/repos/acme42/apollo`, `r305-cbind2c-composite-readback-owner-slug-ancestor-fp`), where the
  segment below the path id is the object's slug rather than a sub-action. The path cannot tell the two apart, so an
  ancestor read of a terminal with a segment below its path id now binds only when the terminal's response returned the
  path-id record and the readback returns a record carrying all of it (the `settle-race` TP in `kernel-fp-guard`). The
  `cbind2c` TP twin now reads the settings resource itself, and the `v9-formal-microkernel` #34 refused-control
  sub-assertion uses its exact-resource anchor (a star sub-action's parent read no longer binds). A nineteenth session read
  another project through the by-id child route of an id-shaped scope
  (`r305-cbind2c-composite-readback-scope-id-child-object-fp`): a readback id segment deeper than the terminal's path
  id must now be one the terminal's arguments named, and with request arguments a readback must name them unless the
  terminal's own response returned the path-id record (same-family scope reads and sibling feeds, unit pins). A
  twentieth session read the same child id under another enclosing id (`/projects/prj_11111/labels/lbl_4821` for
  `/projects/prj_58213/labels/lbl_4821`, `r305-cbind2c-composite-readback-other-scope-same-child-id-fp`): every
  terminal segment at or above the path id that the readback holds must now be identical, slugs included (the object
  may be a tuple of path ids or slugs; a twenty-first session's digit-free variant,
  `r305-cbind2c-composite-readback-other-slug-scope-same-child-id-fp`).
  A fifth session showed the access flip itself never addresses the object: an identical 403 -> 200 on the actor's own
  feed bound an unrelated readback (`r305-cbind2c-composite-readback-own-feed-flip-fp`). A flip witnesses only the
  principal's own authority changing, so it now binds only for a non-cross-tenant class, only when an upstream
  same-principal hop (never the terminal) wrote after the denial and emitted a capability the chain consumed (the role
  mutation feeding a credential mint in the privilege-escalation TP), and only with no other principal's write between
  the denial and the readback. A twelfth session explained the flip with a token refresh
  (`r305-cbind2c-composite-readback-refresh-explained-flip-fp`); the explaining upstream write must now itself be a
  lifted boundary (that identical write denied 403 to the principal before it succeeded), as the role mutation of the
  privilege-escalation TP is. A further hit on the flip relation deletes it (losing that TP) rather than patching it. `c13-fp-protocol-bh41-mass-assign-readback-query-unbound`
  (`GET /api/v1/users?id=u-1` after a PATCH of `u-7`) still rejects, now also with `terminal_impact_unproven`.
- A later independent R3-05 session found the capability-lineage relation to be a live bypass: the stub ack returned a
  token (a rotated CSRF value) that was sealed and presented by a capability-authenticated read of an unrelated public
  feed, which then bound as the post-mutation witness (`r305-cbind2c-composite-readback-capability-lineage-feed-fp`). No
  parity TP depends on it, so the relation is deleted, not patched: a consumed terminal capability binds a readback only
  through the remaining host relations.
- Residual (follow-up ticket C-BIND-2C-NONREST-RESPONSE-MENTION, raised by the approving review): a non-REST
  (GraphQL / RPC) readback still binds through the entity-reference relation of `isReadbackBoundToTarget` plus the
  no-contradicted-argument check, so a query whose response merely mentions the object would bind when the terminal
  carries a host `entityId`. Parity with the REST response-mention rule needs the decoded operation's object slot.
- Residual (pre-existing, out of lease, new ticket C-BIND-2C-STUB-ACK-METADATA): a terminal ack carrying a metadata
  sub-object (`{"ok":true,"meta":{...}}`) is not classified as a stub, so `terminal_impact` passes with no readback at
  all (the shared-`meta` review bypass confirms with its readback deleted). The fix is in the stub classifier used by
  `composite-receipt.ts`, which this stream must not grow, so the shared-`meta` case is pinned only at the selector.
- Residual (documented, not fixed): the same-route baseline-delta relation is looser than the `bindEvidence` `delta`
  dimension, which also requires object binding. A readback whose own route changed for reasons unrelated to the
  terminal (a feed that moves on every request) still binds. The economic families witness an aggregate balance read
  this way and verify it in their own oracle, so requiring object binding loses those TPs. The fix needs the
  sole-writer window check (BH38-R9) in `hasBracketingBaselineDelta` (`crypto-forgery.ts`, out of lease).
- TP-loss risk (fail-closed by design): REST arguments and payload now bind, so a peer-denial or refusal control whose
  body differs only by a per-session CSRF field, nonce or idempotency key no longer binds; a readback on another route
  (for example `GET /me` after a self role change) needs one of the host relations above, and so does a collection
  read after a delete (`GET /api/users` after `DELETE /api/users/42`, which no longer lists the id) without a baseline.
  A read of the parent object after a sub-action whose ack does not return that object (`POST /projects/p/stars` then
  `GET /projects/p`) no longer binds by object. An RPC-style REST readback whose body differs in a shared key (`{op: get, id}` after `{op: update, id}`), a readback
  omitting one of the terminal's query arguments without returning the written record, and readbacks of a terminal
  with more than one segment below its deepest path id (`/orgs/org_1/members/invite`) no longer bind by object; a path
  read returning the written object does.
- No `scripts/evidence-binding-baseline.json` entries belong to these files (no `evaluate*` exports), so the baseline is
  unchanged. No new reject codes: unbound citations fall through to the existing rejection paths.
