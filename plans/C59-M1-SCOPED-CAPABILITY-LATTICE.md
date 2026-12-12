# C59-M1-SCOPED-CAPABILITY-LATTICE — custody-bound scoped capability lattice

Council `c59` Move M1 (`C59-HIGH-STAR-RBAC-EXEC: a`), kernel lane (R3-05). Stream `c59-w0-k1-scoped-lattice`.

| ID                          | Scope                                                                                      |
| --------------------------- | ------------------------------------------------------------------------------------------ |
| `C59-HIGH-STAR-RBAC-EXEC-A` | Scoped dominance `P <_(T,R) Q` with custody-bound scope ids + entitled-only counter filter |

## What landed

- `src/server/kernel/support/scoped-capability-lattice.ts` (new, pure sync, zero `RegExp`):
  `assessScopedCapabilityDominance`.
  - `tenant_global` scope delegates to the K3 lattice (`capability-lattice.ts`), so there is one global solver.
  - `resource` scope R: witness cells are byte-identical requests whose only custody-known slot value is R, with
    scope-local purity. Operation-wide counter cells stay a veto. The only counter evidence dropped is a principal_a
    success that landed on a principal_a-entitled resource through the same slot signature R binds on that
    operation, and that never names a principal_b id in its request, its response leaves or its object ids.
  - Scope ids bind only through path segments or string body argument slots. Query, header and numeric values never
    bind. The id must byte-equal a custody id verified against the facts: principal_b's setup create (id echoed in
    the response, absent from every decoded request form) or principal_b's owner read (id addressed in the path and
    echoed). principal_a entitlements (Self / entityCreatedByAttacker) are mint-only.
  - Fails closed on: an unverifiable claim, a superior/entitled id conflict, slot overflow (the fact never binds),
    cell overflow (`scope_cells_oversized`), and dominance cycles.
- `capability-lattice.ts`: export-only change (`classifyCapabilityOutcome`, `exactKey`, `opKey`, `bump`,
  `pureDenied`, `pureSuccess`, `CellStats`, `CapabilityOutcome`). The scoped solver reuses the K3 outcome vocabulary
  and cell keys, so the two cannot drift.
- `src/server/core/budgets/run-safety-budgets-authz.ts` (new): `MAX_SCOPE_CELLS`, `MAX_SLOTS_PER_FACT`,
  `MAX_REFRESH_CHAIN_HOPS`. The pure kernel may not import host modules, so it mirrors the first two locally, and
  `tests/kernel-scoped-capability-lattice.test.ts` pins them equal. The facade re-export lands in W2.

## R3-05 review round 1 (REJECT, 3 confirmed bypasses, all fixed)

1. A mint accepted any non-read 2xx that echoed an id (a search result, an accepted invitation). Now a mint is
   fresh: no earlier fact names the id, it sits on an object path and never in a list, and the request never
   mentions it. A principal_a mint must also run through one of principal_b's verified create operations (`opKey`).
2. The entitled filter only compared slot signatures, so a success could also touch an unentitled resource through
   a query or body field. Now it drops only a success whose request is byte-identical (`exactKey`) to an R-bound
   request once its E path slots are swapped to R.
3. Counter keys were narrower than K3's op-wide purity backstop (case, dot segment, encoded segment, matrix param,
   non-numeric id, body shape). Replay-unstable successes were also ignored. Now counters are keyed on the
   case/dot/escape-folded `operationKey` plus the decoded path with each R slot position wildcarded, and
   `unstable` counts on both sides.

Reviewer bypass cases: `r305-c59-review-mutation-echo-entitlement-fp` (a confirmed FP before the fix) and
`r305-c59-review-list-read-entitlement-fp`.

## R3-05 review round 2 (REJECT, 2 confirmed bypasses, both fixed)

1. principal_b's create mint was never checked to be a create. A resolve/lookup echo opened a "create operation"
   that principal_a's echo then minted through. Now a principal_b mint must have a collection-create shape: a later
   principal_b success addresses `<create path>/<id>` (loose path prefix). A GraphQL-only create therefore never mints
   superior custody (fail closed; an owner read is still accepted).
2. Witness purity was judged only on the exact-operation cell of slot-bound rows, so an aliased principal_a success
   on R2 escaped it (a renamed GraphQL variable; case, encoded, dot or matrix-param path forms). Now every request
   touching R (slot-bound, a loose path segment, or any request mention) is tallied under the lossy counter keys.
   The witness requires purity on every counter key of its row.

Reviewer bypass cases: `r305-c59-review2-resolve-echo-create-op-fp` (`custody_claim_unverified`) and
`r305-c59-review2-renamed-variable-scope-purity-fp` (`not_dominated_on_scope`; custody comes from a REST owner read
so that the case pins purity).

## R3-05 review round 3 (1 confirmed bypass, fixed in-review)

1. A mint accepted ANY fresh object-path response leaf, so a principal_a create response carrying a fresh secondary
   foreign-key leaf (a parent / portfolio id colliding with the project id space) laundered a third-party resource into
   principal_a's entitlements and dropped a genuine unentitled counter cell (scoped dominance confirmed). Now a mint
   must be the response's own primary id (`id` / `_id` / `uuid` on the root record or through at most 4 single-key
   envelopes, the `intra-tenant-rbac-twin` primary-id rule).

Reviewer bypass case: `r305-c59-review3-secondary-fk-entitlement-fp` (`custody_claim_unverified`).

## Pins

- `tests/kernel-scoped-capability-lattice.test.ts`: TPs (entitled R1 does not mask R2 dominance; owner-read custody;
  global = K3) plus FP bypasses (unentitled counter, mint-only entitlement, list-echo custody, foreign slot
  signature, principal_b-naming success, query binding, id conflict, cross-tenant, 3-principal cycle, ceilings).
- Rejecting FP corpus pins `r305-c59-scoped-lattice-unentitled-counter-veto-fp` (`counter_cell_veto`),
  `r305-c59-review-mutation-echo-entitlement-fp` and `r305-c59-review-list-read-entitlement-fp`
  (`custody_claim_unverified`). Each case's `c59Pins` drive the scoped solver.

## Residual (W2)

- No product caller yet. The six exports carry ticketed `scripts/unwired-baseline.json` entries
  (`C59-W2-SCOPED-LATTICE-WIRING`, expires 2026-12-25).
- `MAX_REFRESH_CHAIN_HOPS` is registered for the M2 credential-refresh consumer and is not read in M1.
