# C-BIND-2G: evidence-binding guard covers every citation-selection site; unbound baseline empty (audit ID ledger)

- Date: 2026-12-11
- Scope: the guard `tests/kernel-evidence-binding-coverage.test.ts`, the baseline `scripts/evidence-binding-baseline.json`,
  `src/server/kernel/support/evidence-binding.ts` (`recordsBindDifferential`), `request-credentials.ts` (`HeaderPlane` type only), and two migration edits:
  `src/server/verify-claims.ts` (`evaluateClaims` body-assertion pair) and `src/server/kernel/oracles/oob-custody.ts`
  (inert-control origin). Regenerated `scripts/kernel-manifest.json` reachability metadata. Kernel lane (R3-05). Runs after
  C-BIND-2A..2F.
- Framing: defensive verification-kernel QA. Slice 1 only tracked `evaluate*` exports at file granularity (a module that
  called `bindEvidence` anywhere covered all its evaluators), so `assess*` / `verify*` / `select*` / `find*` and composite
  sites, where most BH37–BH56 binding bugs lived, were never checked.

## Audit IDs

| ID                            | Surface                                                     | Defect (false positive)                                                                                                                                                                                                                                                                                                                       | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------------------- | ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-2G-GUARD-WIDEN         | `tests/kernel-evidence-binding-coverage.test.ts`            | The coverage ratchet saw only manifest `evaluate*` exports, per file. A citation site in a module that bound elsewhere, or any `assess*` / `verify*` / `select*` / `find*` site, was never required to bind.                                                                                                                                  | Sites are derived from the AST: every top-level function of a kernel-manifest file named `evaluate                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | assess | verify | select | find*` whose body reads a cited field (`_ExchangeId(s)`, `steps`, `hops`, `cited_`), plus every manifest `evaluate*`export (66 sites; a`residualSelections`map keeps ticketed unbound selections inside bound sites visible). The binding layer is derived from`bindEvidence`itself (the imported predicates whose result decides a bound / unbound branch in its closure; normalizers do not count). Each site must reach that layer through the cross-file call graph or carry a one-line`exempt`reason.`unbound`must stay`[]`. An analyzer self-test pins an unbound site and a normalizer-only site as rejected. |
| C-BIND-2G-ORACLE-IMPORT       | `src/server/kernel/oracles/*.ts`                            | New oracle files could skip the binding module entirely.                                                                                                                                                                                                                                                                                      | `oracleFilesWithoutBindingImport` is the exact legacy set, and it may only shrink against the merge base. A new oracle file must import `evidence-binding.ts`.                                                                                                                                                                                                                                                                                                                                                                                                                     |
| C-BIND-2G-BODY-PAIR-OPERATION | `verify-claims.ts` `evaluateClaims` `hasBoundBodyAssertion` | A present `body_contains` and an absent `body_contains` with the same text counted as a bound body assertion when they sat on any two different 2xx exchanges. That pair skipped the standalone stub gate, so a 201 pending-draft stub (otherwise `terminal_impact_unproven`) confirmed once two unrelated reads (health vs meta) were cited. | The absent arm must be an EARLIER, distinct record of the present arm's exact request (`pathAndQuery`), bound on the decoded operation and the host-attested actor: `recordsBindDifferential` -> `bindEvidence([operation, actorIdRequirement, requestPlane])`. An anonymous or missing request is unobserved and never binds. Corpus `c-bind-2g-body-pair-unbound-operation-fp` confirms on base and rejects after (`claims/terminal_impact_unproven`). Clean twin `c-bind-2g-body-pair-same-operation-tp` (same member's before/after reads of one collection) confirms on both. |
| C-BIND-2G-OOB-ORIGIN          | `oob-custody.ts` `evaluateOobCustody` inert-control twin    | Local dual path: the control/probe origin parity re-derived `normalizeHttpOrigin` equality beside the primitive's `origin` dimension.                                                                                                                                                                                                         | `bindEvidence([{ dimension: 'origin' }])`. This is behaviour-preserving: `armShapeOk` already rejects an arm whose origin does not normalize, so an unobserved origin cannot reach the comparison. The slice-1 baseline entry is removed.                                                                                                                                                                                                                                                                                                                                          |

## Notes

- Former slice-1 baseline: `evaluateClaims` and `evaluateOobCustody` now bind. `evaluateTimingDose` has no request
  plane, `evaluateRegisteredOracleClaim` is a dispatcher, and `evaluateV8OracleFamily` is bound upstream by C-BIND-2B.
  These three move to `exempt` with their reasons.
- Exemptions (30, one line each in the baseline) fall into these groups:
  - Pure integrity, structure or dispatch sites that select nothing (composite citation signatures, token HMAC,
    single-exchange policy checks, registry dispatchers).
  - Delegators whose callee selects and binds.
  - Veto-only selections, where binding would narrow a rejection.
  - Sites that bind locally in files that cannot import `evidence-binding.ts` without a runtime cycle (C-BIND-2A/2B/2C
    residual): `oracle-invariants.ts`, `v8-oracle-families.ts`, `v8-oracle-hydrate.ts`, `header-contract.ts`,
    `temporal-revocation.ts`, `victim-setup-idor.ts`, `publicness.ts`. The systemic ticket C-BIND-2-LEAF-PRIMITIVE
    (make the primitive a leaf by moving `matchesBoundTerminalControl` and the delta helpers below
    `composite-terminal.ts`) converts them. When a site starts to bind, its stale exemption fails the guard until it is
    pruned.
- `verify-claims.ts` has zero size-ratchet headroom. The fix is line-neutral there: the adapter lives in
  `evidence-binding.ts`, and the duplicate value and type imports from `oracle-invariants.ts` are merged to pay for
  the new import line.
- R3-05 independent review (`claude-opus-5-5`, fresh session), round 1 CHANGES_REQUESTED, all fixed in this commit:
  - Binding on operation only still let through same-route pairs on a sibling object id, a different query value
    (self-reflection), two principals, or reversed order (text present before, absent after). The pair now also requires
    the exact `pathAndQuery`, the same attested actor, and absent-before-present.
  - Function-level reachability let `evaluateClaims` look fully bound. The baseline now carries `residualSelections`:
    bound sites that still hold a ticketed unbound selection. The guard requires each entry to be a bound site and to
    name a ticket.
  - The `evaluateCompositeReceiptClaim` exemption now names the functions that bind (`verifyCompositeReceipt`,
    `verifySignedUrlMintPair`).
  - Reviewer bypass cases: `r305-c-bind-2g-next-action-header-split-fp` (cited in `Reviewed-by`),
    `-graphql-get-query-split-fp`, `-method-split-same-path-fp`, `-cross-origin-same-route-fp`, `-cross-principal-fp`,
    `-rest-query-reflection-fp`, `-reversed-order-fp`, `-sibling-object-fp` and `-sibling-object-numeric-fp`. Each
    confirms on base and rejects after the fix.
- R3-05 re-review (`claude-opus-5-5`, second fresh session), CHANGES_REQUESTED, fixed in this commit: the pair
  ignored non-credential request headers, so a reflected custom header, `Accept` negotiation, or a `Range` partial read
  still bound. The pair now adds the primitive's `requestPlane` dimension (`nonCredHeadersMatch`). Its input type is
  narrowed to the header plane (`HeaderPlane` in `request-credentials.ts`, behaviour-identical), so a transcript record
  can feed it without a cast. Pins: `r305-c-bind-2g-rr-header-reflection-fp` (cited in `Reviewed-by`),
  `-rr-accept-negotiation-fp` and `-rr-range-partial-fp`. The reviewer's identical-header sanity twin confirms.
- Residuals (follow-up):
  - The `evaluateClaims` stub rescue (`hasAfter`) still accepts an after read on the stub's route family
    (`readsStubResourceTree`), and its `before` baseline is the latest earlier non-mutating 2xx by sequence only.
    Binding it needs a `HydratableEntry` adapter for the `delta` dimension. Ticket C-BIND-2G-STUB-RESCUE-DELTA.
  - The transcript record keeps no request body, only its digest. Two POST operations on one exact path by one actor
    (for example two GraphQL operations on `/graphql`) decode to the same fallback, so the pair also requires equal
    `bodySha256`. A body that differs only in a volatile field fails closed, which is the narrow polarity on this
    permissive gate.
