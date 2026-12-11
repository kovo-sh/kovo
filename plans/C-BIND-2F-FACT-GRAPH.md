# C-BIND-2F-FACT-GRAPH: evidence fact graph has one intervening-mutation admission rule (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/kernel/fact-graph/builder.ts` (`buildEvidenceFactGraph` intervening-mutation admission),
  `src/server/kernel/oracles/tenancy-window-soundness.ts` (`mutationMayHaveCommitted` moves into the builder and is
  re-exported here, so its existing importers do not move), and one line in `src/server/kernel/oracles/intra-tenant-rbac.ts`
  (`findInterveningMutationId` stops re-filtering the graph list; found by the R3-05 reviewer, same failure class). Confirmation-kernel bytes change, so the R3-05
  lane applies.
- Framing: defensive verification-kernel QA. A window mutation that may have committed must stay inside the proof
  window for every oracle that reads `graph.interveningMutations`, with `0` FP on clean twins.

## Audit IDs

| ID                   | Surface                                                                                                                                                              | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-2F-FACT-GRAPH | `buildEvidenceFactGraph` -> `graph.interveningMutations` -> `intra-tenant-rbac-premises.ts` `hasInterveningWindowMutation`, `field-scope-rls.ts` `intervening_grant` | The builder admitted a window mutation only on `(2xx \|\| (ok && !typedDenial)) && !cleanRefusal`. The C47 rule (`mutationMayHaveCommitted`) disagrees: it keeps a partial-commit `5xx`, an unknown status, and a GraphQL mutation denied on a sibling field whose own field returned data. The builder dropped all three. In the reproduced case, an owner `PUT /members/{low} {role: owner}` commits and returns 500 between the member's denied page witness and the member's probe. `hasInterveningWindowMutation` iterates only `graph.interveningMutations`, never sees the grant, and the `server_page_gate` premise confirms an RBAC bypass. The `intervening_grant` mask-window check in `field-scope-rls.ts` reads the same list and had the same blind spot. | One authoritative path: `mutationMayHaveCommitted` now lives in `builder.ts`, and the admission is `!isReadOperation && mutationMayHaveCommitted(ex)`. The local `ok2xx`/`cleanRefusal` predicate is deleted. `tenancy-window-soundness.ts` re-exports the same function, so the tenancy oracles and the fact graph cannot drift. Pins: `tests/intra-tenant-rbac-intervening-5xx-commit-window.test.ts` (500 and 503 grants reject with `intervening_role_mutation`, and the admission set equals `mutationMayHaveCommitted` for 500/503/null/202/200/GraphQL partial data versus 403/404/422) and corpus `r305-c32-review-intervening-5xx-role-grant-window-fp` (the `c32Pins` FP confirms on main and rejects after the fix). Clean twins: no mutation confirms, and a 403-refused grant stays outside the window and confirms. |

## Notes

- Evidence-binding migration (slice 2): the fact-graph files hold no citation-selection site. `buildEvidenceFactGraph`
  indexes exchanges into controls, readbacks, vetoes and window mutations without binding any of them to a claim, so
  there is nothing to route through `bindEvidence`. They have no entry in `scripts/evidence-binding-baseline.json`.
- R3-05 review round 1 (`claude-opus-5-5`, CHANGES_REQUESTED, both fixed in this commit):
  - `intra-tenant-rbac.ts` `findInterveningMutationId` re-filtered `graph.interveningMutations` with `isOk(f)`, so
    the readback window (`role_defining_mutation`, `whitebox_guard`, `schema_role_annotation`, capability unlock)
    still ignored a 5xx grant. The re-filter is deleted, so the consumer trusts the graph admission. Pin:
    `readback-window RBAC` test (500 and 503 grants reject, the 403 clean twin and the no-mutation case confirm).
  - Narrowing: the old builder admitted a `2xx` typed structured denial whose codec outcome is `error` (for example a
    JSON-RPC 200 error whose code is typed but which the codec does not map to a denial). The moved rule dropped it.
    `mutationMayHaveCommitted` now treats a `2xx` typed denial as a clean refusal only when the codec also refused
    (outcome is not `error`), so the new admission is a strict superset of the old builder predicate. The tenancy
    callers keep their pre-C47 `2xx` floor, so for them this only widens the window (fail closed). Pins: the JSON-RPC
    -32003 grant rejects and a typed 403 refusal confirms; both arms are also in the admission-set test.
  - Reviewer bypass case `r305-c32-review-intervening-gql-sibling-denied-role-grant-fp`: a GraphQL grant whose own
    root returned data with a typed-denied sibling, a grant with no observed status, and a member self-grant returning 500. Each confirmed before the fix and rejects after it. Clean twin: a fully typed-denied GraphQL grant confirms.
- Residual (ticket follow-ups):
  - `gqlPartialSurvivingData` (pre-existing, same class) ignores batch items that carry no `errors`. It also returns
    `null` when the mutation's own root fails with a non-denial error while a sibling root is typed-denied. A GraphQL
    batch of a grant followed by a denied operation, and an internal-error grant beside a denied sibling, therefore
    still count as clean refusals. Fix: `mutationMayHaveCommitted` should judge each batch item and treat a root
    error that is not a typed denial as may-have-committed.
  - Also from R3-05 round 2 (pre-existing, same root cause): `gqlPartialSurvivingData` returns `null` for an error
    with no `path`, and for an error on the mutation's own root while that root still carries data. A 200 grant with its
    role data plus a pathless typed denial therefore counts as a clean refusal. A `4xx` that the codec classifies as
    `error` (408, 499) is also always treated as refused, as before this change.
- R3-05 review round 2 (`claude-opus-5-5`, fresh session, APPROVED): checked that the admission is a superset of the
  HEAD~1 predicate (648-case outcome/status sweep with 0 narrowings, 1,074 corpus graphs, no TP gained a mutation).
  Bypass case `r305-c32-review-intervening-rpc-error-envelope-readback-window-fp` covers the readback-window consumer
  (`role_defining_mutation`). Its JSON-RPC 200/202 error-envelope and null-status grants reject, and its typed 403 and
  REST 403 refusals confirm.
  - `tenancy-canary.ts` and `tenancy-secondary-fk.ts` scan the transcript with `isHttp2xx || mutationMayHaveCommitted`
    instead of reading `graph.interveningMutations`. They stay sound (the `2xx` floor only admits more), but this is a
    second scan that should move onto the graph list.
