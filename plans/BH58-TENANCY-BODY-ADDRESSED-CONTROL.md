# BH58 bug hunt: tenancy_canary denied controls bound to body-addressed REST objects (audit ID ledger)

- Date: 2026-12-11
- Scope: the tenancy_canary denied-control selectors: boundary-witness E1 (`kernel/oracles/boundary-witness.ts`
  `sameObjectAnonControl`) and `findDeniedControl` (`kernel/oracles/tenancy-canary.ts`). Both now go through one shared
  primitive, `sameConcreteObject` (`kernel/oracles/tenancy-visibility.ts`).
- Framing: defensive verification-kernel QA. A denied control proves something about the probed object only when it
  addresses that object (`0` FP on clean twins).

## Audit IDs

| ID                                  | Surface                                            | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BH58-TENANCY-BODY-ADDRESSED-CONTROL | `sameObjectAnonControl` (E1) / `findDeniedControl` | `sameConcreteTarget` compares REST requests by operation key, concrete path and query only. An RPC-style REST read (`POST /api/notes.info`) that carries the victim id only in the JSON body passes `targetsExactObject`, but an anonymous or third-tenant denial posting a different id to the same path counted as the same-object denied control. tenancy_canary confirmed a cross-tenant read even though anonymous access to the probed object was never tested (it may be public). | New `sameConcreteObject(ctl, probe, victimId)`: `sameConcreteTarget` AND, when the probe's REST body carries the victim id (bounded match over the key-sorted body), the control must send the same body (key order ignored). That matches how the query is already compared. Path- and query-addressed REST is unchanged. Pins: corpus `bh58-fp-tenancy-body-addressed-anon-control-off-object` (rejects with `missing_same_object_anon_control`) and `tests/tenancy-canary-body-addressed-control-binding.test.ts` (moved id, swapped sibling body selector, off-object third-tenant 404 never cited). Clean twins (control posts the probed body, also with reordered keys; path-addressed REST) still confirm. |

## Notes

- Body equality is required only when the probe body carries the victim id. Anonymous replays of a body-addressed
  read are the same request without credentials, so the clean twin keeps its body.
- `isReadbackOfAnchor` (tenancy-canary.ts) already compared bodies explicitly; the control selectors now match it.
- Requiring the same body for every non-empty REST probe body was rejected: write-mode probes carry the attacker
  mutation canary in the body, so about 30 TPs would be lost.

## R3-05 independent review round 1 (claude-opus-5-5, fresh session): BLOCK, fixed

- The first trigger (bounded id match over the key-sorted JSON body) missed positions `targetsExactObject` accepts:
  a multipart body (JSON escaping turns the CRLF before the id into a letter), a percent-encoded form id (matched only
  in decoded `fact.args`), and a delete-mode probe bound through `deleteParentFk` (the parent id was discarded, so
  controls were checked against the child id only). All three confirmed on the first fix and on main.
- Fix: the "probe body carries the id" test walks every leaf of the raw body, `requestJson` and the decoded `args`
  (the args only when the query does not already carry the id; depth past the bound counts as carrying, fail
  closed). `canaryCore` keeps the `deleteParentFk` id, and both selectors bind the required `targetIds`
  (`BoundaryWitnessInput.targetIds`, `findDeniedControl` `victim.ids`).
- Reviewer bypass pin: `r305-bh58-fp-tenancy-multipart-body-anon-control-off-object` (confirms on main and on the
  first fix, rejects with `missing_same_object_anon_control`). Unit pins: percent-encoded form and delete-mode parent
  FK (`tests/tenancy-canary-body-addressed-control-binding.test.ts`, `tests/tenancy-delete-parent-fk.test.ts`). Clean
  twins (same-body replay) confirm.
- Residual (fails closed): multipart or form clean twins that differ only in boundary or field order are rejected.

## R3-05 independent review round 2 (claude-opus-5-5, fresh session): BLOCK, fixed

- The kernel diff only adds conjuncts. `deleteParentFk` is pure, returns null outside delete mode, and its id only
  widens `targetIds` (more body binding, never less).
- Bypass: the decoded-args walk was skipped whenever any query value contained the id. A navigation query parameter
  echoing the id plus a percent-encoded form body id let an off-object anon 401 bind. Fix: the raw body is also
  form-decoded, and args are excluded only by query key, so body-only args stay bound.
- Reviewer bypass pin: `r305-bh58-review2-fp-tenancy-form-body-id-query-echo-anon-control-off-object` (confirms on
  main and on round 1, rejects with `missing_same_object_anon_control`; same-body clean twin confirms).
- Residuals (non-blocking): the control's content-type is not compared (pre-existing for all REST). An oversized JSON
  body that parses into args but not `requestJson` is unbound only when its id key is also a query key.

## R3-05 independent review round 3 (claude-opus-5-5, fresh session): BLOCK, fixed

- Conjunct-only confirmed for the whole range. Every body position `targetsExactObject` reads (raw text, JSON, form,
  header-boundary multipart, query-key-shadowing body keys) reaches the trigger. The oversized-JSON residual is empty
  (both JSON parsers share one size bound).
- Bypass: body equality compared parsed JSON, so two JSON integer ids above 2^53 that round to the same double bound
  an off-object anon 401. Fix: when the parsed probe body holds a number, the control must send the same raw body
  bytes. Reordered-key twins without numbers still bind.
- Pins: `r305-bh58-review3-fp-tenancy-json-unsafe-integer-id-collision-anon-control-off-object` (confirms on main and
  round 2, rejects now) and reviewer bypass-variant
  `r305-bh58-review3-fp-tenancy-json-array-id-query-key-shadow-anon-control-off-object` (confirms on main). Same-body
  clean twins confirm.
- Residuals (non-blocking, follow-up): `targetsExactObject` probe acceptance shares the lossy integer parse
  (pre-existing); duplicate JSON keys parse to one value; baseline mode binds only the canary id, so a body-carried
  tenant swap is not bound for anon controls (same as main, tenant scope rather than object).

## R3-05 independent review round 4 (claude-opus-5-5, fresh session): APPROVE

- Conjunct-only for the whole range, including the round-3 raw-byte conjunct. The trigger covers every position
  `targetsExactObject` accepts (REST args come only from the query plus a JSON, form or multipart body). The other
  `sameConcreteTarget` control selectors are either gated behind E1 (peer `anonDenied`), unreachable for
  body-addressed probes (`assessUnauthPrivateWitness`), or a separate operation-level oracle (secondary FK).
- Reviewer bypass pin: `r305-bh58-review4-fp-tenancy-json-escaped-id-anon-control-off-object` (the probe id appears
  only after JSON unescaping; confirms on main, rejects now; same-raw-body twin confirms).
- Residual (follow-up ticket, query plane, pre-existing): `queryKey` keeps only the last value of a repeated query
  key, so a probe and an anon control that differ only in the first of two duplicate id values compare equal.
  Fix candidates: a multi-value `queryKey`, or fail closed on duplicate query keys in strict `targetsExactObject`.
- Note: any anon control that passes E1 also passes `findDeniedControl`, so a third-tenant-only variant is pinned by
  unit tests, not the corpus.

## R3-05 independent review round 6 (claude-opus-5-5, fresh session): APPROVE

- Conjunct-only for the whole range, including the round-5 content-type conjunct. `deleteParentFk` is pure and its id
  only widens `targetIds`. The trigger still covers every body position `targetsExactObject` accepts.
- Checked and already closed: a control raw body that repeats a JSON key (lossy last-wins parse) is unobserved under
  C-BIND-1 `operationRequirement`, so it never binds. A JSON-string versus raw-text body collision cannot happen,
  because the oracle graph parses only `{`/`[` bodies.
- Near-miss pin: `r305-bh58-review6-fp-tenancy-json-batch-superset-anon-control`. The anon control body still carries
  the probed id plus a second id. It confirms on main and rejects now with `missing_same_object_anon_control`, and the
  same-body twin confirms. A selector that only asked whether the control carries the id would reopen this case.
