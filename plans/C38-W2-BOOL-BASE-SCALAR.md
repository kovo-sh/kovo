# C38-W2: fail-closed scalar boolean `baseValue` guard (audit ID ledger)

- Date: 2026-12-08
- Scope: kernel leaf `kernel/support/boolean-base-scalar.ts`, `kernel/support/boolean-pair.ts` (`mintHostBooleanPair`),
  `proof-kernel/boolean-differential.ts` (`verifyBooleanTriangleBinding`), and the mint seams that call them
  (coding-prove `kovo.mint("booleanPair")`, inline style ladder, deterministic floor).
- Framing: defensive verification-kernel QA. Clean twins stay `0` FP. Plain scalar positive controls keep confirming.

## Audit IDs

| ID | Surface | Defect | Guard |
|----|---------|--------|-------|
| C38-W2-01 | host-minted boolean pair `baseValue` | Only `baseValue.trim().length > 0` was checked. An intentional query-DSL endpoint (a `q` that evaluates a structured filter language) legitimately evaluates a whole filter clause passed as the base, plus its tautology and contradiction arms, so `query_differential` confirmed a clean twin. | `booleanPairBaseValueRejection`: `numeric` requires a finite numeric literal. Every style rejects comparison/grouping/comment syntax and whitespace-joined clause connectives. Enforced at `mintHostBooleanPair`, the kernel triangle binding (`base_binding`), coding-prove `kovo.mint` (`sandbox_api_misuse`), the inline ladder (skips inadmissible styles), and the floor (mode parity). Pin: `boolean-base-query-dsl-clause-fp`; unit pins in `tests/boolean-base-scalar-guard.test.ts`. |
| C38-W2-02 | kernel scalar base guard (`booleanBaseClauseRejection`) | R3-05 review: clause shapes outside the first denylist still bound in `verifyBooleanTriangleBinding` and minted: symbolic connectives (`&&`, `\|\|`), `!` negation, `[]`/`{}` grouping, the `not`/`in` word connectives, and whitespace-joined field-scoped terms (implicit-AND `field:value field:value`). | Denylist extended to those shapes; single-token colon terms stay admissible (residual below). Pin: `boolean-base-symbolic-connective-dsl-fp`. |
| C38-W2-03 | `numeric` style base (`booleanPairBaseValueRejection`) | C38-W2-01 required a numeric literal, which rejected unquoted-identifier positives (ORDER BY column bases such as `name`): `tests/query-diff-rest-graphql-shaping.test.ts` vulnerable twins stopped confirming. | `numeric` (unquoted context) admits a numeric literal or one bare identifier token (`[A-Za-z_][\w.]*`); whitespace, signs, operators and clauses stay rejected. |
| C38-W2-04 | `query_differential` carrier arg (`booleanCarrierRejection`, prove-host `booleanPairCarrierRejection`) | A plain scalar base passed the mint guard while the script embedded the minted handle at the tail of a hardcoded query-DSL prefix inside one request arg, so an intentional filter endpoint confirmed a clean twin. | The kernel validates every decoded baseline arg the true arms rewrite, and the prove host validates the decoded arg enclosing the handle: `intentional_query_dsl_slot`. Pin: `c13-fp-compute-query-r305-dsl-carrier-prefix`. |
| C38-W2-05 | `query_differential` carrier grouping (R3-05 review of C38-W2-04) | The C38-W2-04 check ran per decoded leaf. A script could split the clause prefix and the scalar base into sibling values of the same arg (repeated query key, which the shared decoder collapses to the last value; `q[]` keys; JSON array items; repeated form fields) or add the DSL arg only on the true/false arms. An endpoint that joins siblings then confirmed a clean twin, end to end through the prove host. | The kernel groups sibling values (index segments dropped, raw repeated query keys restored through the capped leaf walk) into one space-joined carrier. Every group a true arm rewrites must exist in the baseline and be a data literal. Pin: `c13-fp-compute-query-r305-dsl-carrier-split` (5 FP variants + 2 confirming scalar twins). |

## Residuals (out of scope, left open)

- Colon-scoped single-token DSL terms (`field:value`) remain admissible because they are indistinguishable from
  scalar literals such as ISO timestamps. The kernel's existing predicate and parity gates still apply to them.
- A single bare identifier under `numeric` style (for example a DSL boolean field name) is admissible for the same
  reason: it is indistinguishable from an ORDER BY column. Clauses built from it stay rejected.
- Header-borne carriers (C38-W2-04/05): the request decoder does not surface headers as args, so a query-DSL clause
  carried in a custom request header is not carrier-checked by `query_differential` or the prove host. Checking
  per-request headers wholesale would reject header-injection positives whose baseline carries a browser-style value.
