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

## Residuals (out of scope, left open)

- Colon-scoped single-token DSL terms (`field:value`) remain admissible because they are indistinguishable from
  scalar literals such as ISO timestamps. The kernel's existing predicate and parity gates still apply to them.
- A single bare identifier under `numeric` style (for example a DSL boolean field name) is admissible for the same
  reason: it is indistinguishable from an ORDER BY column. Clauses built from it stay rejected.
