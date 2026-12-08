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

## Residuals (out of scope, left open)

- Colon-scoped single-token DSL terms (`field:value`) remain admissible because they are indistinguishable from
  scalar literals such as ISO timestamps. The kernel's existing predicate and parity gates still apply to them.
