# C51-W1: invariants and syntax — retire heuristic accept paths (audit ID ledger)

- Date: 2026-12-09
- Branch: `agents/c51-w1-invariants-and-syntax`
- Scope: `oracle-invariants.ts`, `verify-claims.ts`, `proof-receipt.ts`, `kernel/floor/recipe-verdicts.ts`,
  `kernel/oracles/query-differential.ts`.
- Framing: defensive verification-kernel QA (R3-05 lane). Removals only narrow what confirms; every retired path
  needs independent semantic evidence instead.

## Audit IDs

| ID        | Surface                                          | Defect                                                                                                                                                                                                                           | Guard                                                                                                                                                                                                                       |
| --------- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C51-W1-01 | injection / business-logic / boundary gates      | Wordlist and shape heuristics confirmed: engine-error fingerprint regexes, `sqli_error` query differentials, operand-derived numeric bound attribution, refusal-backed single-step overdraft, login-redirect challenge controls. | Retired. Error text alone never confirms (`error_only_evidence`); malformed-refusal false arms reject; bound crossings need value attribution or a declared event; direct tamper is non-numeric, non-POST, exact-path only. |
| C51-W1-02 | `evaluateClaims` status-only veto (R3-05 review) | The all-2xx arm requirement for `structural_diff` applied only when the claim resolved to injection. Under a generic label a `structural_diff` over 5xx variant arms still waived the status-only veto and confirmed.            | One predicate (`diffArmsOk`) gates both `injPassed` and the status-only waiver. Pin: `c51-r305-erroring-variant-structural-diff-fingerprint-fp` (rejects under all label permutations).                                     |
