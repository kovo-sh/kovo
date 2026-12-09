# C47-S0D-FP02: compute_expr documented-calculator soundness (audit ID ledger)

- Date: 2026-12-09
- Scope: `src/server/kernel/oracles/compute-expr.ts` (`same_exchange` mode only; `stored` mode unchanged).
- Framing: defensive verification-kernel QA. Tightening only: no previously rejected input can now confirm.

## Audit IDs

| ID           | Surface                      | Defect                                                                                                                                                             | Guard                                                                                                                                                                                                                                               |
| ------------ | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C47-S0D-FP02 | `compute_expr` same-exchange | An intentional calculator endpoint (bare arithmetic evaluated by design, numeric benign control) confirmed `code_eval`: the oracle had no calculator-grammar veto. | `bare_arithmetic_expression`: the wrapper a challenge adds inside the control literal's slot framing must carry syntax outside calculator grammar, unless a non-numeric control literal renders verbatim (the slot is shown to be a text renderer). |

## Pins

- Corpus: `tests/parity/corpus/c47-fp02-documented-calculator.json` (`side: fp`; 5 rejecting bypass variants + 2 confirming twins).
- Rung-1: `tests/kernel-compute-expr-calculator-fp.test.ts`; clean stressor `FP-02` in `tests/helpers/quirk-kit/clean-stressors.ts`.
- R3-05 review: `tests/parity/corpus/r305-fp02-calculator-json-escaped-whitespace.json` (JSON-escaped whitespace
  `\n` / `\t` / `\r\n` / `\uXXXX` in a raw serialized plane read as code syntax and bypassed the veto; grammar now
  admits JSON string escapes).

## Residual (needs an intent input or an extra differential arm)

- A calculator that echoes non-arithmetic input verbatim while evaluating arithmetic still passes the rendered-control
  exemption, and a lenient calculator that strips template delimiters still passes the wrapper check.
