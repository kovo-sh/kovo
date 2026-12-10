# C51-W0: Unicode tokens and drift-only dynamic masks (audit ID ledger + binding spec)

- Date: 2026-12-09
- Scope: `src/server/core/text/unicode-tokens.ts` (new kernel member), `core/text/response-similarity.ts`,
  `core/text/response-diff.ts`, `kernel/support/structural-diff.ts`, `kernel/oracles/query-differential.ts`, and the
  `structural_diff` claim evaluator in `verify-claims.ts`.
- Framing: defensive verification-kernel QA (R3-05 lane). Dynamic values are identified only by drift between repeat
  reads of the same request, never by key names, value shape or length.

## Audit IDs

| ID        | Surface                                                                 | Defect                                                                                                                                                                                                                                          | Guard                                                                                                                                                                                                                                                   |
| --------- | ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C51-W0-01 | all four tokenizers                                                     | ASCII-only `[a-z0-9]` tokenizers saw no tokens in CJK / Arabic / Thai bodies, and token sets ignored order (`blue red` = `red blue`).                                                                                                           | One tokenizer (`unicodeTokens`): NFC + locale-free lower-casing; `Script_Extensions` bigrams for unspaced scripts; Letter/Number(+Mark) runs otherwise. Comparisons align token sequences (LCS), so order is a difference.                              |
| C51-W0-02 | `responseSimilarity`, `diffResponse`                                    | Bodies with no ASCII tokens fell back to an equal-length score: `東京` vs `大阪` scored `1.0` and two distinct HTML 200s could flag `likelySpaCatchall`.                                                                                        | Token-free bodies score `a === b ? 1 : 0`; non-empty bodies use the order-preserving Dice score.                                                                                                                                                        |
| C51-W0-03 | `structural-diff.ts`, `response-similarity.ts`, `query-differential.ts` | English key-name regexes (csrf / nonce / request-id / etag / ...) and length or shape thresholds (`>=16` hex, `>=24` opaque, digit runs, epoch ranges, clock templates) decided what was "dynamic". Localized or unnamed values leaked through. | Drift only. Two same-arm reads align; their differing hunks become slots. A later difference is explained only inside a slot and no wider than that slot's drift. A lone read has no slots.                                                             |
| C51-W0-04 | `structural_diff` claim / worker differential                           | Control and variant reads were compared without send order: batched reads (`c c v v`) let a monotone clock tick between arms and fake a stable delta.                                                                                           | `assessStructuralDifferential` requires >= 2 reads per arm, distinct host `seq`, and overlapping arm spans (interleaved). Batched arms fail closed (`not_interleaved`).                                                                                 |
| C51-W0-05 | alignment work bound                                                    | A sequence diff is quadratic in the unaligned middle.                                                                                                                                                                                           | `RESPONSE_DIFF_MAX_TOKENS` (registered via `run-safety-budgets.ts`) bounds each side of the middle after common prefix / suffix trimming. Over it: similarity uses an order-aware shingle multiset (`truncated: true`); kernel comparisons fail closed. |

## Binding spec (oracle-facing)

- **Interleaving soundness argument.** With overlapping arm spans, a monotone value (clock, counter) cannot stay
  constant within each arm while differing between arms: a control read after a variant read would carry a value at
  least the variant's. So it drifts inside some arm, and that arm's slot explains the cross difference.
- **query_differential.** Noise is the union of (a) JSON leaf paths that differ between pair1 and pair2 of the same
  polarity and (b) text drift slots of each arm read against its same-polarity repeat. The baseline is a lone read
  and has no slots. `identical_error_envelopes` now uses the same noise (not an empty mask). Any comparison over the
  alignment ceiling rejects with `input_over_cap`.
- **structural_diff.** Delta tokens are the unexplained hunks minus positions inside either side's drift slots.
  Equality is hunk-level: a hunk wider than its slot is unequal. Similarity is the share of first-read tokens outside
  the delta.

## Pins

- Rung-1: `tests/unicode-tokens-clean-twin.test.ts` (the 3 required adversarial clean-twin pins: swapped token order,
  equal-length CJK / Arabic, per-minute localized clock drift incl. every tick position and the batched-read veto).
- Corpus: `tests/parity/corpus/c13-fp-compute-query-c51-unicode-clock-drift.json` (`side: fp`; 3 rejecting pins + 2
  confirming twins, run by `tests/kernel-c13-compute-query.test.ts`).

## Residual

- `boolean-diff-style-ladder.ts` still compares single reads per style (no repeat read); without key-name masking a
  rotating nonce makes its baseline-vs-true equality fail, so it picks no style (fail closed, recall loss). Needs one
  extra repeat read per style (follow-up stream).
- Hand-authored `structural_diff` claims that batch all controls before all variants now fail closed
  (`not_interleaved`); the host prove handler already sends ABBA order.
