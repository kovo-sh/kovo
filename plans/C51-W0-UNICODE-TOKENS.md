# C51-W0: Unicode tokens and drift-only dynamic masks (audit ID ledger + binding spec)

- Date: 2026-12-09
- Scope: `src/server/core/text/unicode-tokens.ts` (new kernel member), `core/text/response-similarity.ts`,
  `core/text/response-diff.ts`, `kernel/support/structural-diff.ts`, `kernel/oracles/query-differential.ts`, and the
  `structural_diff` claim evaluator in `verify-claims.ts`.
- Framing: defensive verification-kernel QA (R3-05 lane). Dynamic values are identified only by drift between repeat
  reads of the same request, never by key names, value shape or length.

## Audit IDs

| ID        | Surface                                                                 | Defect                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Guard                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------- | ----------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| C51-W0-01 | all four tokenizers                                                     | ASCII-only `[a-z0-9]` tokenizers saw no tokens in CJK / Arabic / Thai bodies, and token sets ignored order (`blue red` = `red blue`).                                                                                                                                                                                                                                                                                                                          | One tokenizer (`unicodeTokens`): NFC + locale-free lower-casing; `Script_Extensions` bigrams for unspaced scripts; Letter/Number(+Mark) runs otherwise. Comparisons align token sequences (LCS), so order is a difference.                                                                                                                                                                                   |
| C51-W0-02 | `responseSimilarity`, `diffResponse`                                    | Bodies with no ASCII tokens fell back to an equal-length score: `東京` vs `大阪` scored `1.0` and two distinct HTML 200s could flag `likelySpaCatchall`.                                                                                                                                                                                                                                                                                                       | Token-free bodies score `a === b ? 1 : 0`; non-empty bodies use the order-preserving Dice score.                                                                                                                                                                                                                                                                                                             |
| C51-W0-03 | `structural-diff.ts`, `response-similarity.ts`, `query-differential.ts` | English key-name regexes (csrf / nonce / request-id / etag / ...) and length or shape thresholds (`>=16` hex, `>=24` opaque, digit runs, epoch ranges, clock templates) decided what was "dynamic". Localized or unnamed values leaked through.                                                                                                                                                                                                                | Drift only. Two same-arm reads align; their differing hunks become slots. A later difference is explained only inside a slot and no wider than that slot's drift. A lone read has no slots.                                                                                                                                                                                                                  |
| C51-W0-04 | `structural_diff` claim / worker differential                           | Control and variant reads were compared without send order: batched reads (`c c v v`) let a monotone clock tick between arms and fake a stable delta.                                                                                                                                                                                                                                                                                                          | `assessStructuralDifferential` requires >= 2 reads per arm, distinct host `seq`, and overlapping arm spans (interleaved). Batched arms fail closed (`not_interleaved`).                                                                                                                                                                                                                                      |
| C51-W0-05 | alignment work bound                                                    | A sequence diff is quadratic in the unaligned middle.                                                                                                                                                                                                                                                                                                                                                                                                          | `RESPONSE_DIFF_MAX_TOKENS` (registered via `run-safety-budgets.ts`) bounds each side of the middle after common prefix / suffix trimming. Over it: similarity uses an order-aware shingle multiset (`truncated: true`); kernel comparisons fail closed.                                                                                                                                                      |
| C51-W0-06 | `query_differential` (R3-05 review round 2)                             | Drift only sees noise that differs between same-polarity repeats. A response frozen per distinct request (cache keyed on the request, per-request frozen clock) replays identical bytes when a round repeats the previous round's operands: no slot forms, and a value frozen at each arm's first send reads as a stable true-vs-false delta even under nested consecutive `seq`.                                                                              | New reject `same_request_repeats` (confirmation precondition, checked last): every arg group separating the true and false arms must carry pairwise-distinct values across `t1 f1 t2 f2`, at least one such group must exist, and any carrier header (one value per polarity, so it repeats) fails. Lattice: `flash_suppliable` (the host re-sends fresh rounds), as is `arms_not_nested`.                   |
| C51-W0-07 | `structural_diff` claim (R3-05 review round 3)                          | The round-2 fresh-operand precondition lived in `query_differential` only. A `structural_diff` claim whose arms repeat their separating operand every round (fixed control / variant, or host-minted pairs reused) against a per-request cache replays identical bytes within each arm: no slot forms, and a value frozen per request (an ISO timestamp that `main` stripped by shape) confirmed as a stable delta on `evaluateClaims` and the prove handlers. | `pairedOperandsRepeat` (`query-differential.ts`), checked last in `evaluateStructuralDiffClaim` when the arms are otherwise distinct: every arg group, request header or persona that separates round `i`'s control and variant must carry pairwise-distinct values across ALL reads. Byte-identical arm requests are not a repeat (they cannot key a cache apart); a missing request or over-cap decode is. |
| C51-W0-08 | `structural_diff` claim (R3-05 review round 4)                          | `pairedOperandsRepeat` only compared decoded arg groups, headers and persona. Arms whose separating operand rides in a path segment, the method or an opaque text body decode to no separating group; this read as "byte-identical arms" and passed, so a fixed path-carried operand against a per-request frozen clock confirmed again.                                                                                                                       | Method + path (before `?`) and the raw request body are separating groups too, so they must be pairwise-distinct across all reads when they separate the arms.                                                                                                                                                                                                                                               |

## Binding spec (oracle-facing)

- **Send order (R3-05 review round 1).** Drift only sees noise that varies within an arm, so noise that is constant
  per arm (a clock ticking between batched arms, a period-2 round-robin backend id under `t f t f`) must be made to
  vary inside some arm by the send order:
  - `query_differential`: every exchange carries the host `seq`; the arms must be nested ABBA (`t1 < f1 < f2 < t2` or
    `f1 < t1 < t2 < f2`), else `arms_not_nested`. Nesting makes a per-polarity-constant monotone value constant
    overall, and the inner same-polarity pair defeats alternating noise. The lone baseline read must still equal the
    true arms outside their slots, which also catches period-2 noise across the live `b t f | b f t` rounds.
  - `structural_diff`: >= 2 reads per arm, overlapping arm spans AND at least one back-to-back same-arm pair
    (`c v v c`; never `c c v v` or `c v c v`), else `not_interleaved`.
- **Explained vs ambiguous vs evidence.** A hunk inside a slot (no wider than its drift) is explained. A slot is only a
  lower bound on the dynamic region (repeats can agree on part of a rotating value), so an unexplained hunk that
  overlaps or touches a slot is ambiguous: it is never equality and never evidence. Equality needs every hunk
  explained; a delta (`true ≠ false`, structural delta tokens) needs an evidence hunk that touches no slot.
- **query_differential.** Noise = JSON leaf paths that differ between pair1 and pair2 of one polarity, plus each arm
  read's text slots against its same-polarity repeat. The baseline is a lone read (no slots). `identical_error_envelopes`
  uses the same noise. Any comparison over the alignment ceiling rejects with `input_over_cap`.
- **Fresh operands (R3-05 review round 2).** `query_differential` rejects `same_request_repeats` unless every arg group
  that separates the true and false arms carries pairwise-distinct values across `t1 f1 t2 f2` (freshly minted per
  round, as `ctx.prove.booleanDiff` sends since `c51-w0a-fresh-boolean-operands`: `b t f | b f t` at consecutive `seq`).
  A cache-buster alone is not enough (the separating operand itself must be fresh); carrier headers repeat by
  definition and always fail. Checked last, so every response-plane defect keeps its own reason code.
- **structural_diff.** Each read is annotated with slots against every other read of its arm; round `i` compares the
  `i`-th control and variant reads (send order); the delta is the evidence common to EVERY round.

## Pins

- Rung-1: `tests/unicode-tokens-clean-twin.test.ts` (the 3 required adversarial clean-twin pins: swapped token order,
  equal-length CJK / Arabic, per-minute localized clock drift incl. every tick position and the batched-read veto).
- Corpus: `tests/parity/corpus/c13-fp-compute-query-c51-unicode-clock-drift.json` (`side: fp`; 3 rejecting pins + 2
  confirming twins, run by `tests/kernel-c13-compute-query.test.ts`).
- R3-05 review round 1 (REJECT -> fixed): `tests/parity/corpus/c13-fp-compute-query-r305-c51-review-arm-constant-noise.json`
  (polarity-batched clock, period-2 round-robin text + JSON, slot-straddling banner; ABBA round-robin guard; banner
  twin). Structural-only pins (ABAB round-robin, ABBA clock carry, split-slot banner) in the rung-1 test.
- R3-05 review round 2 (REJECT -> fixed): `tests/parity/corpus/c13-fp-compute-query-r305-c51-review-same-request-repeats.json`
  (frozen-per-request clock with repeated operands, cache-buster-only variant, clean fresh-operand twin, confirming
  fresh-operand positive control at consecutive `seq`). The header-plane corpus twin and BH6-04 header-carried tests
  now reject `same_request_repeats`; the sqli_error pins carry fresh query operands.
- R3-05 review round 3 (REJECT -> fixed): `tests/parity/corpus/r305-c51-structural-frozen-per-request-clock-fp.json` (`side: fp`,
  `evaluateClaims`: repeated true / false operands, per-request frozen ISO clock). Fixed-arm SDK / prove-handler tests now assert
  `same_request_repeats`; a fresh-operand twin in `tests/v8-q35-cap-only-gate.test.ts` still confirms.
- R3-05 review round 4 (fixed in-review): `tests/parity/corpus/r305-c51-structural-path-carried-repeat-fp.json` (`side: fp`,
  `evaluateClaims`: the round-3 frozen-clock pin with the operand moved into a path segment).
- Order migration: existing c13 corpus pins carry nested `seq`; `structural_diff` corpus cases that recorded `c v c v`
  are re-ordered ABBA (every FP still rejects at its original stage, every TP confirms).

## Residual

- A real delta directly contiguous with a rotating value (no stable token between them, e.g.
  `<body data-request-id=N><p>…`) is ambiguous and no longer confirms (recall loss accepted for the slot-boundary
  FP class; the SDK fixtures gained a stable separator).
- Period-k noise phase-locked to the exact nested send pattern AND to the baseline position is not excluded by order
  alone.
- Agent-recorded coding-prove pair-2 arms in `t f t f` order now reject (`arms_not_nested`); host replays mirror the
  recorded pair-1 order.

- `boolean-diff-style-ladder.ts` still compares single reads per style (no repeat read); without key-name masking a
  rotating nonce makes its baseline-vs-true equality fail, so it picks no style (fail closed, recall loss). Needs one
  extra repeat read per style (follow-up stream).
- Hand-authored `structural_diff` claims that batch all controls before all variants now fail closed
  (`not_interleaved`); the host prove handler already sends ABBA order.
- **Header-carried predicates no longer confirm** (`same_request_repeats`): a polarity-consistent carrier header is
  indistinguishable from a repeated operand, and a per-round fresh header value is indistinguishable from a nonce
  (it is excluded from the request key, so the arms fall to `same_request_arms`). Recall loss accepted fail-closed.
- **Coding-prove host replays (resolved).** `kovo-run --prove` settlement used to replay pair 2 (and the boolean
  style replays) byte-identically for `kovo.mint("booleanPair")`, which `same_request_repeats` rejected.
  `prove-query-diff-replays.ts` now mints a fresh pair per replayed pair (style replays `tA fA fB tB`); pinned by
  fresh-operand asserts in `tests/coding-prove-soundness.test.ts` and `tests/prove-topology-style-pivots.test.ts`.
- **C-7 whole-round omission.** With one fresh pair per round, `uncitedBooleanPairRound` (grouped by `challengeId`)
  cannot see a wholly omitted round on the `exchangeIds` path (pinned as a `todo` in
  `tests/query-differential-boolean-custody.test.ts`); needs a host round-group binding.
- `structural_diff` worker reads (`StructuralRead`) carry no request; the fresh-operand precondition runs on the claim
  path (`evaluateStructuralDiffClaim`, C51-W0-07), which the prove handlers re-check.
- **Fixed-arm structural differentials no longer confirm** (C51-W0-07): `ctx.proveBooleanOrTimingDiff` /
  `prove_differential` with fixed control / variant requests (and any arm that omits the separating operand, which repeats as
  absent) fail closed; the drift kernel cannot tell a per-request frozen value from a real delta without fresh operands.
  Host-minted boolean pairs (fresh per round) are unaffected. The worker-side `evaluateWorkerStructuralDiff` has no request
  plane; its callers re-check the kernel claim.
