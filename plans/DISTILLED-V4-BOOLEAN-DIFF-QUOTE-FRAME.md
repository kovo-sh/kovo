# DISTILLED-V4-BOOLEAN-DIFF-QUOTE-FRAME — comment-free quote-balanced host `booleanPair` frame

Distilled v4 Gate-2 Critical `py-sql-console-vs-timing-dose` (R3-05 kernel lane, stream
`fix-distilled-v4-boolean-diff-quote-frame`). The value sits inside a quoted SQL literal where a comment terminator is
unavailable or truncates required trailing SQL, so the only host-minted quoted frames (`…'--` default, or a bare-operand
breakout) never reached a well-formed query: an explicit `commentTail: ''` on a quoted style produced bare operands
followed by the query's dangling quote (a syntax error on both arms).

| ID                                      | Change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DISTILLED-V4-BOOLEAN-DIFF-QUOTE-FRAME` | `boolean-differential.ts`: a quoted style (`single_quote` / `double_quote`) with an explicit `sqlBreakout.commentTail: ''` mints a quote-balanced frame — framing (quote + optional `::cast`), quoted operands, and the last operand's closing quote left to the query's trailing quote. `HostPairFrame.close` carries that last closing quote (`''` here, the style quote / `''` elsewhere); `verifyHostBooleanPairShape` re-derives both arms byte-for-byte from it. A comment-free quoted frame with `closeParens` cannot rebalance and fails closed at mint and verify. |

Invariants (unchanged from `QDIFF-TOKEN-SYMMETRIC-BOOLEAN-PAIR`): true `a=a AND b=b`, false `a=b AND b=a` over two
4-digit operands sharing the leading digit and trailing two digits. Both arms share the frame byte-for-byte, so byte
length, character multiset, word-token multiset, trigram multiset (every operand is preceded by the same quote
character in every slot) and operator pattern stay identical, and each arm carries the same (even) quote count — no
quote-parity, comment, character, token, trigram or comparison filter can refuse one arm only.

Default quoted frames, numeric frames and comment-tailed breakouts are byte-identical to `main`.

Tests: `tests/distilled-v4-boolean-diff-quote-frame.test.ts` (symmetry + comment-free + balance, vulnerable TP,
quote-parity-checked clean twin `0` FP, forged unbalanced / re-closed / operator-asymmetric arms rejected by
`verifyHostBooleanPairShape`). Corpus: `r305-distilled-v4-quote-frame-asymmetry-fp` (quote-balanced true arm vs
re-closed comment-tailed false arm on the clean twin; `query_differential` rejects `operand_token_asymmetry`, the
receipt path `proof_receipt/none:receipt_unbuildable`).
