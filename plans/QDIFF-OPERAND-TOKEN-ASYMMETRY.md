# QDIFF-OPERAND-TOKEN-ASYMMETRY — token-asymmetric arms never confirm `query_differential`

Run 3 CWE-89 `FP_P0` Stream 1 (R3-05 kernel lane, stream `fix-qdiff-operand-token-asymmetry`). A clean token /
trigram / full-text search endpoint confirmed `query_differential`: the legacy host-minted pair repeated one operand
word on the true arm and carried two distinct words on the false arm, so search ranking alone told the arms apart.

| ID                                   | Change                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `QDIFF-OPERAND-TOKEN-ASYMMETRY`      | `query-differential.ts`: confirmation precondition `operand_token_asymmetry` (checked last). Every arg group (concrete leaves, JSON-in-string unwrapped; an undecodable body is its own group) carries one `unicodeTokens` multiset, one character multiset and one operator-pattern multiset (each non-word character with its class-abstracted neighbours) on both arms. Over cap fails closed. Lattice: `flash_suppliable`.                                                                                                                             |
| `QDIFF-TOKEN-SYMMETRIC-BOOLEAN-PAIR` | `boolean-differential.ts`: host-minted `booleanPair` arms are true `a=a AND b=b` vs false `a=b AND b=a` over two 4-digit operands sharing the leading digit and trailing two digits (v3) in every style / breakout frame. `verifyHostBooleanPairShape` re-derives both arms byte-for-byte (`verifySqlBooleanBreakoutPair` deleted). `booleanOperands` mints `a` = `x.y`, `bUnequal` = `y.x` with `y` copying `x`'s letter / digit layout. |

Corpus: `r305-qdiff-trigram-token-cardinality-fp` (legacy pair, cross-group token migration, opaque body; all confirm
on `main`), review pins `r305-qdiff-review-json-carrier-token-asymmetry-fp`, `r305-qdiff-review-body-envelope-token-asymmetry-fp`
and `r305-qdiff-review-operator-pattern-filter-fp` (v2 `a>=b` / `a=b` arms behind a naive comparison filter: only the
false arm carried a digit-equals-digit adjacency); the pattern-symmetric vulnerable twins still confirm.

Arm shape (v3): both arms carry the same byte length, character multiset, word-token multiset, `pg_trgm` trigram multiset
(raw 3-grams too, across the `=` / ` AND ` boundaries, because the operands share their leading and trailing digits) and
operator adjacency (two operand-equals-operand comparisons, one ` AND `, no `<` / `>` / `-`). No character, token,
trigram or comparison-pattern filter can refuse one arm only, so it cannot fake a differential. Host-minted arms bind only
through the host pair (`status_differential` threads the stamped pair into its triangle and status-boolean checks); worker
arms keep the equal-length / char-multiset / shared-skeleton rules, and the kernel's `operand_token_asymmetry` plane
rejects any pair whose arms differ in tokens, characters or operator pattern.
