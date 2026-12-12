# QDIFF-OPERAND-TOKEN-ASYMMETRY — token-asymmetric arms never confirm `query_differential`

Run 3 CWE-89 `FP_P0` Stream 1 (R3-05 kernel lane, stream `fix-qdiff-operand-token-asymmetry`). A clean token /
trigram / full-text search endpoint confirmed `query_differential`: the legacy host-minted pair repeated one operand
word on the true arm and carried two distinct words on the false arm, so search ranking alone told the arms apart.

| ID                                   | Change                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `QDIFF-OPERAND-TOKEN-ASYMMETRY`      | `query-differential.ts`: confirmation precondition `operand_token_asymmetry` (checked last). Every arg group (concrete leaves, JSON-in-string unwrapped; an undecodable body is its own group) carries one `unicodeTokens` multiset on both arms. Over cap fails closed. Lattice: `flash_suppliable`.                                                                                                                             |
| `QDIFF-TOKEN-SYMMETRIC-BOOLEAN-PAIR` | `boolean-differential.ts`: host-minted `booleanPair` arms are true `a>=b` vs false `a=b` (`a > b`, equal width; same operands in the same order, no arithmetic) in every style / breakout frame. `verifyHostBooleanPairShape` re-derives both arms byte-for-byte and replaces the equal-length / char-multiset host-pair check (`verifySqlBooleanBreakoutPair` deleted). `booleanOperands` mints `a` = `x.y`, `bUnequal` = `y.x`. |

Corpus: `r305-qdiff-trigram-token-cardinality-fp` (legacy pair, cross-group token migration, opaque body; all confirm
on `main`) and review pin `r305-qdiff-review-json-carrier-token-asymmetry-fp` (JSON-in-string filter carrier, REST JSON
body field); token-symmetric vulnerable twins still confirm.

Arm shape (v2): the pair flips one operator, so the token multiset, token order and trigram set match and the
original `N=M` loopback fakes read the true arm as a hit. Every false-arm character also occurs in the true arm, which is
one byte longer: a character / length filter that refuses the false arm refuses the true arm too, so it cannot fake a
differential (a strict `<>` vs `=` pair would let an `=`-only filter do that). Host-minted arms bind only through the
host pair (`status_differential` now threads the stamped pair into its triangle and status-boolean checks); worker arms
keep the equal-length / char-multiset / shared-skeleton rules.
