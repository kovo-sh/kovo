# BH89 bug hunt: compute_expr operands must reach the server only inside the evaluated expression (audit ID ledger)

- Date: 2026-12-11
- Scope: `src/server/kernel/oracles/compute-expr.ts` (`evaluateComputeExprOracle` same_exchange path,
  `evaluateStoredComputeExpr`) and the new kernel sibling `src/server/kernel/oracles/compute-expr-wire.ts` (wire
  decode views moved out of the 799-line oracle, plus the shared operand-provenance check). Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. A product that a clean app can compute from operands it received outside
  the expression is not evidence of server-side expression evaluation. Clean twins still confirm, so the clean path has
  0 false negatives.

## Audit IDs

| ID                                                                                                             | Surface                                        | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                      | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH89-COMPUTE-EXPR-OPERAND-PROVENANCE                                                                           | compute_expr operand provenance (all paths)    | The R3-05 C27-W1-K1 `operand_outside_expr` guard existed only inline in the stored path. The same_exchange path had no operand-provenance check.                                                                                                                                                                                                                                                                                             | One shared operand-provenance module, `compute-expr-wire.ts`, called by both paths: `bareOperandRequest` (factor scan, original position) and `operandOutsideExpr` (A/B twin agreement outside the expressions, minted-id tokens for stored eval reads, one shared expression skeleton). The stored inline copy is deleted. See Notes.                                                                                                                                                                                                                                                                                                                                                          |
| `src/server/kernel/oracles/compute-expr.ts:evaluateComputeExprOracle:review-tightening-not-mirrored-fail-open` | `evaluateComputeExprOracle` same_exchange path | A clean order API that renders `total = qty * price` confirmed as `ssti`. Each challenge carried a template-wrapped `a*b` in `note` and `qty=a`, `price=b` in sibling fields. `answer_in_request` only looks for products, `challengeDefect` only forbids the product inside the expression, `raw_expression_echoed` does not apply because the product came from app arithmetic, and the template wrapper skipped the bare-arithmetic gate. | Same_exchange now runs both checks. Unit proof: `tests/kernel-compute-expr-same-exchange-operand-outside-expr.test.ts`. Corpus: `bh89-compute-expr-same-exchange-operand-outside-expr-fp` (`kernelPins`: 14 rejecting variants across same_exchange and stored mode confirm on base and reject on HEAD; 3 twins confirm on both).                                                                                                                                                                                                                                                                                                                                                               |
| `src/server/kernel/oracles/compute-expr-wire.ts:mintedTokens:transport-header-id-collision`                    | `operandOutsideExpr` stored-mode minted ids    | `mintedTokens` tokenized transport headers. A true positive was refuted when twin B's `Date` seconds equalled A's new id (A's id lost own-minted status; `prove-prg-and-stored-compute-expr` failed ~1 in 7). The same plane was an FP: twin reads differing only by numerals present solely in each store's `Date` header passed as minted-id frames.                                                                                       | Minted ids come only from the store response record: body, JSON view and the created-object `Location` from the shared `exchangeNamesCreatedLocation` anchor (no header wordlist). Corpus: `bh89-compute-expr-stored-date-header-id-collision-fp` (fp pin confirms on base, rejects on HEAD; tp pin refuted on base, confirms on HEAD). R3-05 bypass case `bh89-r305-stored-non-record-location-header-token-fp` (`X-Request-Id`, cross-origin `Location`, `Location` fragment). Known false negative: ids minted only outside the record (`X-Created-Id`, non-201/302/303 `Location`) refute; small-integer collisions inside B's store body (timestamps, counts) remain an open FN follow-up. |

## Notes

- **Shared check (`compute-expr-wire.ts`), used by both paths.**
  - `bareOperandRequest`: declared factor digits anywhere outside an expression, in any cited request. This is the
    existing C27-W1-K1 scan, kept at its original early position, so every pinned reject reason is unchanged.
  - `operandOutsideExpr`: challenges A and B must be the same request outside their own expressions. The comparison
    covers the most-decoded target, body, JSON body and verbatim header lines in wire order. Stored mode compares the two
    stores, and also the two eval reads. An eval read may differ from its twin only in tokens that address an id its
    own store response returned (the token holds that response token, with no digit outside it; expressions masked).
    Both declared expressions must share one skeleton: each expression with its own two factors cut once. An expression that swallows sibling data carries the operands as residue, which differs between A and B whatever the separator or spelling. Shared template constants (`ratio({a}, 1, {b})`) and code syntax (`;`) stay legal.
  - It runs last, just before the privileged-actor gate, so earlier pinned reasons keep winning.
  - Why A against B rather than against the control: a stateless clean app receives identical operands for both
    challenges, so it cannot answer two distinct products. That holds for any operand spelling (leading zeros, exponent,
    hex, other numerals), factorisation, arithmetic split or plane. Legitimate per-request scaffolding that both
    challenges share (a `page=2` query, a code-eval wrapper with digits, a trailing sibling field) keeps confirming.
- **Round 1 R3-05 review (`claude-opus-5-5`, fresh session): REJECT.** The first diff only hoisted the factor-string
  scan. Leading-zero, exponent, hex, alternative-factorisation and sum-split siblings, plus an expression declared to
  span the sibling fields, still confirmed. The twin-agreement check closes all of them. Pins:
  - same_exchange: `ce-sx-operands-{leading-zero,exponent,sum-split}-siblings`, `ce-sx-operands-request-headers`,
    `ce-sx-operands-percent-encoded-siblings`, `ce-sx-expression-swallows-sibling-fields`
  - stored: `ce-st-eval-query-leading-zero-operands`, `ce-st-store-sibling-leading-zero-operands`
  - Every FP pin confirms on base and rejects on HEAD. The twins confirm on both: `ce-sx-twin-operands-inside-expr`,
    `ce-sx-twin-form-encoded-expr`, `ce-st-twin-clean-two-step`.
- **Round 2 R3-05 review (`claude-opus-5-5`, fresh session): REJECT.** The first separator list (`"`, `&`, CR, LF)
  missed `;`, so `;`-joined form siblings and `Cookie` pairs swallowed by the declared expression still confirmed. The
  reviewer's session stopped partway, so this round's hunt was incomplete. Rather than growing the separator list, the
  skeleton-agreement rule above replaces it. Pins: `ce-sx-expression-swallows-{semicolon,unlisted-separator}-siblings`
  and `ce-sx-expression-swallows-cookie-pairs`, each confirming on base and rejecting on HEAD.
- **Round 3 R3-05 review (`claude-opus-5-5`, fresh session): REJECT.** Header lines were case-folded and sorted. A
  and B could send one header name twice in differing case, with the values swapped, and the lines matched while the
  app read different operands. Header lines are now compared verbatim in wire order. Pin:
  `ce-sx-operands-duplicate-header-case` confirms on base and on the round-2 head, and rejects on HEAD. This session
  also stopped early, so the minted-id allowance, expression blanking, decode-depth asymmetry and skeleton probes stay
  open for the dispatcher review lane.
- **Round 4 R3-05 review (`claude-opus-5-5`, fresh session): REJECT.** The prover could declare the expression as the
  request text running from one sibling field's value to another's (`<a>&price=<b>` in a form body, the JSON member
  run in a JSON body, and the same in the stored store request). Each factor then appears once, the skeleton matches
  between A and B, and blanking the span hid the operand fields from both scans. All three variants confirmed on the
  parent and on the round-3 head. New rule (`fillsControlSlot` in `compute-expr-wire.ts`, run first inside
  `operandOutsideExpr`): every decoded plane that carries the expression must be a control plane with one occurrence
  of the control literal replaced by a carrier. The carrier must hold the expression and none of the characters that
  frame the literal in the control (for example `=`/`&` in a form, `"` in JSON, `:` in a header line). A declared
  expression can then span no sibling data, and a challenge cannot move it into another field. A control whose
  literal is the whole plane (host template-slot bodies) has no frame characters. Its carrier is the whole plane,
  which the app took as one value in the control. Pins: `ce-r4-expr-spans-factor-only-siblings`,
  `ce-r4-json-expr-spans-factor-only-siblings` and `ce-r4-stored-expr-spans-factor-only-siblings`, each confirming
  on the parent and on the round-3 head, and rejecting on HEAD. Three existing twins sent a sibling field only in the
  challenges (`page=2`, a trailing `note=x`, and 2000 expression-carrying `q` pairs). The first two now send that
  sibling in the control too and still confirm. The 2000-pair linearity stress now expects `operand_outside_expr`,
  and a 2000-sibling same-shape variant keeps the confirm path inside the time bound.
- **Round 5 R3-05 review (`claude-opus-5-5`, fresh session): REJECT.** Five bypasses, each confirming on base and on the
  round-4 head:
  - A declared literal that is a substring inside a token (same_exchange and stored) gave neighbour chars (`-`) that
    frame no field.
  - A literal that is the whole form-urlencoded body had no frame at all.
  - A non-verbatim expression echo in the store response minted its operand tokens as ids.
  - The lenient `&#…;` decoder swallowed query operands from the decoded views.

  Round-5 rules, all in `compute-expr-wire.ts`:
  - The control literal occurrence must be token-bounded.
  - The carrier may hold none of the separator characters (non-token chars) that the control plane uses outside the
    slot. The only exception is bracket characters that the carrier keeps balanced, so template syntax inside a
    GraphQL or HTML string slot still counts and never closes the slot.
  - JSON bodies and `requestJson` compare structurally. The control and challenge must have the same shape and
    leaves, except one string leaf that refills the slot.
  - A whole-plane slot counts only for an untyped or `text/*` body, which the app reads as one value.
  - Each plane binds to the same control plane (target, body, JSON body; header lines by their own `name:` prefix).
  - A store-response token holding a challenge factor is an expression echo, never a minted id.
  - `&#…;` decodes only when every character is a digit.

  Pins: `ce-r5-substring-literal-dash-frame`, `ce-r5-stored-substring-literal-dash-frame`,
  `ce-r5-whole-plane-literal-form-body`, `ce-r5-stored-minted-id-from-expression-echo` and
  `ce-r5-entity-decoder-swallows-query-operands`. The reviewer's 20 round-5 probes (cookie, letter frame, cross-plane,
  encoded frame char, JSON/raw disagreement, minted echoes, repeated literal) all reject.

- **Round 6 R3-05 review (`claude-opus-5-5`, fresh session): REJECT, escalated.** Eight clean-app inputs confirmed
  on HEAD, and all eight also confirm on base `1763e8ed1`. They have three root causes:
  1. **Decode-depth skip (fixed).** An expression declared one decode round deeper than the plane skipped the slot
     check, while blanking hid its shallower form. A plane now carries the expression when any of its decode views
     holds any expression view, which is the same set the A/B and factor scans blank. Pins:
     `ce-r6-decode-depth-unslotted-expr`, `ce-r6-stored-decode-depth-unslotted-expr`.
  2. **Open: the separator set comes only from the control's own text.** Some separators the app's grammar uses never
     appear in the control outside the slot: a keyless query literal (`?<lit>`), a path-tail literal followed by an
     appended query (same_exchange and stored), a nameless cookie value, or a JSON document inside a form field. In
     those cases the carrier can add sibling fields.
  3. **Open: a whole untyped or `text/*` body is not always one value.** A Go `json.Decoder` reads it as JSON
     regardless of content type and ignores trailing data, which strict `JSON.parse` rejects.
- **Why escalate instead of a round-7 patch.** Rounds 2 through 6 each replaced one guess at the app's field grammar
  (separator lists, frame neighbours, plane separators) with another, and each round found a grammar the guess
  missed. The kernel cannot know an app's parser. Both the declared expression and the declared literal are
  prover-chosen spans, so any request-side span rule is a guess. The remaining failure class needs a cross-layer
  design that is outside this lease. Proposal: the host attests the expression's grammar. `mintMathChallenge`
  (`prove-host-mints.ts`) would validate operand-slot templates against an allowlisted expression grammar, and the
  receipt would carry the mint, so the kernel binds `expr` to a host-minted value whose non-factor text cannot hold
  field structure. A/B agreement already confines every per-challenge byte to `expr`. Root cause 2/3 fixtures are
  held outside the repo, at `~/.cache/bh89-review-r6/` on the authoring host, for that follow-up stream. The
  review also flagged one finding outside this diff: the `controlRendersLiteral` exemption to the bare-arithmetic gate
  confirms a clean dimension field (`"4817x3923"` -> pixels) on base and HEAD alike.
- **Round 7 R3-05 review (`claude-opus-5-5`, fresh session): APPROVE after one fix.** The diff only adds rejections.
  The one loosening, strict `&#…;` decoding, applies to request carriage and response echo alike. The minted-id
  allowance accepted any numeral-free read token that held _any_ store-response token, so twin eval reads could
  differ by per-challenge text. For example, operands spelled as words beside `ok` from `{"id":102,"ok":true}`
  confirmed on base and on the round-6 head. Twin read tokens now have to match once each one's own minted id is
  masked out, and each id must be one only its own store response returned (`sameMintedSlot`). That also closes
  the narrower channel where the twins pick different tokens both responses share (`ok` vs `true`). Pin:
  `bh89-r305-review7-stored-eval-word-operands-fp` (`ce-r7-stored-eval-word-operands-beside-ok-token`,
  `ce-r7-stored-eval-shared-token-choice`, plus the `n<id>.ok` in-frame twin). New fail-closed residual: an eval
  read whose id also appears in the twin's store response (for example a store response that lists earlier notes)
  no longer confirms. Root causes 2 and 3 from round 6 stay open for the host-attested grammar follow-up.
- **Round 8 R3-05 review (`claude-opus-5-5`, fresh session): APPROVE after one fix.** `operandOutsideExpr` assumes A
  and B receive disjoint operands. Stored mode enforces that (4 distinct operands), but same_exchange only required
  distinct factor pairs. A factor shared by A and B could therefore ride identically beside both expressions in a
  non-digit-bounded spelling (`price=0392`, `price=3.92e2`). Twin agreement held, and a clean quote endpoint computing
  `(int)qty * price` from the expression's leading operand confirmed on base and on the round-7 head. Same_exchange
  now requires 4 distinct operands (`challenge_not_distinct`). Pin:
  `bh89-r305-review8-same-exchange-shared-factor-sibling-fp`. Host follow-up, outside this lease: the same_exchange
  second mint in `prove-host-settlement.ts` passes no `disjointFrom`. About 0.45% of 3-digit mints share a factor and
  now fail closed.
- **Corpus reach.** The parity harness does not feed compute_expr inputs from top-level corpus exchanges, so the
  top-level case rejects on the generic proof-receipt path on both base and HEAD. The discriminating pins are the
  `kernelPins`, which `tests/kernel-compute-expr-same-exchange-operand-outside-expr.test.ts` runs against the real
  `evaluateComputeExprOracle`.
- **Reason text.** `operand_outside_expr` lost its `stored mode:` prefix because it now applies to every path. The code
  was already in `refuted-reject-codes.ts`, so the reject lattice needs no new entry.
- **Residuals.** All of these fail closed:
  - Challenges whose requests legitimately differ per request outside the expression (rotating CSRF tokens, request
    nonces) no longer confirm.
  - Challenges whose headers differ only in order or name case no longer confirm.
  - Challenges minted from different expression templates for A and B no longer confirm. Host-minted B reuses A's
    template.
  - Challenges whose request differs from the control outside the literal's slot (a sibling field, query parameter
    or second expression copy sent only in the challenges) no longer confirm. The control must be the same request
    with the literal in the expression's slot, which the host's template-slot and stored-compute paths already send.
  - Carriers that contain a separator character the control plane uses elsewhere (for example ERB `<%= %>` in a
    form or query, whose `=` frames form pairs) no longer confirm, nor do controls whose literal sits inside a token
    or is a whole typed (form / JSON) body.
  - Operands planted through uncited session state (an uncited request between A and B) are outside the kernel's view,
    as they already were for the stored path.
