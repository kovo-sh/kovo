# BH35 bug hunt: balance-conservation credit from non-JSON request bodies (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel balance-conservation hydration (`v8-oracle-hydrate.ts` `authorizedCreditTotal`,
  `deriveBalanceConservationOperands`) and the request-body adapter in `host-fact-log.ts`.
- Framing: defensive verification-kernel QA. An authorized deposit whose amount sits only in a form or multipart
  request body must count as authorized credit. An amount the host cannot read must never count as minted value
  (`0` FP on clean twins).

## Audit IDs

| ID                            | Kernel surface                                                                                                                                             | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH35-BALANCE-FORM-BODY-CREDIT | `authorizedCreditTotal`, `deriveBalanceConservationOperands` (fingerprint `src/server/v8-oracle-hydrate.ts:authorizedCreditTotal:lossy-adapter-fail-open`) | `toImpactStep` keeps a non-JSON request body as a raw string, and `findNumericField` cannot read a string. A form-encoded deposit with no amount echo was therefore skipped. Two acked race-batched form deposits of 50 (balance 100 -> 200, conserved) read as 0 authorized credit and 100 minted (`race_batch_multiplicity`). The same server with JSON bodies was judged conserved. | Adapter: `decodeRequestFields` (`host-fact-log.ts`). Structured, JSON-text or blank bodies read as JSON. Any other raw body is decoded through the Operation IR codec (`decodeProtocolRequest`: form / multipart fields, query excluded), with strict finite decimals as numbers and repeated keys as lists. A body with nested keys (`a[b]` / `a.b`) or a whitespace key stays opaque, because the server's key folding is unknown. Reader: `requestCredit` returns the request's one numeric credit amount. It returns NaN when the body is a scalar, when credit fields hold only non-numbers, or when two credit-field numbers disagree. A NaN total rejects the operands (`unexplained_credit_amount`), so an unexplained credit is never minted value. `hasNegativeRequestAmount` also reads the decoded value. Pins: `bh35-form-body-race-deposits-conserved-fp` (confirms on main, rejects after the fix), the eight `r305-bh35-*-fp` review pins, and `tests/balance-credit-request-body-decode.test.ts`. The unit file covers the adapter contract, form / multipart / JSON credit parity, the positive twin (100 -> 300 with form bodies still confirms), an external-source form top-up counted as credit, and every fail-closed amount shape. The positive twin is a unit pin, not a corpus TP, because the mutation fuzzer's composite harness does not carry `v8OracleInput`. |

## Review

R3-05 independent review ran in two rounds (`claude-opus-5-5`, fresh sessions).

- **Round 1** pinned `r305-bh35-multipart-mixedcase-fp` and `r305-bh35-untyped-form-body-fp`. Both reject after the fix and confirm on main. It also found two bypasses that confirm on main and on the first cut: a bracket-notation form key (`r305-bh35-bracket-form-key-fp`) and a credit key holding an object (`r305-bh35-nested-credit-object-fp`).
- **Round 2** pinned `r305-bh35-scalar-json-body-fp` and found three more cases.
  - A regression, `r305-bh35-form-funding-source-topup-fp`. A form top-up that names an external source and destination reached the key-name-only `isInternalTransferRequest`. Its amount was then excluded from credit, so the top-up confirmed; main rejected it.
  - A first-match undercount, `r305-bh35-form-action-flag-credit-fp`. A numeric submit flag under a higher-priority credit key was read as the amount.
  - Dotted nested keys, `r305-bh35-dotted-form-key-fp`.

Final fix:

- Transfer detection keeps main's semantics. It reads only the recorded structured body, and a missed transfer can only add authorized credit.
- `requestCredit` fails closed on any unread or ambiguous credit amount.
- The adapter keeps dotted-key bodies opaque.

- **Round 3** (final) confirmed that every earlier finding is fixed. It found two more bypasses, both of which
  confirm on main.
  - A readable credit number next to an unreadable credit field was taken as the amount, both for form bodies with
    exponent notation and for JSON string siblings: `r305-bh35-unread-sibling-credit-fp` and
    `r305-bh35-json-string-sibling-credit-fp`. `requestCredit` now returns a value only when exactly one credit value
    was seen and it is a number.
  - A literal `;`, which legacy form parsers split on, let the host read a different amount than the server credits:
    `r305-bh35-form-semicolon-separator-fp`. The adapter keeps any decoded field whose key or value contains `;`
    opaque. This is a fail-closed superset of the reviewer's url-encoded-only suggestion.

- **Re-verification pass** (author, after rebasing onto main). A form key containing whitespace was decoded verbatim, but
  PHP-style parsers turn a space in a key into `_` and drop leading spaces, so `deposit amount` is credited as
  `deposit_amount` while the host read only a sibling `amount`: `bh35-form-whitespace-key-fold-fp`. The adapter now
  keeps any whitespace-keyed body opaque, in the same fail-closed class as bracket and dotted keys.

- **Round 4** (independent, `claude-opus-5-5`). A form-declared deposit whose bytes also parse as a JSON object was
  read as JSON (`amount` 50), while the server's form split credits an `amount` pair embedded in a memo string (150):
  `r305-bh35-form-declared-json-text-fp` (confirms on main). The adapter now keeps any form- or multipart-declared body
  that parses as a JSON object opaque, so its credit reads NaN.

All fourteen BH35 pins reject.

## Residuals (outside this fix)

- `isInternalTransferRequest` matches key names only, for JSON bodies too, and this predates BH35. A top-up from an external funding source that names a source and a destination is excluded from credit. A sound internal-transfer test would require both endpoints to be accounts in the before/after balance map.
- A 2xx mutation whose request has no credit-keyed field still counts as 0 credit instead of failing closed. Examples: an amount only in the query, positional JSON-RPC params, GraphQL inline arguments, or a JSON-string form part. An echo whose credit fields disagree is still read first-match. Failing closed for the claimed probe actions would change TP recall, so it needs its own corpus pins.
- The benign-control conserving check (`authorizedCreditTotal(mid, all)`) now reads form-body control deposits. A
  control deposit combined with a probe deposit whose amount appears only in the query (read as 0, the residual
  above) confirms where main rejected only because it was blind to the form body. The same chain with a JSON control
  body already confirms on main. Closing this needs the probe residual above: fail closed when a probe mutation has
  no readable credit field.
- Bracket-, dot- and whitespace-keyed form deposits fail closed instead of being credited. Decoding them needs nesting in the shared REST codec (`protocol/codecs/rest.ts` `decodeFormFields`).
- Other request-field readers in `v8-oracle-hydrate.ts` still read `step.requestJson` raw: the login tenant `findFirstStringByKeys`, the token / entity / correlation leaf matchers, and reflected-token collection. The same holds for `v8-oracle-families.ts` `hasPrivMutKey`. They serve other oracle families and need their own pins.
