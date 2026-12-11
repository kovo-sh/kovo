# BH63 bug hunt: conserved-balance readbacks bound by full request identity (audit ID ledger)

- Date: 2026-12-11
- Scope: confirmation-kernel `verifyConservedBalanceReceipt` (`src/server/proof-receipt.ts`, C-5 readback binding)
  and the BH32 kernel leaf `kernel/support/resource-identity.ts` (new `exactReadKey`).
- Framing: defensive verification-kernel QA. A conserved_balance proof compares one balance before and after a host
  race burst. On shared-path transports (GraphQL, JSON-RPC, body-dispatched endpoints) the object a readback reads is
  selected by the request body, so readbacks of different objects must never compare as one balance (`0` FP on clean
  twins).

## Audit IDs

| ID                                              | Kernel surface                                                                                                                         | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH63-CONSERVED-BALANCE-READBACK-REQUEST-BINDING | `verifyConservedBalanceReceipt` (fingerprint `src/server/proof-receipt.ts:verifyConservedBalanceReceipt:readback-not-bound-to-object`) | BH32's `readKey` bound the baseline, post-burst and serial pre/post readbacks only by `exactResourceKey` (path + canonical query) and actor. Method and request body were never bound. On GraphQL every readback is `POST /graphql`, so a baseline `wallet(id: A)` = 100 and a cited post-burst `wallet(id: B)` = 99 compared as one balance. A correctly debiting server (2x `spend(A, 1)`) then confirmed `under_debit` (actual 1 < expected 2). The serial pre/post readbacks had the same gap. | `readKey` now calls the leaf `exactReadKey(step, rawBody)`: method (upper-cased) + `exactResourceKey` + actor + the raw request body bytes, recovered from the host-built `carrierText` through the existing `parseBodyFromCarrierText` (the exact inverse of `buildCarrierText`). The body is compared byte-exact and never decoded. That rules out JSON duplicate-key collapse, number-precision collapse (integers above 2^53) and key-order aliases, and it leaves no GraphQL or RPC parsing in the kernel. Fail closed: a step that carries a request body (`requestJson` / `requestBody`) whose raw bytes cannot be recovered keys to its own exchange id, so it never matches another readback. Pins: corpus `bh63-conserved-balance-graphql-cross-wallet-readback-fp` (confirms on main via `path-parity`; rejects after) and `tests/proof-receipt-conserved-balance-graphql-readback-binding.test.ts`. That test runs the real `HostFactLog` + `buildRaceConservationReceipt` path and covers the post-burst and serial pre/post cross-wallet rejections, the clean-twin `under_debit` TP, the duplicate-key and big-integer body aliases, and the leaf's method and unbound-body cases. |

## Notes

- Bodyless readbacks (REST `GET`) key exactly as before plus the method, so the BH32 query pins and clean twins are
  unchanged.
- The only extra cost is false negatives: readback bodies that differ by per-request nonces or by insignificant
  whitespace no longer bind. This is the same allowlist trade-off BH32 made for queries.
- Residual (pre-existing, outside this readback scope; tracked in BH32's open residual): the burst-to-burst and
  serial-mutation-to-burst checks still bind only method + `exactResourceKey` + actor + origin. They do not bind
  request-body object fields, so a serial `spend(B, 1)` next to a burst of `spend(A, 1)` on one GraphQL path is not
  told apart. Binding mutation bodies has to ignore per-request nonces (idempotency keys, request ids) without a
  field wordlist (seam rule R2). It needs host-attested dispatch facts (compare BH36's `freshStateToken`
  abstraction) and its own stream.
- Residual (pre-existing on main, not introduced by BH63): request headers that select the object (for example an
  account-id header on one `GET /balance`) are not bound. Binding headers verbatim would make readbacks fail to bind
  whenever request ids, trace ids or rotated cookies differ, and choosing which headers identify the object needs
  host-attested dispatch facts, not a header wordlist (seam rule R2). Same follow-up as BH36's header residual.

## Review

R3-05 independent review, round 1 (`claude-opus-5-5`, fresh session): CHANGES_REQUESTED. When an exchange records
no request headers, `buildCarrierText` writes no header line, but `parseBodyFromCarrierText` also accepts a `{}`
second line as an empty JSON header block (other carrier writers emit one). So a body made of a `{}` line followed by
X recovered as plain X. On a first-value JSON decoder, a prefixed baseline/serial readback (default wallet A) and a
bare post-burst readback (wallet B) then keyed equal and confirmed `under_debit` on a correct server.

Fix: `exactReadKey` takes the entry and the shared carrier parser (dependency-injected, so the parser's other callers
are unchanged). When no headers are recorded and the second carrier line is `{}` with more lines after it, the
readback is unbound. The unit test pins this through the real `HostFactLog` path, next to a headerless clean twin
that still confirms. The reviewer also flagged the header residual above (present on main as well). Reviewer
rejecting pins: `r305-bh63-duplicate-variable-first-wins-readback-fp` (duplicate GraphQL variable key; a decoded-body
key would collapse it) and `r305-bh63-form-body-baseline-cross-wallet-readback-fp` (form-encoded body-dispatched
readback). Both confirm on main and reject after the fix.

Round 2 (fresh `claude-opus-5-5` session): APPROVED. It found no false-positive bypass on any production carrier
path. Every production fact carries a `buildCarrierText` carrier taken from the same headers the step holds, so the
recovered body is the exact recorded bytes. Header-block mismatches and response-suffixed bodies leave the readback
unbound. Rejecting pin: `r305-bh63-jsonrpc-bigint-serial-pre-readback-fp`. It is a JSON-RPC serial pre-readback of a
wallet id that differs only past 2^53, which a decoded-body key would collapse. It confirms on main and rejects
after the fix. Non-blocking notes, kept as residuals:

- Defense in depth: `exactReadKey` treats a step with no `requestJson` / `requestBody` and no recoverable carrier
  body as bodyless. `HostFactLog` always sets `requestJson` when a body was recorded, so production entries can't
  reach that shape. Hand-built transcripts could.
- WS frame texts are joined with newlines (`prove-ws-fact.ts`), so frame boundaries are not bound. WS readback
  bodies were not bound at all on main.
- `content-type` (form vs JSON parsing of the same bytes) belongs to the header residual above.

Round 3 (fresh `claude-opus-5-5` session): APPROVED after a minimal fix. Defect (a weakening relative to main): a
readback whose raw body cannot be recovered was keyed `['unbound', step.id]`, but nothing requires `step.id` to be
unique or equal to `exchangeId`. Two unrecoverable readbacks on different paths that share a `step.id` therefore
keyed equal, so a hand-built transcript confirmed `under_debit` where main (which binds the path) rejected it.
`HostFactLog` always sets `step.id = exchangeId`, so production entries can't reach it. Fix: unbound readbacks key
on `entry.exchangeId`, which `verifyConservedBalanceReceipt` already dedupes across citations, so an unbound readback
never matches another one. Pinned by the unit test `conserved_balance unbound readbacks never match through a shared
step id` (the corpus harness always sets `step.id = exchangeId`, so it can't express this shape). Rejecting corpus pin:
`r305-bh63-method-selected-post-readback-fp`. Every readback is bodyless on one path under one actor, and only the
method of the post-burst readback differs. It confirms on main and rejects after the change.
