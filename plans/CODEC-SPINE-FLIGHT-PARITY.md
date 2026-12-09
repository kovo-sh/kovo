# Codec spine: RSC-over-REST through Flight, one Flight framer, multipart slot parity (audit ID ledger)

- Date: 2026-12-08
- Branch: `agents/fix-sl-codec-spine-and-flight-parity`
- Scope: Pillar 2 / Lens 3 wire-protocol codec spine (`L3 #1, #2, #3, #5, #6`). Confirmation-kernel files touched:
  `protocol/codecs/rest.ts`, `protocol/codecs/graphql.ts`, `core/http/next-flight.ts`.
- Framing: defensive verification-kernel QA (control vs. variant, clean-twin `0` FP). Every fix narrows a codec
  toward fail-closed; none widens what can decode as `ok`.

## Audit IDs

| ID | Lens item | Defect | Fix / guard |
|----|-----------|--------|-------------|
| CSP-01 | L3 #1 (P0) | The REST codec decoded a 2xx `text/x-component` body (RSC `GET`) as plain text, so an in-band Flight auth-fallback digest or a login-redirect digest read as `outcome: 'ok', hasSubstantiveData: true`. | `decodeRestResponse` routes Flight bodies through `classifyNextActionResponse`: auth digests / login redirects -> `denied`, every other error row, cut chunk, or empty body -> `error`. Pinned by `tests/codec-parity-rsc-rest.test.ts` (codec outcome agrees with `projectRscFlightProps`). |
| CSP-02 | L3 #2 (P1) | `trace-witness-modes.ts` had a private Flight framer (blind `\n` split, own row regex, no body ceiling), so text inside a length-prefixed `T` row could forge JSON rows and the walker read bodies the classifier rejects. | `readFlightRows` / `isFlightMediaType` exported from `next-flight.ts` (body ceiling now inside the framer); trace witnesses use them. Pinned by `tests/flight-framer-parity.test.ts`. |
| CSP-03 | L3 #3 (P1) | Multipart bodies produced no REST `argSlots`, and a GraphQL multipart upload (`operations` part) collapsed into REST `POST /graphql`. | Multipart parts decode as body slots (`filename=` parts typed `file`); GraphQL reads the sole `operations` part as its envelope. Pinned by `tests/slot-vs-ir-argslot-parity.test.ts`. |
| CSP-04 | L3 #5 (P1) | Engine catalog skeleton `kind` and the briefing tRPC procedure list used private tRPC / GraphQL / multipart regexes that disagreed with the Operation IR transport. | `buildRedactedBodySkeleton` and `trpcProceduresOfRoute` derive the transport from `decodeProtocolRequest`. Pinned by `tests/catalog-ir-transport-parity.test.ts`. |
| CSP-05 | L3 #6 (P1) | Nothing stopped new ad-hoc Flight media-type comparisons, Flight row-head regexes, raw `/trpc` / `/graphql` substring checks, or direct `protocol/codecs/*` imports outside the spine. | Down-only static ratchet `tests/codec-spine-invariant.test.ts` (runs in `run-fast-tests.sh`). |

## Review

R3-05 independent fresh-session review is chained by `kovo-dispatch --kernel-review` on this branch; the reviewer
records `Reviewed-by:` and the rejecting bypass pin.
