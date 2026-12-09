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
| CSP-06 | R3-05 review of CSP-01 | CSP-01 delegated every 2xx `text/x-component` body to the Flight classifier, so a JSON denial envelope that also carries `data` (not a Flight stream) decoded as `error`, which the impact invariants read as partial data (a served record) and confirmed a cross-tenant read; `main` denied it. | Only non-JSON bodies take the Flight path; a JSON-parseable body (or JSON-only record) keeps REST envelope rules. Pinned by corpus `r305-csp-flight-ct-json-denial-envelope-partial-data-fp` and `tests/codec-parity-rsc-rest.test.ts`. |

## Review

R3-05 independent fresh-session review (`claude-opus-5-5`, 2026-12-08): one regression found and fixed (CSP-06). Other kernel
edits audited: the shared framer's body ceiling moved into `readFlightRows` (same fail-closed result for `scanFlightBody`),
`headerCI` / `hasMediaType` / `isHttpAuthDeniedStatus` are behavior-identical relocations, multipart REST arg slots add body
leaves only (op id unchanged), and the GraphQL `operations` part decodes only when it is the sole such part. Open residual
(pre-existing on `main`): a multipart `/graphql` request with a duplicated `operations` part still falls back to URL `?query=`.
