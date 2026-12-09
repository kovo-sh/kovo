# VS-FIX-5B: WebSocket wire + Flight / GraphQL / batch codec fixes (audit ID ledger)

- Date: 2026-12-09
- Scope: `src/server/boundary/transport/{broker-ws,ws-broker,transport-websocket}.ts`,
  `src/server/verify/coding-prove/{prove-host-dispatch,prove-ws-external}.ts`, and the confirmation-kernel manifest
  files `src/server/core/http/next-flight.ts`, `src/server/protocol/codecs/graphql.ts`,
  `src/server/protocol/operation-ir.ts`.
- Framing: defensive verification-kernel QA. Wire decoding only; no oracle verdict logic changes.
- Guard: `tests/vs-fix-5b-ws-and-codecs.test.ts` (<5s Rung-1, loopback only; every case fails on the pre-fix tree).

## Audit IDs

| ID           | Surface                                       | Defect                                                                                                      | Guard                                                                                                                                                                                             |
| ------------ | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| VS-FIX-5B-01 | `defaultWsTransport` frame loop               | `FIN` ignored: continuation frames (`0x0`) were recorded as separate text messages.                         | Reassemble opener + continuations into one message; a continuation without an opener (or a new opener mid-fragment) fails closed with an error.                                                   |
| VS-FIX-5B-02 | `defaultWsTransport` send path                | Every `sendMessages` frame was sent before the server's `connection_ack`.                                   | A `connection_init` opener holds the rest of the script until `connection_ack` arrives.                                                                                                           |
| VS-FIX-5B-03 | `defaultWsTransport` settle                   | The post-send wait was clamped to 1200ms (800ms with no sends), cutting off slower replies.                 | Wait up to the caller `timeoutMs` until every sent message has drawn a reply, then settle after a quiet window that each new message re-arms.                                                     |
| VS-FIX-5B-04 | `defaultWsTransport` TLS dial                 | IP-literal hosts were passed as the TLS `servername` (RFC 6066 §3).                                         | Omit SNI for IP literals (same rule as `WebSocketSession.connect`).                                                                                                                               |
| VS-FIX-5B-05 | `recordWebsocketExchange`                     | Multi-frame JSON was newline-joined before parsing, so `requestJson` / `responseJson` came out `undefined`. | Parse each frame: one frame -> its value, several -> an array of per-frame values; any non-JSON frame -> `undefined`.                                                                             |
| VS-FIX-5B-06 | `untilFirstNext` (`kovo.ws`) + `ws-broker.ts` | A script `initMessage` (`connection_init` + payload) was rejected, and the init frame had no payload.       | Lift the `connection_init` payload into `GraphqlWsSubscriptionPlan.initPayload`; init frames carry it.                                                                                            |
| VS-FIX-5B-07 | `WebSocketSession` / `runGraphqlWsExchange`   | A server close frame (`0x8`) was dropped, so its code / reason (e.g. `4401` / `4403`) was lost.             | `WebSocketSession.closeInfo` records them; the conversation result carries `closeCode` / `closeReason`.                                                                                           |
| VS-FIX-5B-08 | `scanFlightBody` (`next-flight.ts`)           | Flight `T` text-chunk rows never set `sawDataRow`, so a long string action result came out as `rsc_error`.  | A `T` text row is a data row (no wordlist classification of its text).                                                                                                                            |
| VS-FIX-5B-09 | `parseGraphqlDocument` (`graphql.ts`)         | Operation and fragment-definition directives made the whole document fail to parse.                         | Parse them. Operation directives join every root node's signature; fragment-definition directives join the expanded nodes. The arg view (`rawVars`) still fails closed on them (R6-BYPASS-3 pin). |
| VS-FIX-5B-10 | `rawGqlEnvs` (`operation-ir.ts`)              | GraphQL multipart requests (`operations` field) failed the arg view and collection-selection match.         | Fall back to the sole `operations` multipart JSON field, the same envelope `parseGraphqlRequestView` reads.                                                                                       |
| SL4-04       | `recordWebsocketExchange` exchange id         | The target-authored `x-kovo-exchange-id` upgrade header became the recorded exchange id.                    | The WS exchange id is always host-minted (`<runId>:r<round>:ws<seq>`), and the header is dropped from the recorded headers.                                                                       |
| SL4-05       | `decodeProtocolResponse` (`operation-ir.ts`)  | Batch decoders accepted under-arity answers and JSON-RPC id mismatches.                                     | `guardBatchArity`: GraphQL / tRPC item count below the sub-operation count, or JSON-RPC response ids that are not exactly the request's non-notification ids -> `error`.                          |
| VS-FIX-5B-11 | `guardBatchArity` (`operation-ir.ts`)          | R3-05 review: the arity / id failure also cleared `hasSubstantiveData`, so an anon reply whose id the server type-normalized (served data) dropped out of every public-route veto and the attacker probe confirmed. | The failure keeps the decoder's `hasSubstantiveData` (outcome stays `error`); pin `r305-vs5b-jsonrpc-anon-id-mismatch-public-veto-fp`. |

## Residuals

- Array-encoded tRPC batch inputs (`?batch=1&input=[..]`) stay fail-closed in `decodeRequestArgsMeta`. They are pinned
  as an R6-BYPASS FP in `tests/kernel-onf-protocol-tenancy.test.ts`, and tRPC servers reject non-object batch inputs.
  `codecs/trpc.ts` still decodes them; reconciling that codec is a separate (non-kernel) stream.
- `app/kovo-scan-runtime-ws.ts` counts `elapsed >= timeoutMs` as a tarpit timeout. A raw probe to a server that
  never answers a sent message now waits up to the caller `timeoutMs` (previously clipped at 1200ms).
- R3-05 review: a Flight `T` text row is now a data row with no wordlist classification, so a long error/denial *text* result on a probe reads as `success` (inline string rows are classified). A confirm still needs victim-bound content.
- R3-05 review: the multipart `operations` arg view ignores the `map` part, which can replace a mapped variable server-side.
