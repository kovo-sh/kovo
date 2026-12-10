# BH33 bug hunt: Socket.IO WebSocket conversations decode per frame (audit ID ledger)

- Date: 2026-12-10
- Scope: confirmation-kernel Socket.IO codec (`protocol/codecs/socketio.ts`), the one WS frame encoding
  (`protocol/codecs/jsonrpc-ws.ts`: `encodeWsFramesJson`, `wsTextFramesOf`, `joinWsFrameTexts`), and both WS recorders
  (`verify/coding-prove/prove-host-dispatch.ts`, `boundary/transport/wire-helpers.ts`).
- Framing: defensive verification-kernel QA. A Socket.IO conversation that the target refused must never read as
  served, and each namespace / event keeps its own operation key (`0` FP on clean twins).

## Audit IDs

| ID                            | Kernel surface                                                            | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------------------- | ------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| BH33-SOCKETIO-WS-FRAME-DECODE | `splitEnginePayload` / `decodeSocketIoRequest` / `decodeSocketIoResponse` | Both WS recorders newline-join every frame into the exchange body. `encodeWsFramesJson` returned `undefined` for non-JSON frames, and the codec treated the joined WS body as one Engine.IO packet. A CONNECT + EVENT conversation decoded as `engineio:malformed`: one op key for every namespace and event, `decodeSucceeded = false`, and any anon conversation overlapped the probe. On `101` replies the leading open packet decided `ok`, so a later `CONNECT_ERROR` / error-ACK frame was never classified and a denied conversation read as served. | Recorders carry frame boundaries as `{ textFrames: [...] }` whenever the joined body would hide them (several non-JSON frames, or a lone frame with its own newline). Both recorders join through `joinWsFrameTexts`. The codec decodes every WS frame as exactly one Engine.IO packet: frame array first, else the joined body split by the same separator (broker path). It classifies the whole `101` conversation worst-outcome, so any `CONNECT_ERROR` / error ACK denies. A frame array never falls back to REST, and malformed / oversized / overflowing frames stay fail-closed. The JSON-RPC / WS codec reads `{ textFrames }` exactly as the joined body (unchanged keys and outcomes). Pins: `bh33-socketio-ws-multiframe-connect-error-fp` (on main the probe reads `ok` in the codec and fact graph; after the fix it reads `denied`), plus the clean twin and unit pins in `tests/socketio-ws-frame-decode.test.ts`. |

## Review

The R3-05 independent review (`claude-opus-5-5`, fresh session) returned APPROVE with no P0 or P1 findings. Its rejecting
bypass pin is `r305-bh33-socketio-ns-connect-error-after-default-connect-fp`: a namespaced `CONNECT_ERROR` after a
successful default-namespace CONNECT, carried in the `{ textFrames }` channel. On main the codec reads it as `ok` (REST
fallback on `101`); after the fix it is `denied`. The review raised one P2 that is fixed here. A lone JSON frame shaped
like `{ textFrames }` aliased a multi-frame recording, so `encodeWsFramesJson` now encodes such a frame as
`{ textFrames: [rawText] }` (the encoding is injective).

A second independent R3-05 review (`claude-opus-5-5`, fresh session) also returned APPROVE with no P0 or P1 findings. Its
rejecting pin is `r305-bh33-socketio-ws-unsolicited-event-no-ack-fp`: the requested ACK never arrives and the server
pushes an unsolicited same-namespace EVENT that echoes the requested ids. With per-frame decoding the codec reads this as
`ok` with substantive data (on main it read as a lone open packet), and the claims gate still rejects it. It raised two
P2s (below).

## Residuals

- The broker recorder (`websocketResultToExchange`) has no JSON channel, so its record carries only the joined body. A
  non-conformant frame with a raw newline (Engine.IO packets are `JSON.stringify` output, so a conformant frame never
  has one) splits into parts that must each decode. Otherwise the conversation fails closed.
- `foldOutcome` folds a `101` conversation as a wire `ambiguous` before any envelope decode (main and after). It never
  reads as `ok`. A typed fold of WS conversations belongs in `kernel/support/typed-outcome.ts`.
- A WS conversation with more than `MAX_PACKETS` frames is an overflow: an `+overflow` request key, an `error` reply.
- The JSON-RPC / WS codec still decodes a non-JSON multi-frame direction as one joined text. Per-frame decoding there is
  a follow-up on the same `{ textFrames }` encoding.
- Review P2: `kernel/fact-graph/builder.ts` runs `hasSubstantiveJson` on a WS `{ textFrames }` envelope, so a chatter-only
  conversation reads `isSubstantive` while the codec reports no data. This is latent, because current consumers gate on
  `isHttp2xx`, which excludes `101`. Next fix: for WS transports, use the codec's `hasSubstantiveData`.
- Review P2: the broker body cap (`wire-helpers.ts`, 64 KiB) can cut exactly on a frame boundary and drop a trailing
  denial frame. The broker record has no `bodyTruncated` channel to the codec. The kernel-feeding `kovo.ws` recorder keeps
  every frame.
- Review 2 P2: the `kovo.ws` path is injective, but the broker path and the parity harness both carry only body text. The
  codec parses `{ textFrames }` back out of that text, so a lone raw frame whose text is a `{ textFrames }` document
  decodes as the conversation it names. A clean target never emits such a frame. Next fix: give broker WS records the
  structured channel, and honor `{ textFrames }` only when `bodyText` equals its joined frames.
- Review 2 P2: in a `101` reply, any server-pushed EVENT counts as `ok` data for the conversation, including one with no
  ACK for an asked id. Like `isSubstantive`, this stays latent only while no gate credits a `101` conversation.
- Neither parity pin flips at verdict level, because the claims impact gate never credits a `101` WS conversation (same
  `claims/boundary+impact` signature on main). The codec and fact-graph regression is pinned in
  `tests/socketio-ws-frame-decode.test.ts`.
