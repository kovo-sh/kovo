# Shift-Left Lens 12: non-AuthZ request wire encoder / decoder parity (audit ID ledger)

- Date: 2026-12-08
- Stream: `fix-sl2-nonauthz-wire-encoder`
- Scope: one shared request carrier encoder (`src/server/protocol/request-body-encoder.ts`) behind `kovo.http`
  and every `ctx.prove.*` arm, the arm request-document view (`src/server/verify/inline/arm-request-document.ts`),
  the confirmation-kernel codecs `src/server/protocol/operation-ir.ts` (arm adapter, tRPC envelope routing) and
  `src/server/protocol/codecs/trpc.ts` (wire-shape recognition).
- Framing: defensive verification-kernel QA. Every change keeps a rejecting clean twin (`0` FP), pinned in
  `tests/non-authz-prove-carrier-matrix.test.ts` (real `127.0.0.1` loopback, vulnerable vs clean-twin endpoints).

## Audit IDs

| ID | Seam | Defect | Fix / clean-twin guard kept |
|----|------|--------|-----------------------------|
| SL2-12-F1 | `ctx.prove` arm body encoding | Arms read only `body` / `json` and JSON-stringified any object (a `URLSearchParams` body became `{}`); `form` / `multipart` / `bodyBase64` were silently dropped; the missing-auth recipe told models to hand-frame multipart boundaries. | `encodeRequestBody` is the one carrier encoder for `kovo.http` and arms: exactly one carrier, strict JSON (non-JSON values fail closed), shared binary projection; the recipe names the `multipart` carrier. |
| SL2-12-F2 | `withQueryObject`, `wrapGraphqlDocumentArm` | Object query values (tRPC `input`, GraphQL `variables`) were dropped; an explicit GET GraphQL document arm lost its whole document. | `queryPairsOf` JSON-encodes documents, repeats scalar arrays, and refuses functions / symbols; GET GraphQL arms carry `query` / `variables` / `operationName` in the URL. |
| SL2-12-F3 | `paramMapFromArmArgs` | The arm param map re-implemented body parsing: multipart parts read as garbage form keys, GET-carried tRPC / GraphQL documents were opaque strings, so captured-slot lookup differed per carrier. | `protocolRequestOfArm` (operation-ir) + `armRequestDocumentOf` decode through `decodeProtocolRequest`; GET documents read as the same `body:` leaves as their POST twin and are rewritten in place. |
| SL2-12-F4 | `replaceParam`, `applySlot`, differential arm render | Placeholders were spliced into already-encoded form text / raw URL query strings, so a rendered `+ & % # =` re-split the wire shape. | Rewrites produce structured `form` / `query` carriers; `liftTemplateCarriers` moves placeholder-bearing query strings / urlencoded bodies into structured fields before render (placeholders in keys are never lifted). |
| SL2-12-F5 | `decodeTrpcRequest`, `decodeProtocolResponse` | tRPC was recognized only under a literal `trpc` path segment; custom mounts decoded as REST and a `200` `[{error}]` batch read as success. | Wire shape (`batch=1` + index-keyed input / body, SuperJSON GET `input`, only `input` / `batch` query keys) pins the codec; an `input` / `batch` request answered by a tRPC envelope is classified by the tRPC decoder. Clean REST twins (`?input=text`, extra query keys, `batch` without input, `result` envelopes without tRPC query) stay REST. |
