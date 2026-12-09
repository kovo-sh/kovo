# C42-W1-08: one bidirectional wire-envelope multipart decoder (audit ID ledger)

- Date: 2026-12-09
- Scope: `src/server/protocol/codecs/rest.ts` (confirmation-kernel manifest file), the non-kernel slot codec
  (`slot-codec.ts`, `slot-codec-framings.ts`), the protocol barrel, and the boundary operation ledger.
- Framing: defensive verification-kernel QA. Request decoding only; no response classifier, oracle, or verdict path changes.
  `rsc-flight-projection.ts` and `xml-response-projection.ts` are untouched.

## Audit IDs

| ID | Surface | Defect | Guard |
|----|---------|--------|-------|
| C42-W1-08-01 | `parseMultipartFields` (Operation IR multipart fields, kernel) | The kernel split the body on the bare `--<boundary>` marker. It decoded parts after the RFC 2046 close delimiter (epilogue), parts behind a longer `--<boundary>X` lookalike line, and parts of an unterminated envelope. A server and the bidirectional slot codec read none of these. A smuggled `$ACTION_ID_<id>` field or GraphQL multipart `operations` field therefore named a multiplexed operation the server never ran, and smuggled fields became kernel args. | `decodeMultipartEnvelope` in `codecs/rest.ts` is THE RFC 2046 decoder. The kernel field projection reads only a header-declared envelope (`boundarySource: 'header'`), and a missing close delimiter or part header block yields no fields, never a partial set. Pinned by `tests/wire-envelope-roundtrip-parity.test.ts` and the rejecting corpus case `c23-wire-envelope-multipart-smuggling-fp`. |
| C42-W1-08-02 | Duplicate multipart parsers (`slot-codec-framings.ts` `parseMultipartEnvelope` / `extractMultipartBoundary`; `operation-ledger.ts` regex part-name scan) | Three multipart parsers disagreed on delimiters, unquoted `name=`, `filename*=`, and unnamed parts, so the forked wire request, the ledger shape, and the kernel decode could each see different fields. | Both are deleted. The slot codec frames parts from `decodeMultipartEnvelope` (byte-exact GetPut is unchanged). The ledger reads part names from it through the protocol barrel. The seeded round-trip property test pins `encode(decode(x)) === x` across REST JSON, form, multipart, GraphQL, tRPC, Next.js Server Action, and Engine.IO, and it pins kernel/slot-codec part-set parity. |

## Retained fail-closed invariants

- `codecs/rest.ts` 2xx error-envelope vetoes are unchanged. A 200 `{"ok":false,"error":...}` body (any language) is never `ok` and
  never substantive. It is pinned with non-English variants.
- Engine.IO detection stays structural (`?EIO=` / `transport=` / WebSocket on the `/socket.io/` mount) in `codecs/socketio.ts`.
  The slot codec has no second Engine.IO sniffer.

## Residuals

- Needs independent R3-05 fresh-session review (`claude-opus-5-5`) and a reviewer-authored rejecting bypass case before merge.
- Total kernel manifest bytes grow because the canonical parser is now kernel-resident. The guards baseline is updated in its
  own `chore(kernel)` commit.
