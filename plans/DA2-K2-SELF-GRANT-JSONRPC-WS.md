# Deep Audit R2 K2: self-grant method/body coverage, JSON-RPC read-ness, multi-frame WS (audit ID ledger)

- Date: 2026-12-09
- Scope: confirmation-kernel codec `src/server/protocol/codecs/jsonrpc-ws.ts` (R3-05 lane, no auto-merge), the
  cross-tenant self-grant guard (moved `src/server/boundary/` -> `src/server/verify/cross-tenant-self-grant-guard.ts`
  so it may value-import the canonical kernel `extractWireLeaves`; `boundary -> kernel` is a forbidden layer edge), and
  the `kovo.ws` recorder `src/server/verify/coding-prove/prove-host-dispatch.ts`.
- Framing: defensive verification-kernel QA. Every change is pinned with a vulnerable shape and a clean twin in
  `tests/self-grant-jsonrpc-ws-frame-clean-twin.test.ts`.

## Audit IDs

| ID | Surface | Defect | Fail-closed change |
|----|---------|--------|--------------------|
| DA2-L01-P0-3 | Self-grant guard | Only `POST` / `PUT` were guarded and body leaves came from a private JSON / form walk, so a `PATCH` / `DELETE` or a multipart body naming another tenant's scan persona reached the target and poisoned multi-tenant isolation. | Every RFC 9110 non-replay-safe method is guarded (`!isReplaySafeReadMethod`); body leaves come from the canonical `extractWireLeafSet` (JSON at any depth, form, multipart, XML, ...), unioned with a whole-text scan for non-JSON or ceiling-truncated bodies. `PATCH` path segments match like `PUT`. |
| DA2-L04-P0-1 | JSON-RPC codec | `isReadOperation` guessed reads from the method-name verb (`READ_VERB_RE` / `isReadMethod`), and any `{ id, method, params }` body was JSON-RPC, so `PUT /api/webhooks/42 {"id":42,"method":"get","params":{}}` decoded as a readback. | Verb guessing deleted (supersedes RJ-16): read-ness requires `isReplaySafeReadMethod(httpMethod)`. JSON-RPC is recognized only with explicit `jsonrpc: "2.0"` or a declared `application/json-rpc` media type. |
| DA2-L04-P0-2 | WS codec / `kovo.ws` recorder | The recorder's `{ frames: [...] }` multi-frame envelope was decoded as one opaque frame: requests collapsed to `WS /ws#msg:unknown` and a refused-subscription error frame after an ack read as `ok`. | One encoding (`encodeWsFramesJson`, exported by the codec, used by the recorder); requests and replies (envelope or the raw newline-joined body) decode per frame — real sub-operation ids in order, worst reply outcome wins, substantive only on data-bearing `ok` frames. |
