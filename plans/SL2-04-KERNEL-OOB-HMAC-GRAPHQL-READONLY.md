# SL2-04: OOB callback HMAC coverage + one read-only GraphQL classifier (audit ID ledger)

- Date: 2026-12-08
- Source: Shift-Left R2 Lens 4 (`SL2-04`), stream `fix-sl2-kernel-oob-hmac-graphql` (R3-05 kernel review lane).
- Framing: defensive verification-kernel QA. Both fixes tighten fail-closed checks; clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fix / fail-closed invariants |
|----|---------------|-----|------------------------------|
| SL2-04-SL2-02 | `oob` receipt rule (`proof-receipt.ts` `signOobCallback` / `verifyReceipt`) | The callback HMAC covered ids, token, origin, delivery and `receivedAtMs` only, so `custodyBoundary` (K4 tier), `injectedAtMs` and `stage` could be rewritten after signing. With a signing key, an event with no `callbackSignature` passed on the mere presence of `hostSignature` (any string, e.g. `'x'`). | The canonical HMAC now covers every verdict-bearing field (`stage`, `injectedAtMs`, `latencyMs`, `custodyBoundary{tier, probeExchangeId}`). The `hostSignature` branch is verified cryptographically with `verifyHostRecordSignature` (the same `signHostRecord` HMAC the composite plane signs OOB records with). Unsigned events still fail closed under a key. |
| SL2-04-SL2-04 | Read-only GraphQL classification (`oracle-invariants.ts` `isReadOnlyGraphqlRequest` vs `boundary/browser/scoped-browser-request-policy.ts` `isReadOnlyGraphqlOperation`) | Two regex classifiers disagreed. The oracle rejected batches, raw-document bodies and any `mutation` text inside string literals, and the boundary rejected introspection that selects `mutationType`/`subscriptionType`. The same request could be a read on one plane and a write on the other. | Both planes delegate to `isReadOnlyGraphqlPayload` (`protocol/graphql-document-ops.ts`). It is built on `parseGraphqlDocument`, the top-level token parse now shared with `parseGraphqlOperationSelection` in `protocol/codecs/graphql.ts`. A payload counts as read only when every operation in the document is a `query` (a named operation must exist). Malformed, unparseable, truncated, persisted-hash-only and opaque payloads fail closed. The boundary's destructive-name scan reads mutation root fields from the same parser, and an unparseable document exposes its full text (fail closed). |

## Pins

- `tests/movea-proof-receipt.test.ts` (`SL2-02 ...`): tampered `custodyBoundary.tier` / `injectedAtMs` / `stage` and
  bogus `hostSignature` (`'x'`, unsigned 64-hex, wrong key) all reject. Genuine `callbackSignature` and `signHostRecord`
  signatures still confirm.
- `tests/graphql-readonly-parity.test.ts`: a case table asserts that the boundary and oracle planes give the same verdict.
- Independent R3-05 review and the rejecting FP bypass corpus case are owned by the fresh-session reviewer (`--kernel-review`).

## Kernel byte ratchet

`protocol/graphql-document-ops.ts` joins the manifest (1,932 B). `oracle-invariants.ts` (-541 B), `proof-receipt.ts` (-3 B)
and `codecs/graphql.ts` (+14 B, still under the 35,840 B cap) offset part of that. The net reviewed loosening is +1,402 B.
