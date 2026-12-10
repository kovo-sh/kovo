# BL-R2-C3: Operation IR split + protocol barrel deletion (audit ID ledger)

- Date: 2026-12-10
- Stream: `bl3-k6-opir-split-caps` (`DECISION: BL-AUDIT-R2-C3 -> a`)
- Scope: `src/server/protocol/operation-ir.ts` (confirmation-kernel), new `src/server/protocol/operation-args.ts`
  (kernel, call-graph reachable from fact-graph / tenancy-canary), new non-kernel
  `src/server/protocol/investigator-status.ts`, deleted `src/server/protocol/index.ts`.
- Framing: defensive verification-kernel QA. No new verdict path; one fail-closed tightening of two walk bounds.

## Audit IDs

### BL-R2-C3-OPIR-SPLIT

- **Surface:** `operation-ir.ts` (850 LOC, over the 800-line budget) carried non-kernel investigator views and the
  argument-metadata walks beside the kernel decode.
- **Fix:** `semanticHttpStatus` / `protocolRequestOfArm` move to non-kernel `investigator-status.ts` (callers import it
  directly; `operation-ir.ts` no longer exports them). The request view (`toRequestView`, `lowerHeaders`) and the
  argument walks (`decodeRequestArgsMeta`, `extractSelectorValues`, `canonicalArgShape`,
  `graphqlCollectionSelectionMatches`) move verbatim to `operation-args.ts`; `operation-ir.ts` re-exports the walks
  as the one kernel-facing IR surface. `operation-ir.ts`: 850 -> 528 LOC.
- **Pin:** `tests/operation-args-walk-bounds.test.ts` ("split IR surface").

### BL-R2-C3-PROTOCOL-BARREL

- **Surface:** `protocol/index.ts`, a second import path that duplicated a subset of `operation-ir.ts` and the only
  route to the multipart / WS frame codec primitives.
- **Fix:** deleted. Its 5 production and 3 test importers import `operation-ir.ts`, which now re-exports
  `decodeMultipartEnvelope` / `encodeWsFramesJson` (codecs stay internal to `./codecs/*`).
- **Pin:** `tests/operation-args-walk-bounds.test.ts` (identity of the re-exported codec primitives).

### BL-R2-C3-IR-WALK-CAPS

- **Surface:** unnamed walk bounds in the IR argument walks (`256` leaves, `64` array items, `32` batch operations).
- **Defect:** `canonicalArgShape` sliced arrays to their first 64 items, so two arrays differing only past the bound
  shared one canonical shape; `rawGqlEnvs` sliced a GraphQL batch to its first 32 envelopes. Both returned a
  truncated-prefix answer instead of failing closed (`extractSelectorValues` already failed closed on the same bound).
- **Fix:** the bounds are named and registered as `kovo-cap: physical:IR_ARG_WALK_DOS_GUARD`; an over-bound array has
  no canonical shape (`null`) and an over-bound batch has no envelopes (`null`), so every caller fails closed.
- **Pin:** `tests/operation-args-walk-bounds.test.ts` (bound / bound+1 clean-twin pairs).

## Residuals

- `trpcBatchItems` does not exist; a shared tRPC batch-index helper (the index-key check duplicated between
  `codecs/trpc.ts` `wireShapeProcedures` and the args walk) needs `codecs/trpc.ts` in a lease.
