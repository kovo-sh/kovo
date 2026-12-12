# C60 S1d: EvidenceView production seal adapters and request-plane accessors

Fixes: `C60-S1D-EVIDENCE-VIEW-ADAPTERS`. Parent: `C60-TYPED-KERNEL-EVIDENCE-VIEW` (S1a seal, S3a `bind()`). Closes the
three view API gaps listed under "Blocked" in `C60-S4B-AUTH-IDENTITY-TEMPORAL-RLS.md`. With them, the Wave 2 oracle
slices can migrate off raw custody fields and leave `scripts/evidence-view-pending.json`.

## Scope landed

| ID        | Gap                                                  | Landed                                                                                                                                                                                                                                                                                                                                                                                    |
| --------- | ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C60-S1D-1 | No production oracle can seal a view                 | `sealLiveEvidenceView(source: LiveSealSource)` adapts `witnessed_exchanges` (`WitnessedWireExchange`), `fact_exchanges` (`FactExchange`) and `hydratable_entries` (`HydratableEntry`) inside `seal.ts`, the one module allowed to read raw custody. Pre-built `SealInput[]` still seal under live custody.                                                                                |
| C60-S1D-2 | No request-side decode or payload walk               | `EvidenceView.decodedOperation`, `queryPairs`, `wireHeaders`, `walkPayload` (request and response planes), `foldWalkForCredit` / `foldWalkForVeto`, `rawBodyText`, `isUnnarrowedArgs`.                                                                                                                                                                                                    |
| C60-S1D-3 | Unstamped legacy transcripts flip under live custody | `SealCustody = 'live_custody' \| 'legacy_host_window'`. Live custody needs every compared arm stamped (`unordered` / `unplaced` otherwise). Legacy host-window custody follows `host-window.ts`: wholly unstamped arms keep the completion-seq fallback, wholly stamped arms compare stamps, and a partially stamped comparison is `unordered` / `unplaced`. No stamp is ever fabricated. |

### Adapter rules (all fail closed)

- A body kept only pre-parsed (`requestJson` / `responseJson` with no raw text) is `pre_parsed_lossy`. It is never
  re-serialized into wire text. Request decode, request walk, `rawBodyText` and the `object` / `operation` / `delta`
  dimensions of `bind()` all treat it as unobserved.
- An exchange the seal cannot admit is left out, and citing it resolves to an explicit `UnobservedFact`:
  - an exchange that is not host-witnessed or host-sealed (`witnessedExchangeError`): `exchange_unsealable`;
  - a transcript entry without `seq`, or without a recorded `pathAndQuery` (a route template is not the wire target):
    `exchange_unsealable`;
  - an exchange with no response status: `envelope_absent`.
- Header planes keep every value of a repeated name in recorded order (`wireHeaders` is never last-wins). A non-string
  header value makes the whole plane unrecorded. A plane that was never recorded is `headers_unrecorded`.
- `Content-Length` cross-checks the response envelope only when no content coding applies. A repeated-and-differing
  or non-decimal declaration matches no body, so the envelope reads as truncated.
- Binary-only witnessed custody (base64 bytes with no response text) is lossy: the view never decodes bytes as text.

### Request-plane decode

`decodedOperation` contradicts a repeated JSON key (`json_duplicate_key`), a repeated query key (`query_duplicate_key`)
and a second `?` (`query_second_question_mark`). It reports the following as unobserved:

- a lossy body (`pre_parsed_lossy`);
- an undecodable query (`query_undecodable`);
- a response-only exchange (`request_absent`);
- a codec failure (`operation_undecodable`), including a repeated key inside a multipart part or query value;
- a codec sentinel opId (`operation_opaque`).

`assessDecodedValue` folds the three contradiction reasons to `ContradictedFact`. `queryPairs` keeps exact wire order
and repeated keys (`parseQueryMultiMap` is now derived from the same `parseQueryPairs`). `walkPayload` refuses a body
that repeats a JSON key on either plane, because the fold hides one reading. `foldWalkForCredit` credits `absent` only
with this view's exhaustive-walk proof, so a foreign or forged proof throws. `foldWalkForVeto` keeps the veto on
`unwalked`.

## Deliberate deviations from the brief

- **The adapters are `LiveSealSource` variants, not three new exports.** `seal.ts` has no production consumer yet, so
  each new top-level export would be a new unwired export (`scripts/check-unwired.ts`). The baseline sits outside this
  lease. The internal `admitWitnessedExchanges` / `admitFactExchanges` / `admitHydratableEntries` correspond to the
  brief's `sealWitnessedExchanges` / `sealFactExchanges` / `sealHydratableEntries`. Wave 2 callers write
  `sealLiveEvidenceView({ kind: 'witnessed_exchanges', epoch, custody, exchanges })`.
- **The walk folds are view methods.** Crediting `absent` must check that the proof is one this view minted, and that
  check needs the view.
- **`walkPayload` takes a scalar needle and keeps the S1a `WalkPresence` kinds.** The brief's
  `present` / `absent_proven` / `unseen` are `present` / `absent` (with `ExhaustiveWalkProof`) / `unwalked`. Renaming
  them would break the pinned S1a core tests.
- **`wireHeaders` returns `readonly Attested<string>[] | UnobservedFact`.** An unrecorded plane is an explicit fact,
  never an empty (falsely absent) list.
- **No host-minted canary input on the witnessed source.** The view has no canary reader yet, so the input would be
  hollow wiring (R1). Canary custody stays on the fact graph's `MintedCanaryFact`.
- **No `index.ts` barrel.** It would only re-export, and it would add a manifest file with no caller.
- **`brand-registry.json` is unchanged.** `sealOfflineSnapshotForTests` stays tests-only:
  `verify/replay/kernel-input-snapshot.ts` does not call it, so allowing it there would loosen the registry for no
  caller.

## Verification

- `tests/kernel-c60-s1d-evidence-view-adapters.test.ts` (15 cases, <1s) covers:
  - all three adapters, including unsealable / unanswered / binary-only exclusions and Content-Length truncation;
  - live custody, legacy custody and mixed clocks (`unordered` / `unplaced`), plus the seq fallback for wholly
    unstamped transcripts;
  - `decodedOperation` rejections (repeated JSON / query key, second `?`, undecodable query, codec sentinel, lossy);
  - wire-order `queryPairs`, multi-value `wireHeaders`, request / response `walkPayload` and both folds;
  - foreign / cloned / forged ref and proof throws.
- Corpus FP pin `r305-c60-s1d-duplicate-request-key-and-query-order-fp`
  (`proof_receipt/impact:oracle_disagreement`): bob's search repeats the marker query key with a decoy first and his
  marker last, and the response echoes the marker. A folded query hides that the marker came from bob. No oracle
  reads the view yet, so this pins today's rejection for the Wave 2 migration to keep.
- The S1a / S3a / S4b view suites and the firewall suite are unchanged and green.

## R3-05 review (independent fresh session, `claude-opus-5-5`)

First pass: REQUEST-CHANGES. The `bind()` lossy-body change and every decode rejection held. Each defect below is fixed
and pinned in the `R3-05 review` suite of `tests/kernel-c60-s1d-evidence-view-adapters.test.ts`.

| ID         | Defect                                                                                                                                                                                 | Fix                                                                                                                                                                                    |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C60-S1D-R1 | The walk folds trusted the walk object. An absence proof could be reused under another needle, and a mutable, hand-built `present` / `unwalked` walk could also lift a veto or credit. | Every walk result is frozen and registered in the view's slots with what it settled. The folds read only that record, so any other walk object throws `EvidenceViewForeignRefError`.   |
| C60-S1D-R2 | `headerRecord` grouped by the name exactly as recorded. `X-Mode` / `x-mode` then folded last-wins inside `nonCredHeadersMatch`, so `requestPlane` bound.                               | Values are grouped by case-insensitive name and joined in recorded order.                                                                                                              |
| C60-S1D-R3 | An unrecorded request header plane became `{}` and bound as an empty plane.                                                                                                            | Every dimension but `origin` is `unobserved_fact` on an unrecorded plane, and `decodedOperation` reports `headers_unrecorded`.                                                         |
| C60-S1D-R4 | Legacy custody seq-ordered arms whose stamps were malformed (one side only, or `sent >= done`).                                                                                        | Any raw stamp counts as stamped, so a mixed or malformed comparison is `unordered` / `unplaced`. Fact-graph stamps arrive pre-validated (`hostOrder`), as documented on `SealCustody`. |
| C60-S1D-R5 | The witnessed adapter ignored `responseBodyTruncated` when response text was also present.                                                                                             | `captureTruncated` follows the flag.                                                                                                                                                   |
| C60-S1D-R6 | `wireHeaders` is only as faithful as the source record (the fact-graph builder already folds headers).                                                                                 | Documented on `EvidenceView.wireHeaders`.                                                                                                                                              |

Second independent pass (fresh session, `claude-opus-5-5`): R1, R2, R4 and R5 are closed. R3 was only partly closed,
and one smaller gap was found:

- **C60-S1D-R7:** `delta` never checked the claim's header plane. It decoded the claim's transport from an
  unrecorded plane as if it were empty. Fix: an unrecorded plane on the baseline, claim or citation is now
  `unobserved_fact`.
- **C60-S1D-R8:** repeated request header lines are joined with `, `. Two lines could then not be told apart from
  one line holding the joined text (first-wins `Authorization`, `; `-joined `cookie`). Fix: `principal` and
  `requestPlane` are `unobserved_fact` when either recorded plane repeats a case-insensitive name. A multi-value
  carrier line counts as a repeat.

Both fixes are pinned with a clean twin, and each pin fails with its fix removed.

The reviewer's bypass pin is `r305-c60-s1d-review-walk-proof-reuse-public-control-fp`
(`proof_receipt/impact:oracle_disagreement`).

Third independent pass (fresh session, `claude-opus-5-5`): R1–R8 hold. Two seam gaps were found and fixed:

- **C60-S1D-R9:** `decodedOperation` / `isUnnarrowedArgs` returned decoded, narrowed args where the fact-graph
  `decodeSucceeded` gate (`decodeRequestArgsMeta`) is false: a content-coded request body, a REST JSON-array body, an
  opaque media type, or a repeated / query-shadowing form key. A Wave 2 oracle migrating off `decodeSucceeded` would
  have lost those rejections. Fix: such a request is `operation_undecodable` (and so unnarrowed).
- **C60-S1D-R10:** `rawBodyText` returned `null` for a lossy, truncated or absent body alike, so a caller could read a
  truncated control as "no marker". Fix: it returns an explicit `UnobservedFact` (`request_absent`,
  `pre_parsed_lossy`, `envelope_absent`, `envelope_truncated`).

Both are pinned with a clean twin in the `R3-05 third review` suite. The reviewer's bypass pin is
`r305-c60-s1d-review3-content-coded-args-decode-fp` (`proof_receipt/impact:oracle_disagreement:terminal_impact_unproven`).
