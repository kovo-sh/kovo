# C60 — Typed kernel EvidenceView

Ticket: `C60-TYPED-KERNEL-EVIDENCE-VIEW`. Execution stream: `C60-EVIDENCE-VIEW-EXEC`.

## Goal

Kernel oracles should get a sealed, value-less `EvidenceView` instead of raw host exchanges. Each view then
enforces these rules once, for every oracle:

- No `seq`-only chronology.
- No folded query keys or pre-parsed lossy JSON.
- No pruned "absence" walks.
- No LLM claim credited as evidence.

## Wave 0 / S1a — core foundation (this slice)

There is no wiring yet. `bind()` attaches in S3, after the `support/evidence-binding.ts` cycle is broken. Nothing in
this slice imports `evidence-binding.ts`, `reject-lattice.ts` or `refuted-reject-codes.ts`.

| File                                                   | Role                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/shared/brands.ts`                                 | Value-less brands: `EvidenceViewSeal`, `AttestedExchangeRef`, invariant `BoundEvidenceBrand<D>`, `Attested<T>` (no `.value`), taint box `Claimed<T>`, `ExhaustiveWalkProof`, `RegisteredWireCheck<T>`.                                                                                                                                                  |
| `scripts/brand-registry.json`                          | `seal.ts` is the sole `ownerFile` of all seven. Test-only minter `sealOfflineSnapshotForTests` is registered with `allowedCallersManifest: scripts/brand-registry.json`, whose top-level `files` is empty, so no `src/**` / `scripts/**` file but the owner may reference it (`tests/**` is unscanned).                                                 |
| `src/server/kernel/evidence-view/types.ts`             | ADTs (`TimelineEpoch`, `HostOrderRelation`, `WindowPlacement`, `Unobserved/ContradictedRejectSuffix`, `Unobserved/ContradictedFact`, `DecodedValue<T>`, `EnvelopeCompleteness`, `WalkPresence<T>`, `BoundEvidence<D>`, `EvidenceView`), `EvidenceViewForeignRefError`, and the `assessDecodedValue` fold.                                               |
| `src/server/kernel/evidence-view/wire-completeness.ts` | Pure leaf. It returns raw results and never mints. It holds the lossless query multi-map (decoded keys), the raw-wire JSON decode (deep-frozen; `ok: true` is unrepresentable for `pre_parsed_lossy`), `assessEnvelopeCompleteness`, the unpruned `walkPayload`, and `isUnnarrowedArgs`.                                                                |
| `src/server/kernel/evidence-view/seal.ts`              | Sole minter. It does closure-keyed `WeakMap` ownership per view (a foreign or spread-cloned handle throws). It provides `order` / `placeIn` via `kernel/support/host-window.ts`, `foldPlacementForVeto` / `foldPlacementForCredit`, `wrapClaim`, `corroborateClaim` (seal-minted `EXACT_WIRE_SCALAR` only), `vetoFromClaim`, and `assessViewOwnership`. |

### Design decisions

- **Ownership is identity.** Each sealed view owns a closure-scoped `WeakMap`. Kernel purity forbids module-level
  mutable collections, so there is no global registry. `{ ...att }` type-checks (TS spreads symbol keys), so the
  runtime identity check is the real guard. `{ ...att, value: x }` is also rejected at compile time.
- **Live vs offline custody.** Under live custody, `order` / `placeIn` return `unordered` / `unplaced` when any arm is
  unstamped or the arms are cross-epoch. Offline corpus snapshots (test-only minter) keep host-window's seq-only
  fallback for wholly unstamped transcripts. `seq` is never compared outside `host-window.ts` (BH94 guard).
- **Veto vs credit polarity.** A veto stands unless its arm is provably `before` or `after` the window (`unplaced`
  keeps the veto). Credit needs `inside`. `overlapping` / `unplaced` are unobserved, and `before` / `after` are
  contradicted.
- **Claims.** `Claimed<T>` boxes cannot be read outside `seal.ts`. A present claim can only veto
  (`claim_uncorroborated`). A claim that agrees with a registered check returns the attested wire handle, never the
  claim. Structured claims (`isUnnarrowedArgs`) are unobserved (`claim_unnarrowed_args`).
- **Registered ceilings only.** The kernel cannot import `run-safety-budgets.ts`, so `wire-completeness.ts` mirrors
  two registered ceilings with `kovo-cap: physical:` annotations. Each is behaviourally equality-pinned in
  `tests/kernel-evidence-view-core.test.ts`:
  - `BROKER_RESPONSE_BODY_HARD_MAX_BYTES` (4 MiB): a body at the ceiling is `truncated`;
  - `WITNESS_FLIGHT_MAX_STRUCTURAL_NODES` (131,072): the walk reports `ceiling`, never `absent`.
- **Envelope completeness vs walk.** These are separate questions. The envelope is incomplete on any of:
  capture-flagged truncation, a `Content-Length` mismatch, a text/wire byte mismatch, or a body at the ceiling. A walk
  `absent` result carries a view-owned `ExhaustiveWalkProof`.
- **Manifest membership.** Each file joins `scripts/kernel-manifest.json` through a real `assess*` export
  (`assessDecodedValue`, `assessEnvelopeCompleteness`, `assessViewOwnership`). Out of lease, the generator walks no
  callees for these files.

### Residuals (explicit, not hidden)

- JSON repeated-key detection is not done yet: `JSON.parse` folds last-wins. S2 adds a raw-token duplicate-key
  scan before any oracle reads attested JSON.
- `;` query separators are treated as literal characters. S2 decides whether a `;` in a query makes it ambiguous.
- No production caller exists yet. All 16 new exports carry `C60-W1-S1B-WIRING` tickets (expires 2026-12-26) in
  `scripts/unwired-baseline.json`.

### Verification

- `tests/kernel-evidence-view-core.test.ts` (16 cases, <1 s).
- `tests/type-contracts/evidence-view-negative.ts`: 18 `@ts-expect-error` negatives with positive controls.
  They cover `.seq`, `.requestJson`, `.value`, `{ ...att, value }`, covariant and contravariant `BoundEvidence`,
  direct `Claimed<T>` use, forged checks, proofs and views, and `pre_parsed_lossy` `ok: true`.
- Rejecting FP pin `c60-s1a-foreign-and-spread-attested-ref-rejected-fp` (`proof_receipt/impact:oracle_disagreement`).
  It is the transcript analogue of a spread clone carrying a substituted value: the claim cites a field-for-field
  clone of bob's own read whose body was swapped to alice's object.

## Next slices

- **S1b**: register the three EvidenceView reject codes (unobserved, contradicted, foreign ref) in
  `reject-lattice.ts` / `refuted-reject-codes.ts` after the active lattice split lands.
- **S2**: JSON duplicate-key scan; decide on the query `;` separator.
- **S3**: break the `evidence-binding.ts` cycle, attach `bind()` producing `BoundEvidence<D>`, and migrate the first
  oracle. The `C60-W1-S1B-WIRING` tickets resolve as callers land.
