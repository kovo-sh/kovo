# C60 S3a: break the evidence-binding cycle and attach `view.bind()`

Fixes: `C60-S3A-CYCLE-AND-BIND`. Parent: `C60-TYPED-KERNEL-EVIDENCE-VIEW`, built on S1a (`ac9fa72fb`).

## Goal

Give `EvidenceView` a `bind()` that mints the invariant `BoundEvidence<D>` brand, and do it without the evidence-view
tree ever importing `support/evidence-binding.ts`. That module reaches `composite-terminal.ts` (and from there
`v8-oracle-families.ts`, which has a known TDZ cycle). Once an oracle in that closure migrates to the view, a
`seal.ts -> evidence-binding.ts` import would close a runtime cycle.

## Cycle break

| File                                                  | Role                                                                                                                                                                                                                          |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/server/kernel/support/evidence-binding-types.ts` | New. Zero imports. Holds the dimensions, gap / contradiction reasons, `UnboundEvidence` / `EvidenceBinding`, the reject-suffix types and `evidenceBindingRejectSuffix`, and the one shared reason fold `foldEvidenceBinding`. |
| `src/server/kernel/support/evidence-binding.ts`       | Imports and re-exports the vocabulary (existing importers are unchanged). `bindEvidence` becomes `foldEvidenceBinding(required.map(r => ({ dimension, reason: unboundReason(r) })))`.                                         |
| `src/server/kernel/evidence-view/{types,seal}.ts`     | Import only `evidence-binding-types.ts` plus leaf binding helpers. They never import `evidence-binding.ts`.                                                                                                                   |

Direction: `evidence-binding.ts -> evidence-binding-types.ts <- evidence-view/`. A guard test walks the runtime
import closure of every `evidence-view/*.ts` file. It fails if that closure reaches `evidence-binding.ts` or
`composite-terminal.ts`, or if the vocabulary module grows an import.

`bindEvidence` is behaviour-identical. The fold picks the same result: the first missing requirement, else the first
contradiction, else bound with deduplicated dimensions. It now evaluates every requirement before folding, instead of
returning at the first missing one. Every dimension check is pure, so only the work done changes, never the verdict.

## `view.bind(claim, citation, dimensions, opts)`

`bind<const D extends EvidenceBindingDimension>(claim: AttestedExchangeRef, citation: AttestedExchangeRef | UnobservedFact | Claimed<unknown>, dimensions: readonly D[], opts: { baseline: AttestedExchangeRef | null }): BoundEvidence<D> | EvidenceMiss`

- **Ownership:** a foreign, spread-cloned or forged `claim`, `citation` or `baseline` throws `EvidenceViewForeignRefError`.
- **Misses (`EvidenceMiss { kind: 'miss', dimension, fact }`):**
  - an `UnobservedFact` citation (e.g. `exchange_not_in_view`) passes through;
  - a `Claimed` citation is `claim_uncorroborated`;
  - a self-citation is `citation_is_claim` (new `UnobservedRejectSuffix`);
  - an empty dimension list is `requirement_unobserved`.
- **Dimension misses** use the shared spellings. `UnobservedRejectSuffix` gains `<dim>_unobserved`, and
  `ContradictedRejectSuffix` gains `<dim>_unbound`. An unobserved fact always outranks a contradiction, in any order.
- **Request facts:** `SealInputRequestedExchange` (`request: { origin, method, headers, attestedAuthHeaders, body }`)
  carries the request side. A response-only `SealInputExchange` leaves every request dimension unobserved.
- **Dimensions.** Each delegates to the leaf helpers `bindEvidence` already uses:
  - `origin`: `normalizeHttpOrigin`.
  - `object`: same normalized origin plus `sameImpactTarget` (same method, exact target, decoded operation,
    canonical args and payload). A different origin is another object.
  - `operation`: `requestOperation` + `isObservedOperation` + `operationsAgree`.
  - `principal`: credential fingerprint via `credentialHeaderEntries`. Anonymous is unobserved.
  - `requestPlane`: `nonCredHeadersMatch`.
  - `delta`: a pre-claim baseline and a post-claim readback, both in host custody order (unstamped or cross-epoch
    arms are unobserved). They must be the same read (`sameImpactTarget`), on the claim's REST resource (same origin
    and `exactResourceKey`; a shared GraphQL / RPC endpoint never addresses the object). Both must be complete 2xx
    raw-wire JSON whose `stableCanonicalJson` differs. `delta` is never a contradiction.
- **Success:** mints a frozen, key-less `BoundEvidence<D>` that the sealing view owns. `read()` and every other view
  reject it.

## Verification

- `tests/kernel-evidence-view-bind.test.ts` covers:
  - all six dimensions, bound and unbound;
  - foreign, spread and forged handles;
  - missing, uncorroborated and self citations, and empty dimensions;
  - unobserved-over-contradiction in both orders;
  - `@ts-expect-error` invariance and argument negatives;
  - suffix parity with `bindEvidence`;
  - the import-cycle guard.

  It is named for the domain, not the ticket: `check-test-shape` rejects a new `c60-` test prefix.

- Rejecting FP pin `c60-s3a-view-bind-unbound-origin-and-object-fp`
  (`proof_receipt/impact:oracle_disagreement:control_origin_mismatch`). A boundary claim pairs bob's 200 read of
  alice's item with a denied control sent to another origin for another item id. On main it rejects at the proof
  receipt's control-origin check, upstream of `bindEvidence`, so neutering the `bindEvidence` origin dimension alone
  does not flip it. The pin guards the claim shape itself: a control that is bound on neither origin nor object never
  confirms, whichever kernel layer catches it.

## Residuals

- `view.bind()` has no production caller yet. The first oracle migration (S3b) is its caller and resolves the
  `C60-W1-S1B-WIRING` tickets.
- `object` covers only the strict `impact_step` form. The `exact_id` and `terminal_control` forms stay on
  `bindEvidence` until their helpers move below `composite-terminal.ts`.
- Off-REST `delta` (GraphQL / RPC readbacks) is unobserved until an exact entity-id readback binding exists on
  sealed facts.
