# C60 S3b: fact-graph walk polarity and lossless request wire decode

Fixes: `C60-S3B-FACT-GRAPH-WALK-POLARITY`. Parent: `C60-TYPED-KERNEL-EVIDENCE-VIEW` (S1a `wire-completeness.ts`,
S3a `bind()`). `support/capability-lattice.ts` is intentionally untouched until C59 promotes.

## Failure class

Two silent erasures in the fact-graph kernel let a veto disappear:

1. **Pruned share/grant walks.** In `fact-graph/predicates.ts`, the share/grant scanner stopped at `depth > 6` and
   read only `slice(0, 32)` of every array. `connModeStripped`'s principal-free walk also stopped at `d < 9`. Every
   consumer of the share/grant signals (`tenancy-visibility`, `identity-binding`, builder `grantSignals`) reads a signal
   as a **veto**. A grant nested at depth 7 (BH104), or sitting at array index 32 or later, was therefore a silent
   "no grant", and the outsider read confirmed as an IDOR.
2. **`requestJson ?? requestBody` folds.** `fact-graph/builder.ts`, `support/typed-outcome.ts` and the
   `hasPublicAccessVeto` overlap path handed the codec the pre-parsed `requestJson` whenever one existed. So the
   recorded wire text never reached it. A pre-parsed record that disagreed with (or folded) the wire decided the fact's
   operation, transport and grant signals.

## Fix

### Walk polarity (`predicates.ts`)

- `PayloadWalkPolarity = { kind: 'walked' } | { kind: 'unwalked'; cause: 'walk_budget_exhausted' | 'pruned_visitor';
  fact: UnobservedFact }`. Its `fact` is the `EvidenceView` `walk_ceiling` unobserved fact.
- `foldWalkForVeto(walk)`:
  - `walked` gives `null` (silent);
  - `unwalked` gives the cause as the veto signal. It is never a silent `false`.
- The share/grant scanner is one iterative, unpruned DFS:
  - It has no depth or width pruning and no recursion, so a deep payload cannot overflow the stack.
  - It keeps the old recursive pre-order, so signal order is unchanged.
  - Only two things stop it, and both add a veto signal:
    - the registered node ceiling (`WITNESS_FLIGHT_MAX_STRUCTURAL_NODES`, 131,072, mirrored with a
      `kovo-cap: physical:` annotation because the kernel cannot import `run-safety-budgets.ts`) adds
      `walk_budget_exhausted`;
    - a container `Object.entries` cannot enumerate (Map / Set / class instance) adds `pruned_visitor`.
- `connModeStripped`:
  - stripping `access: proxy|direct` removes a share veto, so it strips only after an exhaustive principal-free walk;
  - the ceiling or an opaque container keeps the body, which keeps the veto.

### Lossless request wire decode (`typed-outcome.ts`)

- `RequestWireBody` has three kinds:
  - `raw_wire { text, decoded: DecodedValue<unknown> }`;
  - `pre_parsed_lossy { json }`;
  - `absent`.
- `readRequestWireBody(requestBody, requestJson)`: recorded raw wire text is authoritative. Its JSON decodes only
  through `decodeRawWireJson`, and a pre-parsed `requestJson` beside it is never read.
- `codecRequestBody` returns the raw text (the codec keeps `bodyText`), else the lossy record.
- `requestWireJson` returns the raw-wire decode (`undefined` unless it decoded), else the lossy record.
- Both folds are exhaustive switches with `assertNever`.
- Callers:
  - `builder.ts`: the fact's `requestJson` and the codec input;
  - `typed-outcome.ts`: `toRequestInput`;
  - `predicates.ts`: the two `hasPublicAccessVeto` overlap arms.

`decodeRawWireJson` and `assessEnvelopeCompleteness` now have production callers. Their two `C60-W1-S1B-WIRING`
entries are pruned from `scripts/unwired-baseline.json`, and `scripts/kernel-manifest.json` is regenerated.

## Verification

- `tests/kernel-fact-graph-walk-polarity.test.ts` (9 cases, <1 s). It is named for the domain because
  `check-test-shape` rejects a new `c60-` ticket prefix. It covers:
  - the BH104 depth-7 grant;
  - a grant at array index 40;
  - a 20k-deep payload (no overflow);
  - the ceiling (exactly at it: silent; one node over: `walk_budget_exhausted`);
  - `pruned_visitor`;
  - the `foldWalkForVeto` table;
  - `connModeStripped` (deep strip, ceiling, opaque, principal-bound);
  - raw-over-pre-parsed decode in the fact graph, including a GraphQL wire body under a REST-shaped `requestJson`.
- Rejecting FP pin `c60-s3-share-grant-depth7-veto-fp` (`attacker_provenance/-`). It is the composite twin of
  `kern-2persona-victim-setup-form-bracket-visibility-public-opus-fp`, with the victim's public-visibility grant at
  depth 7 of a JSON setup body. On `main` it **confirms** (an FP); with this fix it rejects.
- `tests/kernel-parity-pin.test.ts` shows zero FP flips and zero TP losses across the corpus. `path-parity` and the
  tenancy / identity-binding / typed-outcome suites are green.

## Residuals

- `pre_parsed_lossy` request bodies still reach the codec. 3,774 corpus exchanges and production proof steps carry
  only a pre-parsed `requestJson`, so making them veto-only needs the host to record raw request text first (S1b
  wiring).
- Response JSON still uses `parseJsonSafe` (a 262,144-char guard) in `builder.ts`. Moving responses onto
  `WireBody` / `decodeRawWireJson` needs the response byte facts (`wireBytes`, `declaredBytes`) on
  `RawFactExchangeInput`.
- `tenancy-visibility.ts` (`objectHasShareKey`, `objectHasPublicShareIntent`) and the request-reflection walk
  ceilings in `predicates.ts` (`MAX_REQUEST_JSON_DEPTH`, which falls back to full serialization) are outside this
  lease and keep their own bounds.
