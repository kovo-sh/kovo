# BL-ORACLE-INVARIANTS-DEAD-AND-PROSE

Proactive bitter-lesson kernel cleanup of `src/server/oracle-invariants.ts` (Lens 3 items 1–5), plus the
`verify-claims.ts` caller and the `oracle-spec.ts` helpers that only the deleted code reached.

## Defect

- `classifyImpactDescriptor` classified label-less claims from English title/description prose
  (`CSRF_RE`, `MASS_ASSIGN_RE`, `AUTHZ_RE`, `BUSINESS_LOGIC_RE`, `MARKUP_RE`, `OPEN_REDIRECT_CATEGORY_RE`,
  `DISCLOSURE_RE`). `evaluateClaims` never passed the claims' typed `vulnClass`, so a typed BOLA claim titled
  "workflow"/"invariant" was relabelled `business_logic` and rejected for missing business-logic evidence (live FN).
- Dead code: `classifyBoundaryClaim` + 3 prose regexes (no production caller), the process-global
  `RuntimeCanaryStore` registry (production never registers; per-call `canaryMarkers` is the only source),
  `booleanPredicateTruth`, the test-only boolean/reflection re-export block and the `v8-oracle-families.ts` barrel.
  `resolveBoundaryClassForLabel` / `resolveBoundaryClassForCwe` (`oracle-spec.ts`) were reachable only from
  `classifyBoundaryClaim`.

## Fix

- `classifyImpactDescriptor` reads typed inputs only (typed `vulnClass`, positive CWE, machine-readable injection
  `category`); otherwise `'other'`, so the structural host-signal classifier in `evaluateClaims` decides.
  `evaluateClaims` passes the claims' typed `vulnClass` (shared `claimVulnClass` with `inferInjectionFamily`).
- Delete the dead helpers, registry, re-exports, the two orphaned `oracle-spec.ts` resolvers and
  `proof-kernel/boolean-differential.ts::parseStandaloneBooleanPredicate` (only `booleanPredicateTruth` called it).
  `assessReadDisclosure` takes the per-call `canaryMarkers` that the global registry used to supply implicitly.
- Guard: `tests/oracle-invariants-dead-paths.test.ts` (module-surface absence, per-call-only canaries, prose ignored,
  workflow-titled BOLA twin confirms / unbacked clean twins reject).

## Open follow-ups (outside this lease)

- The `oracle-invariants.ts <-> v8-oracle-families.ts` runtime cycle survives the barrel deletion: v8 imports
  `isReadMethod`/`normalizeRole`/`routeFamily`/... from oracle-invariants, which imports `evaluateOriginParity` /
  `isPreCreationNonexistenceControl` from v8. Breaking it needs a `v8-oracle-families.ts` edit (move those two
  into a leaf), so the `allowedCycles` entry stays.
- `scripts/kernel-manifest.json` `matchedExports` for `oracle-invariants.ts` still lists the deleted re-exports
  `assessBooleanDifferential` / `evaluateV8OracleFamily`; run `node scripts/gen-kernel-manifest.ts --write`
  (metadata-only, 3 lines) in a manifest-leased commit.

## Verdict impact

- FN fixed: typed claims are no longer relabelled by narrative words.
- Parity corpus: all cases are unchanged across the 5 label permutations, including `free_text`
  (`tests/path-parity.test.ts`, `tests/kernel-parity-pin.test.ts`).
