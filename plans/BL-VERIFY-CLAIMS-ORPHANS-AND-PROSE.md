# BL-VERIFY-CLAIMS-ORPHANS-AND-PROSE

Proactive bitter-lesson kernel deletion in `src/server/verify-claims.ts` (bl-core-3 items #1 + #2, stream `bl-w3-k3`).

## Defect

- Dead verify-RPC orphan cluster with zero production callers in `src/`, `scripts/`, `worker/`:
  `causalFingerprints` (+ `CausalFingerprint`, `buildFp`, `pathFingerprint`, `isDynamicPathSegment`,
  `normalizedValue`, `impactDeltaKind`, edge-kind helpers), the `normalizeDynamic` normalizer block
  (+ `MAX_DYNAMIC_NORMALIZE_LENGTH`), `parseVerifyScriptResult` (+ `isClaim`, `SINGLE_EX_STR`, `isStrArr`,
  `isOptStrArr`, `MAX_CLAIMS`, `VerifyScriptResult`), the `sameSiteFromRecord` shim, the dead wire constants
  `VERIFY_NONCE_ENV` / `VERIFY_RESULT_ENV` / `VERIFY_RPC_HEADER` / `VERIFY_NONCE_HEADER` / `VERIFY_RESULT_MARKER`,
  and the test-only re-exports of `compileSafeClaimRegex` and `VERIFY_RPC_*`.
  Cascade: `oracle-spec.ts::isRegisteredImpactClass` had `isClaim` as its only caller (`REGISTERED_IMPACT_CLASSES`
  stays live).
- `inferInjectionFamily` fell back to `PROSE_FAMILY_RE`, an English wordlist over the worker-authored
  title/description, when no typed signal was present.

## Fix

- Delete the orphan cluster (~-620 kernel LOC; `verify-claims.ts` 3461 -> 2840 lines). `asRecord`, `recordStatus`,
  `TranscriptStore` and `evaluateClaims` stay. Tests import `compileSafeClaimRegex` from `safe-regex.ts`,
  `VERIFY_RPC_*` from `core/ports/kernel-host-ports.ts`, and read SameSite via `deriveRecordAuthMeta(record).sameSite`.
- `inferInjectionFamily` returns `ctx.injectionFamily ?? injectionFamilyFromTyped({ cwe, vulnClass, category })`.
  Prose never selects a family, and the `'ambiguous'` scope is no longer produced (return type narrowed to
  `InjectionFamily | null`). `PROSE_FAMILY_RE` is tombstoned in `scripts/semantic-regex-ratchet.json`.
- Guard: `tests/verify-claims-dead-surface.test.ts` (deleted exports are absent, prose-only resolves to `null`,
  typed CWEs resolve to their canonical family, and a typed non-injection CWE is not changed by injection prose).

## Soundness (strict 0.0% FP)

- The prose fallback could only make a self-labelled, untyped finding _stricter_: injection prose forced
  `effClaimed = 'injection'`. The worker writes the title itself, so this was never a security boundary. A worker
  can already pick neutral prose, and `tests/path-parity.test.ts` pins that every `*-fp` case rejects under the
  untyped `other` permutation and the neutral `adversarial_title` permutation. After this change the `free_text`
  permutation feeds `evaluateClaims` the same typed inputs as `other`, so no new FP path exists. No structural
  fail-closed rule was needed: path-parity (all 5 permutations), kernel-parity-pin, the kernel mutation,
  property-fn and metamorphic benign-twin fuzzers, and the seam3 receipt fuzz all pass unchanged.

## Open follow-ups (outside this lease)

- `VerifyClaimContext.description` is now unread inside `verify-claims.ts`. Kernel pin suites
  (`kernel-parity-pin`, `kernel-mutation-fuzzer`, `kernel-fact-graph-shadow`, `kernel-redteam-authz-fp-pins`,
  `oracle-invariants-dead-paths`, `path-parity`, `taxonomy-conformance`) still pass it in object literals, so
  deleting the field is a separate kernel-test-leased change.
- `evaluateClaims` retirement remains a separate decision.
