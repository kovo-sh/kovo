# C-BIND-2B: v8 families, registry, spec and claims bind evidence (slice 2B of C-BIND, audit ID ledger)

- Date: 2026-12-11
- Scope: an additive `principal` requirement over host-attested actor ids in
  `src/server/kernel/support/evidence-binding.ts` (`actorIdRequirement`), its first caller in
  `src/server/terminal-oracle-registry.ts` (`defaultV8FamilyHandler` -> `unboundV8PrincipalArm`, reached from
  `evaluateTerminalOracle`), the reject codes `dual_tenant_abac_principal_unbound` (refuted table) and
  `dual_tenant_abac_principal_unobserved` (lattice `flash_suppliable`), the pruned baseline line in
  `scripts/evidence-binding-baseline.json`, and the guards `tests/dual-org-cache-bleed-principal-binding.test.ts`,
  three corpus cases `c-bind-2b-v8-cache-bleed-*`. Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. The v8 `dual_tenant_abac` family judges one actor, but its hydrated arms
  (denied controls, the bled read, the transfer, the batch) were not bound to that actor, so a foreign principal's
  exchanges could stand in for the judged actor's own.

## Audit IDs

| ID                             | Surface                                                                                          | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                                                                     | Guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------------------ | ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-2B-V8-CLAIMS-REGISTRY   | `terminal-oracle-registry.ts` `defaultV8FamilyHandler` (only caller of `evaluateV8OracleFamily`) | Bug-hunt 89bf5e4dc `v8-oracle-families.ts:evaluateDualCacheBleed:control-not-bound-to-principal`. `dual_org_cache_bleed` calls the wire differential without `bindRequest`, so neither a 403 baseline control nor the bled read had to come from the judged actor. Hydrate judges any cited arm's persona, so an actor that only primed was credited with another member's 403 and a target-tenant admin's legitimate read. | Every hydrated principal arm of the family is bound to the judged actor (capability-handle arms resolve to their issuer) through `bindEvidence` `actorIdRequirement` before the family runs: contradiction -> `dual_tenant_abac_principal_unbound` (refuted), blank actor -> `dual_tenant_abac_principal_unobserved` (flash_suppliable). Registry pins in `tests/dual-org-cache-bleed-principal-binding.test.ts` confirm on the pre-fix registry and reject after; the own-principal clean twin confirms. |
| C-BIND-2B-ACTOR-ID-REQUIREMENT | `evidence-binding.ts` `principal` dimension                                                      | v8 host-signed records carry a host-attested actor id, not credential headers, so the slice-1 credential-fingerprint `principal` requirement could not bind them.                                                                                                                                                                                                                                                           | Additive union member `{ dimension: 'principal', via: 'actor_id' }` plus the `actorIdRequirement` builder: trimmed, case-insensitive equality; a blank side is `unobserved_fact` (missing), a different actor is `principal_mismatch` (contradiction); missing still wins over a contradiction anywhere in the list. Unit matrix in the same test file.                                                                                                                                                   |

## Notes

- Proof-verdict (MEDIUM item `v8-oracle-families.ts:evaluateCrossOrgTransfer:control-not-bound-to-object`): REFUTED
  through the real entry point. The registry is the only caller of `evaluateV8OracleFamily`, and its spec
  pre-oracle stage (`assertLegitimateControl`, R3-17) rejects a source control on a different route family and a
  sibling object of the same family (and a transfer on a sibling of the denied object). The sibling-object case is
  kept as a regression pin with its clean twin; the cross-org code is unchanged.
- The held proof branch `agents/bh-proof-89bf5e4dc-8` was not available on the authoring host; the reproducing test
  was re-authored from the bug-hunt scenario and confirmed against the pre-fix registry.
- Corpus reachability: the composite route cannot carry the defect (its attacker-provenance stage forbids a
  target-tenant-authorized terminal persona and mixed-tenant probe personas), and the corpus has no standalone
  `v8_family` pointer route. The two FP corpus cases are defense-in-depth pins on the composite route (rejected at
  `attacker_provenance` before and after); the standalone route is pinned at the adapter boundary by the registry
  test. The TP twin `c-bind-2b-v8-cache-bleed-own-principal-tp` shows the binding never blocks the legitimate chain.
- BH46 `batch_partial_authz` pin (`tests/dual-tenant-batch-authz-principal-binding.test.ts`) still rejects; its reason
  is now the shared-mapper code `dual_tenant_abac_principal_unbound` (was `actor_record_mismatch`). The families-level
  BH46 check stays as defense in depth for direct kernel callers (see residuals).
- Residuals (follow-up, out of this lease):
  - `v8-oracle-families.ts::evaluateV8OracleFamily` stays baselined. Importing `evidence-binding.ts` from the families
    module creates the cycle families -> evidence-binding -> `composite-terminal.ts` -> families, and
    `composite-terminal.ts` reads `DUAL_TENANT_ABAC_MODES` at module load (`new Set(...)`, TDZ). Moving the constant
    to a leaf trips `check-v8-contamination` (the token is allowlisted only in families / hydrate). Systemic ticket
    C-BIND-2B-PRIMITIVE-LAYERING: move `matchesBoundTerminalControl` below `composite-terminal.ts` (or make its mode
    set lazy) so the pure primitive imports no composite module; then bind the families evaluators directly and
    delete the BH46 / `actor_record_mismatch` per-site checks.
  - `oracle-spec.ts::evaluateRegisteredOracleClaim` stays baselined: it only dispatches by spec label and selects no
    control, baseline or readback (control legitimacy lives in `proof-kernel/control-legitimacy.ts`). A
    `bindEvidence` call there would be hollow wiring.
  - `verify-claims.ts::evaluateClaims` stays baselined: its controls / baselines / readbacks are `ImpactStep` /
    `VerifyTranscriptRecord` values compared by persona handle and route family; binding them needs a
    `FactExchange` / `HydratableEntry` adapter, and the file has zero size-ratchet headroom. Follow-up stream.
