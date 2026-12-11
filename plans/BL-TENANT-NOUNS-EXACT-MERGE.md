# BL-TENANT-NOUNS-EXACT-MERGE: one home for the tenant-scope noun vocabulary

- Date: 2026-12-11
- Stream: `bl-w6-k2` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`, bl-rem-4 Lease L3)
- Scope: confirmation-kernel exact-copy merge only. No verdict changes and no new vocabulary.

## Audit IDs

### BL-TENANT-NOUNS-EXACT-MERGE

- **Surface:** four modules each carried private byte-identical (or alternation-equivalent) copies of the same
  tenant-scope noun vocabulary:
  - The path-noun segment regex (3 copies): `composite-terminal.ts` `TENANT_SCOPE_SEG_RE`,
    `kernel/support/conversion-guards.ts` `PATH_TENANT_NOUN_RE`, and `kernel/invariants/state-witness.ts`
    `TENANT_SCOPE_PREFIX_NOUN_RE`.
  - The scope-key regex (2 copies): `v8-oracle-hydrate.ts` `TENANT_SCOPE_KEY_RE` and `composite-terminal.ts`
    `SCOPE_KEY_A_RE`. They differ only by an outer `(?:…)` wrapper, which is equivalent for `.test()`.
  - The route-owner segment regex (2 copies, `/gi`): `composite-terminal.ts` `ROUTE_TENANT_SEG_RE` and
    `v8-oracle-hydrate.ts` `TENANT_PATH_OWNER_RE`.
  - The owner-tenant keys (2 copies): `composite-terminal.ts` (a `ws(...)` set) and `v8-oracle-hydrate.ts` (a
    `keyVars(...)` ordered list). Both expand to the same 13 keys in the same order.
- **Fix:**
  - New zero-import module `src/server/kernel/support/tenant-nouns.ts` exports `TENANT_SCOPE_PATH_NOUN_RE`,
    `TENANT_SCOPE_KEY_RE`, `tenantRouteOwnerSegRe()`, and a frozen ordered `OWNER_TENANT_KEYS`.
  - The global route-owner matcher is exposed only as a factory returning a fresh literal, so no caller can share
    `lastIndex`. Both former callers already used it only through `matchAll`.
  - All four former holders import the shared names, and the private copies are deleted.
    `composite-terminal.ts` checks membership with `OWNER_TENANT_KEYS.includes(...)`, which keeps it free of
    module-level collection construction (kernel purity).
  - `scripts/kernel-manifest.json` is regenerated. The new file is `call_graph_reachable` from
    `verifyCompositeReceipt` and `evaluateTerminalOracle`, with no other drift.
- **Pin:**
  - New rejecting FP case `r305-bl-tenant-nouns-workspace-two-slug-export-fp`, pinned under
    `attacker_provenance/-`. It is the two-slug export download shape under the `workspaces` noun, with the
    owner-tenant key echoed in the queued-job body and tenant paths on every hop, so the route-owner matcher runs
    repeatedly. It must stay ambiguous and fail closed for a mixed dual-workspace persona.
  - `tests/kernel-tenant-nouns.test.ts` (<5s) pins the exact pattern sources, flags, and key order. It also checks
    that the factory is fresh per call, that the module has zero imports, and, through an AST walk, that none of
    the four former holders re-declares a copy.
