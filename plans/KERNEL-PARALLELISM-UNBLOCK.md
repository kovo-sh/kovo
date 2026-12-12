# KERNEL-PARALLELISM-UNBLOCK: split confirmation-kernel monoliths into stage modules

Stream `refactor-decompose-tenancy-canary-stages`. Zero-behavior-change decompositions so independent kernel fixes stop
serializing on one file lease.

| ID                           | Finding                                                                                                                       |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| KERNEL-PARALLELISM-UNBLOCK-B | `src/server/kernel/oracles/tenancy-canary.ts` (~1,600 lines) held every tenancy stage, so all tenancy fixes shared one lease. |

## KERNEL-PARALLELISM-UNBLOCK-B

Top-level declarations moved verbatim out of `tenancy-canary.ts` (AST-verified `Kernel-move:`; only `export` keywords
and import lists change):

- `tenancy-handle-veto.ts`: owner-issued handle detection and provenance (`victimIssuedHandle`, `hostMinted`,
  `publicBeforeIssue`, `isPublicStaticSubresource`, token / cookie / header value planes).
- `tenancy-control-audience.ts`: B10a collection audience witness (`scopesAudience`, `outsiderServedListing`).
- `tenancy-probe-window.ts`: BH90 probe-state window (`probeStateBound`) and the BH49 anchor readback plane
  (`isReadbackOfAnchor`).
- `tenancy-peer-binding.ts`: attacker-baseline attribution (`verifyBaselineAttribution`) and same-principal baseline
  binding (`baselineNotProber`).

These stay in `tenancy-canary.ts` because their guards key on `file::function` outside this lease: `canaryCore`
(`scripts/size-baseline.json`), `findDeniedControl` and `isBoundAttackerBaseline` (`scripts/kernel-seq-window-baseline.json`,
`tests/outcome-enabling-site-census.test.ts`), `isCanonicalUnfilteredCollectionRead` (`scripts/evidence-binding-baseline.json`),
and the narrowing-argument regexes (`scripts/semantic-regex-ratchet.json`). `isSeedCollectionProbe` stays too: it calls
`isCanonicalUnfilteredReadSingle`, so moving it would create a runtime import cycle. Moving those needs a follow-up
stream that leases the baselines.
