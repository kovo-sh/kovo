# BL-RACE-ONLY-AGENT-SCRIPT-RECEIPT: race-only agent-script receipt builder

- Date: 2026-12-10
- Stream: `bl-w4-k1-build-agent-script-receipt` (`DECISION: PROACTIVE-BL-WORDLIST-AND-DEADPATH-KILL -> approved`)
- Scope: confirmation-kernel dead-path deletion. `verifyReceipt` and every oracle rule are unchanged.

## Audit IDs

### BL-RACE-ONLY-AGENT-SCRIPT-RECEIPT

- **Surface:** `buildAgentScriptReceipt` in `src/server/proof-receipt.ts` (~790 LOC) had exactly one production caller:
  `verifyRaceConservation` in `src/server/verify-claims.ts`. That caller passes one typed `kind: 'race'` claim, a
  pre-built host `HostFactLog`, and `exchanges: []`. Several other paths were reachable only from tests:
  - the `signed_url_mint`, `impact`, `boundary`, `host_evaluated_expression`, `structural_diff`
    (`hostBooleanPairArms`), `timing`, and `oob` branches;
  - the `exchanges` / `oobEvents` inputs;
  - `HostFactLog.fromScriptExchanges`;
  - the `oracle-spec.ts` label helpers `isAuthBypassLabel`, `resolveImpactClassForLabel`,
    `canonicalVulnClassForImpact`, and `REGISTERED_IMPACT_CLASSES`.
- **Fix:**
  - `buildRaceConservationReceipt(claim, factLog, origin, title)` replaces the builder. It is built strictly from the
    live race branch: the same disjoint-role check (C-5), host-order sort, arm and evidence-role stamping, label
    fallback (`race_double_spend`), and `conservedBalance` fields.
  - The untyped aliases `beforeExchangeId`, `afterExchangeId`, and `controlExchangeIds` are no longer read. They are
    not part of the typed `race` claim, and `verifyRaceConservation` never ran its `requireAllowedRecord` check on
    them. The change fails closed only.
  - The dead branches, `fromScriptExchanges`, and the orphaned `oracle-spec.ts` helpers are deleted.
  - The multi-kind builder moves to the test fixture `tests/helpers/agent-script-receipt.ts`, outside `src/`. It
    delegates its race branch to `buildRaceConservationReceipt`, so every existing `verifyReceipt` rule suite keeps
    its fixture receipts. Each one is still re-checked by the live kernel.
- **Pin:** `tests/agent-script-receipt-race-only.test.ts` checks four things:
  - `proof-receipt.ts` exports no `buildAgentScriptReceipt`;
  - `HostFactLog` has no `fromScriptExchanges`;
  - the conservation TP confirms;
  - the clean twin, aliased roles, a ghost id, a single burst, and untyped-alias claims never confirm (0 FP).
