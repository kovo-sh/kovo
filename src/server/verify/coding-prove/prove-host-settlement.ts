/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the untouched
 * confirmation kernel. The script's own return value is never consulted. There is no arm table here: the resolved
 * auto-armer plan dispatches its settlement-kind arm to the generated flat route settlement `oracles/<kind>.settle.ts`
 * (`GENERATED_ROUTE_SETTLEMENTS`, one per kind, a missing one is a tsc error); an unrouted oracle (a kernel v8 family)
 * settles through the terminal settlement.
 *
 * A universal round (`kovo-run --prove` without `<oracle>`, `UNIVERSAL_PROVE_ORACLE`) has no declared oracle: every
 * route row whose `canSettle(sealedFacts)` holds (`GENERATED_ROUTE_CAN_SETTLE`, menu order) settles through that same
 * declared path, and `settleUniversalSet` confirms iff exactly one oracle id confirms (fail closed otherwise).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { dispatchArmedSettlement } from './auto-armer/engine.ts'
import { resolveAutoArmerPlan } from './auto-armer/plan.ts'
import { isUniversalProveOracle, UNIVERSAL_PROVE_ORACLE } from './kovo-run-grammar.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { GENERATED_ROUTE_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from './oracles/generated-oracle-specs.ts'
import { settleTerminalRound } from './oracles/terminal.settle.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { sealedRoundFactsOf } from './prove-sealed-round-facts.ts'
import {
  armRouteSettlements,
  settleUniversalSet,
  universalRoundTwo,
} from './route-settlement-dispatch.ts'

// Fail closed at load: the universal id never names a route, alias, near-miss or kernel v8 family.
if (
  resolveOracleRoute(UNIVERSAL_PROVE_ORACLE) !== null ||
  v8FamilySpecOf(UNIVERSAL_PROVE_ORACLE) !== null
)
  throw new Error(`prove-host-settlement: ${UNIVERSAL_PROVE_ORACLE} shadows a declared oracle`)

export async function settleRound(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  if (state.bindings.explicit) core.onCounter?.('coding_prove.explicit_bindings.settled')
  const onCounter = (name: string, delta?: number) => core.onCounter?.(name, delta)
  if (!isUniversalProveOracle(called.oracle))
    return settleDeclared(core, state, called, usedPlaintexts, onCounter)
  const facts = sealedRoundFactsOf(state, core.personaMap)
  const candidates = Object.entries(GENERATED_ROUTE_CAN_SETTLE)
    .filter(([, canSettle]) => canSettle(facts))
    .map(([oracle]) => {
      const mode = called.mode ?? resolveOracleRoute(oracle)?.defaultMode
      const input = { ...called, oracle, ...(mode === undefined ? {} : { mode }) }
      return { oracle, settle: () => settleDeclared(core, state, input, usedPlaintexts, onCounter) }
    })
  return settleUniversalSet(facts, candidates, onCounter)
}

/** One declared oracle's settlement: its resolved plan's route settlement arm, else (unrouted) the terminal one. */
function settleDeclared(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
  onCounter: (name: string, delta?: number) => void,
): Promise<RoundExecutionResult> {
  const input = { ...called, oracle: settlementOracleName(called.oracle) }
  const plan = resolveAutoArmerPlan(input, onCounter)
  // Settle strictly through the untouched confirmation kernel (script return value is ignored), one generated route
  // settlement per resolved settlement kind (no canonical-name branch here).
  const armed = armRouteSettlements(
    GENERATED_ROUTE_SETTLEMENTS,
    () => settleTerminalRound(core, state, input),
    (settle, p) => settle({ core, state, input, usedPlaintexts, plan: p }),
    onCounter,
  )
  return dispatchArmedSettlement(plan, armed, onCounter)
}

/** Round 2 as the verdict reads it: a universal proof's round 2 must confirm round 1's oracle id (declared: as is). */
export function settledRoundTwo(
  oracle: string,
  r1: RoundExecutionResult,
  r2: RoundExecutionResult,
): RoundExecutionResult {
  return isUniversalProveOracle(oracle) && r2.confirmed ? universalRoundTwo(r1, r2) : r2
}

/** The oracle a verdict reports: the one a universal round settled through, else the declared oracle. */
export const verdictOracleOf = (oracle: string, r: RoundExecutionResult): string =>
  r.witness?.kind === 'settled' ? r.witness.oracle : oracle
