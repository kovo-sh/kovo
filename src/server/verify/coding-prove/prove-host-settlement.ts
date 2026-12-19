/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the untouched
 * confirmation kernel. The script's own return value is never consulted. There is no arm table here: the resolved
 * auto-armer plan dispatches its settlement-kind arm to the generated flat route settlement `oracles/<kind>.settle.ts`
 * (`GENERATED_ROUTE_SETTLEMENTS`, one per kind, a missing one is a tsc error); an unrouted oracle settles through the
 * per-oracle module (`oracles/<id>/`) that claims it, else the terminal settlement.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { dispatchArmedSettlement } from './auto-armer/engine.ts'
import { resolveAutoArmerPlan } from './auto-armer/plan.ts'
import { resolveOracleModule } from './oracle-module-dispatch.ts'
import { GENERATED_ROUTE_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import { settleTerminalRound } from './oracles/terminal.settle.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { settlementOracleName } from './prove-oracle-routing.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { armRouteSettlements } from './route-settlement-dispatch.ts'

export async function settleRound(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  if (state.bindings.explicit) core.onCounter?.('coding_prove.explicit_bindings.settled')
  const input = { ...called, oracle: settlementOracleName(called.oracle) }
  const onCounter = (name: string, delta?: number) => core.onCounter?.(name, delta)
  const plan = resolveAutoArmerPlan(input, onCounter)
  // Settle strictly through the untouched confirmation kernel (script return value is ignored), one generated route
  // settlement per resolved settlement kind (no canonical-name branch here).
  const armed = armRouteSettlements(
    GENERATED_ROUTE_SETTLEMENTS,
    p => {
      const owned = resolveOracleModule(p.oracle, onCounter)
      return owned.kind === 'module'
        ? owned.settle(core, state, input)
        : settleTerminalRound(core, state, input)
    },
    (settle, p) => settle({ core, state, input, usedPlaintexts, plan: p }),
    onCounter,
  )
  return dispatchArmedSettlement(plan, armed, onCounter)
}
