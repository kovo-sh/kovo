/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the untouched
 * confirmation kernel. The script's own return value is never consulted. There is no arm table here: the resolved
 * auto-armer plan dispatches its settlement-kind arm to the generated flat route settlement `oracles/<kind>.settle.ts`
 * (`GENERATED_ROUTE_SETTLEMENTS`, one per kind, a missing one is a tsc error); an unrouted oracle (a kernel v8 family)
 * settles through the terminal settlement.
 *
 * A universal round (`kovo-run --prove` without `<oracle>`, `UNIVERSAL_PROVE_ORACLE`) has no declared oracle: every
 * route row whose `canSettle(sealedFacts)` holds (`GENERATED_ROUTE_CAN_SETTLE`, menu order) settles through that same
 * declared path, and `settleUniversalSet` confirms iff exactly one oracle id confirms (fail closed otherwise). A kernel
 * v8 family candidate (`oracles/<family>.candidate.ts`) settles with its marked arms under its kernel role fields
 * (`GENERATED_CANDIDATE_ROLE_SLOTS`, `prove-candidate-role-slots.ts`). Each candidate consumes its own copy of the
 * round's used canary plaintexts; only the one confirmed oracle's additions are merged back.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { dispatchArmedSettlement } from './auto-armer/engine.ts'
import { resolveAutoArmerPlan } from './auto-armer/plan.ts'
import { isUniversalProveOracle, UNIVERSAL_PROVE_ORACLE } from './kovo-run-grammar.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { liveSettlementBrokerPorts, settlementBrokersOf } from './opengoal-settlement-brokers.ts'
import {
  runOpenGoalTactics,
  settlementTacticTableOf,
  type SettlementTacticDeps,
} from './opengoal-tactic-engine.ts'
import { GENERATED_ROUTE_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_CAN_SETTLE,
} from './oracles/generated-oracle-specs.ts'
import { settleTerminalRound } from './oracles/terminal.settle.ts'
import { settleUnderRoleSlots } from './prove-candidate-role-slots.ts'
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
// Fail closed at load: a v8 candidate names a registered kernel v8 family no route row claims.
for (const family of Object.keys(GENERATED_CANDIDATE_ROLE_SLOTS))
  if (v8FamilySpecOf(family) === null || resolveOracleRoute(family) !== null)
    throw new Error(`prove-host-settlement: candidate ${family} is no unrouted kernel v8 family`)

/** A declared round settles alone: no earlier universal candidate confirmed anything. */
const NO_PRIOR_KERNEL: ReadonlySet<string> = new Set()

export async function settleRound(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  if (state.bindings.explicit) core.onCounter?.('coding_prove.explicit_bindings.settled')
  const onCounter = (name: string, delta?: number) => core.onCounter?.(name, delta)
  if (!isUniversalProveOracle(called.oracle))
    return settleDeclared(core, state, called, usedPlaintexts, NO_PRIOR_KERNEL, onCounter, 'live')
  const facts = sealedRoundFactsOf(state, core.personaMap)
  // Per-candidate isolation: each candidate consumes its own copy of the round's used plaintexts.
  const plaintexts = new Map<string, Set<string>>()
  const candidates = Object.entries(GENERATED_ROUTE_CAN_SETTLE)
    .filter(([, canSettle]) => canSettle(facts))
    .map(([oracle]) => {
      const mode = called.mode ?? resolveOracleRoute(oracle)?.defaultMode
      const input = { ...called, oracle, ...(mode === undefined ? {} : { mode }) }
      const own = new Set(usedPlaintexts)
      plaintexts.set(oracle, own)
      const declared = (prior: ReadonlySet<string>) => () =>
        settleDeclared(core, state, input, own, prior, onCounter, 'shared_transcript')
      const slots = Object.hasOwn(GENERATED_CANDIDATE_ROLE_SLOTS, oracle)
        ? GENERATED_CANDIDATE_ROLE_SLOTS[oracle]!
        : null
      const settle = (prior: ReadonlySet<string>) =>
        slots === null
          ? declared(prior)()
          : settleUnderRoleSlots(state.exchanges, facts.arms, slots, declared(prior))
      return { oracle, settle }
    })
  const out = await settleUniversalSet(facts, candidates, onCounter)
  // Only the ONE confirmed oracle's consumed plaintexts merge back (a rejected or ambiguous round consumes none).
  if (out.confirmed && out.witness?.kind === 'settled')
    for (const p of plaintexts.get(out.witness.oracle) ?? []) usedPlaintexts.add(p)
  return out
}

/**
 * One declared oracle's settlement: its resolved plan's route settlement arm, else (unrouted) the terminal one. The
 * verdict then runs the `OpenGoal` tactic loop (`opengoal-tactic-engine.ts`): an open goal's host tactic is discharged
 * (a declared round's live brokers, `opengoal-settlement-brokers.ts`; a universal candidate shares its round's one
 * transcript and binds none) and the round re-judged through this same kernel dispatch; `qed` / `refuted` / a declined
 * or unavailable tactic halt it at once.
 */
async function settleDeclared(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
  priorKernelConfirmations: ReadonlySet<string>,
  onCounter: (name: string, delta?: number) => void,
  transcript: SettlementTacticDeps['kind'],
): Promise<RoundExecutionResult> {
  const input = { ...called, oracle: settlementOracleName(called.oracle) }
  const plan = resolveAutoArmerPlan(input, onCounter)
  // Settle strictly through the untouched confirmation kernel (script return value is ignored), one generated route
  // settlement per resolved settlement kind (no canonical-name branch here).
  const armed = armRouteSettlements(
    GENERATED_ROUTE_SETTLEMENTS,
    () => settleTerminalRound(core, state, input),
    (settle, p) =>
      settle({ core, state, input, usedPlaintexts, priorKernelConfirmations, plan: p }),
    onCounter,
  )
  const settle = () => dispatchArmedSettlement(plan, armed, onCounter)
  // The table binds its live brokers BEFORE the first settlement (a role-denial witness landing later counts as new).
  const deps: SettlementTacticDeps =
    transcript === 'live'
      ? {
          kind: 'live',
          brokers: settlementBrokersOf(
            state,
            liveSettlementBrokerPorts(core, state, usedPlaintexts, called.mode),
          ),
        }
      : { kind: 'shared_transcript' }
  const tactics = settlementTacticTableOf(deps, plan)
  const initial = await settle()
  return (await runOpenGoalTactics({ initial, plan, tactics, rejudge: settle, onCounter })).result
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
