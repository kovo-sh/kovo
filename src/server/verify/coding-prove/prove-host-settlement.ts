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
 * round's used canary plaintexts; only the one confirmed oracle's additions are merged back. A pass confirming NOTHING
 * discharges a candidate's deferred live `OpenGoal` broker (`universal-opengoal-brokers.ts`, each tactic at most once
 * per round) and re-runs the whole set over the grown transcript (never bypassing `ambiguous_multi_oracle`).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { dispatchArmedSettlement } from './auto-armer/engine.ts'
import { resolveAutoArmerPlan } from './auto-armer/plan.ts'
import { isUniversalProveOracle, UNIVERSAL_PROVE_ORACLE } from './kovo-run-grammar.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { liveSettlementBrokerPorts, settlementBrokersOf } from './opengoal-settlement-brokers.ts'
import { runOpenGoalTactics, settlementTacticTableOf } from './opengoal-tactic-engine.ts'
import { GENERATED_ROUTE_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_CAN_SETTLE,
} from './oracles/generated-oracle-specs.ts'
import { settleTerminalRound } from './oracles/terminal.settle.ts'
import { roundSettlementIntentOf } from './prove-arm-plan.ts'
import { settleUnderRoleSlots } from './prove-candidate-role-slots.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { ambiguousProbeTagOf, ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { sealedRoundFactsOf } from './prove-sealed-round-facts.ts'
import { burstReleasesOf } from './prove-burst.ts'
import { recordedProbeModeOf } from './prove-universal-intent.ts'
import {
  armRouteSettlements,
  settleUniversalSet,
  universalRoundTwo,
} from './route-settlement-dispatch.ts'
import {
  deferredOpenGoalOf,
  settleUniversalWithLiveBrokers,
  type DeferredOpenGoal,
} from './universal-opengoal-brokers.ts'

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
  if (!isUniversalProveOracle(called.oracle)) {
    const live: SettleTranscript = { kind: 'live' }
    return (
      await settleDeclared(core, state, called, usedPlaintexts, NO_PRIOR_KERNEL, onCounter, live)
    ).result
  }
  const shared: SettleTranscript = { kind: 'shared_transcript', roundPlaintexts: usedPlaintexts }
  // One universal pass over the round's CURRENT transcript (sealed facts and candidates re-derived on every pass).
  const pass = async () => {
    const facts = sealedRoundFactsOf(state, core.personaMap, burstReleasesOf(state))
    // Per-candidate isolation: each candidate consumes its own copy of the round's used plaintexts.
    const plaintexts = new Map<string, Set<string>>()
    const deferredOf = new Map<string, DeferredOpenGoal>()
    const candidates = Object.entries(GENERATED_ROUTE_CAN_SETTLE)
      .filter(([, canSettle]) => canSettle(facts))
      .map(([oracle]) => {
        const mode = called.mode ?? candidateModeOf(state, oracle)
        const input = { ...called, oracle, ...(mode === undefined ? {} : { mode }) }
        const own = new Set(usedPlaintexts)
        plaintexts.set(oracle, own)
        const declared = (prior: ReadonlySet<string>) => async () => {
          const out = await settleDeclared(core, state, input, own, prior, onCounter, shared)
          if (out.deferred === null) deferredOf.delete(oracle)
          else deferredOf.set(oracle, out.deferred)
          return out.result
        }
        const slots = Object.hasOwn(GENERATED_CANDIDATE_ROLE_SLOTS, oracle)
          ? GENERATED_CANDIDATE_ROLE_SLOTS[oracle]!
          : null
        const settle = (prior: ReadonlySet<string>) =>
          slots === null
            ? declared(prior)()
            : settleUnderRoleSlots(state.exchanges, facts.arms, slots, declared(prior))
        return { oracle, settle }
      })
    // Several `kovo.prove` probes that no candidate admits: name the conflicting steps, never a missing oracle.
    const ambiguous =
      candidates.length === 0 && facts.proveCalls > 0 ? ambiguousProbeTagOf(state.exchanges) : null
    const out: RoundExecutionResult =
      ambiguous === null
        ? await settleUniversalSet(facts, candidates, onCounter)
        : {
            ...ambiguousProbeTagRejection(ambiguous, undefined),
            witness: { kind: 'no_candidate', facts },
          }
    if (ambiguous !== null) onCounter('coding_prove.universal.ambiguous_probe_tag')
    const deferred = candidates.flatMap(c => deferredOf.get(c.oracle) ?? [])
    return { out, deferred, plaintexts }
  }
  // F2B: a 0-confirmation pass discharges the next live broker tactic and re-runs the full set (ambiguity included).
  const { out, plaintexts } = await settleUniversalWithLiveBrokers(pass, onCounter)
  // Only the ONE confirmed oracle's consumed plaintexts merge back (a rejected or ambiguous round consumes none).
  if (out.confirmed && out.witness?.kind === 'settled')
    for (const p of plaintexts.get(out.witness.oracle) ?? []) usedPlaintexts.add(p)
  return out
}

/**
 * The claim mode a universal candidate settles under: its route's default, except a tenancy write whose ONE probe is an
 * HTTP `DELETE`, which settles as the `delete` its pre-probe arms were sent for (`prove-universal-intent.ts`).
 */
function candidateModeOf(state: RoundState, oracle: string): string | undefined {
  const mode = resolveOracleRoute(oracle)?.defaultMode
  const declared = roundSettlementIntentOf(1, { oracle, mode })
  const [probe, ...more] = state.exchanges.filter(e => e.roleTag === 'probe')
  if (declared.kind !== 'tenancy' || declared.mode !== 'write') return mode
  if (probe === undefined || more.length > 0) return mode
  return recordedProbeModeOf(probe) === 'delete' ? 'delete' : mode
}

/**
 * How a settlement's tactic loop binds brokers: a declared round's live brokers, or a universal candidate's shared
 * transcript (it re-sends nothing itself; its live table, bound over the ROUND's plaintext ledger, is deferred).
 */
type SettleTranscript =
  | { readonly kind: 'live' }
  | { readonly kind: 'shared_transcript'; readonly roundPlaintexts: Set<string> }

/**
 * One declared oracle's settlement: its resolved plan's route settlement arm, else (unrouted) the terminal one. The
 * verdict then runs the `OpenGoal` tactic loop (`opengoal-tactic-engine.ts`): an open goal's host tactic is discharged
 * (a declared round's live brokers, `opengoal-settlement-brokers.ts`) and the round re-judged through this same kernel
 * dispatch; `qed` / `refuted` / a declined or unavailable tactic halt it at once. A universal candidate shares its
 * round's one transcript and binds none: the live broker of the tactic it declined returns as `deferred`
 * (`universal-opengoal-brokers.ts`).
 */
async function settleDeclared(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
  priorKernelConfirmations: ReadonlySet<string>,
  onCounter: (name: string, delta?: number) => void,
  transcript: SettleTranscript,
): Promise<{ readonly result: RoundExecutionResult; readonly deferred: DeferredOpenGoal | null }> {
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
  const roundPlaintexts = transcript.kind === 'live' ? usedPlaintexts : transcript.roundPlaintexts
  const live = settlementTacticTableOf(
    {
      kind: 'live',
      brokers: settlementBrokersOf(
        state,
        liveSettlementBrokerPorts(core, state, roundPlaintexts, called.mode),
      ),
    },
    plan,
  )
  const tactics =
    transcript.kind === 'live' ? live : settlementTacticTableOf({ kind: 'shared_transcript' }, plan)
  const initial = await settle()
  const outcome = await runOpenGoalTactics({ initial, plan, tactics, rejudge: settle, onCounter })
  const deferred =
    transcript.kind === 'live' ? null : deferredOpenGoalOf(called.oracle, outcome, plan, live)
  return { result: outcome.result, deferred }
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
