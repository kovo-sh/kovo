/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the untouched
 * confirmation kernel. The script's own return value is never consulted. There is no arm table here: the resolved
 * auto-armer plan dispatches its settlement-kind arm to its generated settlement, a pure projector builder
 * `projector/builders/<kind>.ts` (`GENERATED_ARM_SETTLEMENTS`, one per kind, a
 * missing one is a tsc error), after the host sent what that arm still needs (`prepared-arm-settlement.ts`); an unrouted oracle (a kernel v8 family) settles through the terminal settlement.
 *
 * A universal round (`kovo-run --prove` without `<oracle>`, `UNIVERSAL_PROVE_ORACLE`) has no declared oracle: every
 * route row whose `canSettle(sealedFacts)` holds (`GENERATED_ROUTE_CAN_SETTLE`, menu order) settles through that same
 * declared path, and `settleUniversalSet` confirms iff exactly one oracle id confirms (fail closed otherwise). A kernel
 * v8 family (`oracles/<family>.candidate.ts`, or its route row) settles with its marked arms under its kernel role fields
 * (`GENERATED_CANDIDATE_ROLE_SLOTS`), and no candidate reads a role tag a sibling's settlement or broker added
 * (`choreography/transcript-overlay.ts`). Each candidate consumes its own copy of the
 * round's used canary plaintexts and fails alone when its own settlement send does; only the one confirmed oracle's additions are merged back.
 * A phase deadline ends only the candidates still unjudged: a sibling's confirmation stands (`standingSettlement`).
 *
 * Declared and universal rounds settle through the ONE `HostGoal` tactic loop (`choreography/spine.ts`): a pass
 * confirming NOTHING discharges a candidate's open goal through its live broker (`choreography/dischargers.ts`, each
 * tactic at most once per candidate) and the whole pass settles again over the grown transcript (a universal re-run never
 * bypasses `ambiguous_multi_oracle`). A rejected round carries why the loop stopped (`withTacticLoopEnd`).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { resolveAutoArmerPlan } from './choreography/arm-plan.ts'
import {
  dispatchArmedSettlement,
  type DischargerTable,
  runOpenGoalTactics,
  type SettledCandidate,
  settlementTacticTableOf,
  tacticsInView,
  universalPassOf,
  armRouteSettlements,
} from './choreography/spine.ts'
import {
  liveSettlementBrokerPorts,
  settlementBrokersOf,
} from './choreography/dischargers.ts'
import {
  mayJudgeRound,
  RECORDED_ROLES,
  type RoleOverlay,
  roleSlotOverlayOf,
  settleUniversalSet,
  universalRoundTwo,
} from './choreography/universal-set.ts'
import { REGISTERED_V8_FAMILIES } from '../../oracle-spec.ts'
import { isUniversalProveOracle, UNIVERSAL_PROVE_ORACLE } from './kovo-run-grammar.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { GENERATED_ARM_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_CAN_SETTLE,
  GENERATED_ROUTE_SELECT_MODE,
} from './oracles/generated-oracle-specs.ts'
import { settlePreparedArm, settleTerminalArm } from './prepared-arm-settlement.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { ambiguousProbeTagOf, ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { NON_AUTHZ_PREMISE_MINTS } from './prove-non-authz-mints.ts'
import { withTacticLoopEnd } from './prove-reject-facts-types.ts'
import { crossSiteSurfaceOf } from './prove-cross-site-surface.ts'
import { type RoundClaimFacts, sealedRoundFactsOf } from './prove-sealed-round-facts.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { burstReleasesOf } from './prove-burst.ts'
import { settlementTransportRejection } from './prove-transport-error.ts'

// Fail closed at load: the universal id never names a route, alias, near-miss or kernel v8 family.
if (
  resolveOracleRoute(UNIVERSAL_PROVE_ORACLE) !== null ||
  v8FamilySpecOf(UNIVERSAL_PROVE_ORACLE) !== null
)
  throw new Error(`prove-host-settlement: ${UNIVERSAL_PROVE_ORACLE} shadows a declared oracle`)
// Fail closed at load: role slots name kernel role fields, so only a registered kernel v8 family has them.
for (const family of Object.keys(GENERATED_CANDIDATE_ROLE_SLOTS))
  if (!REGISTERED_V8_FAMILIES.some(f => f === family))
    throw new Error(`prove-host-settlement: role slots of ${family} name no kernel v8 family`)

export async function settleRound(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  if (state.bindings.explicit) core.onCounter?.('coding_prove.explicit_bindings.settled')
  const onCounter = (name: string, delta?: number) => core.onCounter?.(name, delta)
  const round: SettlingRound = {
    core,
    state,
    roundPlaintexts: usedPlaintexts,
    tables: new Map(),
    onCounter,
  }
  if (!isUniversalProveOracle(called.oracle)) {
    const loop = await runOpenGoalTactics({
      scope: 'coding_prove.opengoal',
      pass: async () => {
        const c = await settleDeclared(round, called, usedPlaintexts, RECORDED_ROLES)
        return { out: c.result, candidates: [c] }
      },
      onCounter,
    })
    return withTacticLoopEnd(loop.settled.out, loop)
  }
  // Only the ONE confirmed oracle's consumed plaintexts merge back (a rejected or ambiguous round consumes none).
  const consume = (
    out: RoundExecutionResult,
    plaintexts: ReadonlyMap<string, ReadonlySet<string>>,
  ): RoundExecutionResult => {
    if (out.confirmed && out.witness?.kind === 'settled')
      for (const p of plaintexts.get(out.witness.oracle) ?? []) usedPlaintexts.add(p)
    return out
  }
  // One universal pass over the round's CURRENT transcript (sealed facts and candidates re-derived on every pass).
  const pass = async () => {
    const facts = sealedRoundFactsOf(
      state,
      core.personaMap,
      burstReleasesOf(state),
      NON_AUTHZ_PREMISE_MINTS,
      crossSiteSurfaceOf(state),
      claimFactsOf(state),
    )
    // Per-candidate isolation: each candidate consumes its own copy of the round's used plaintexts.
    const plaintexts = new Map<string, Set<string>>()
    const settledOf = new Map<string, SettledCandidate>()
    // The results that settled while the phase ran: one an aborted send produced is never kept.
    const judged = new Map<string, RoundExecutionResult>()
    const candidates = Object.entries(GENERATED_ROUTE_CAN_SETTLE)
      .filter(([oracle, canSettle]) => mayJudgeRound(facts, oracle) && canSettle(facts))
      .map(([oracle]) => {
        // A universal call's own `--mode` names no oracle, so it binds only a candidate whose route row declares it (or
        // that has no row): `write` never turns a decoded read's `cross_tenant_read` candidate into a write claim.
        // Otherwise the candidate reads its mode off the sealed facts, else it settles under its route's default.
        const route = resolveOracleRoute(oracle)
        const binds = route === null || route.spec.modes.some(m => m.mode === called.mode)
        const selected = GENERATED_ROUTE_SELECT_MODE[oracle]!(facts) ?? route?.defaultMode
        const mode = called.mode !== undefined && binds ? called.mode : selected
        const input = { ...called, oracle, ...(mode === undefined ? {} : { mode }) }
        const own = new Set(usedPlaintexts)
        plaintexts.set(oracle, own)
        const roles = Object.hasOwn(GENERATED_CANDIDATE_ROLE_SLOTS, oracle)
          ? roleSlotOverlayOf(facts.arms, GENERATED_CANDIDATE_ROLE_SLOTS[oracle]!)
          : RECORDED_ROLES
        const inView = <R>(send: () => Promise<R>): Promise<R> =>
          state.choreography.transcript.settleAs(state, oracle, onCounter, send)
        const declared = async () => {
          const settled = await settleDeclared(round, input, own, roles)
          settledOf.set(oracle, { ...settled, tactics: tacticsInView(settled.tactics, inView) })
          return settled.result
        }
        const settle = async () => {
          const signal = effectiveRoundSignal(state.signal)
          try {
            const result = await inView(declared)
            if (!signal.aborted) judged.set(oracle, result)
            return result
          } catch (err) {
            // An ended phase aborted the send: this pass stops here, never blaming one candidate's transport.
            signal.throwIfAborted()
            return settlementTransportRejection(err, inferPathTemplate(input, state), onCounter)
          }
        }
        return { oracle, settle }
      })
    state.standingSettlement = async ended => {
      if (![...judged.values()].some(r => r.confirmed)) return null
      const standing = candidates.map(({ oracle }) => ({
        oracle,
        settle: async () => judged.get(oracle) ?? ended,
      }))
      return consume(await settleUniversalSet(facts, standing, onCounter), plaintexts)
    }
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
    const settled = candidates.flatMap(c => settledOf.get(c.oracle) ?? [])
    return { ...universalPassOf(out, settled), plaintexts }
  }
  let standing: string | null = null
  try {
    const loop = await runOpenGoalTactics({
      scope: 'coding_prove.universal.opengoal',
      pass,
      onCounter,
    })
    standing = standingCandidateOf(loop.settled.out)
    return withTacticLoopEnd(consume(loop.settled.out, loop.settled.plaintexts), loop)
  } finally {
    // No candidate is left to isolate: the round's diagnostics read the standing candidate's own arms, then its siblings'.
    state.choreography.transcript.closeCandidates(state, standing)
  }
}

/**
 * The candidate whose reading of the round its diagnostics and host gap keep: the settled one, else the one whose policy
 * the wire left open (the claim the gap seals for review), else the one the rejection is attributed to.
 */
function standingCandidateOf({ witness }: RoundExecutionResult): string | null {
  if (witness?.kind === 'settled') return witness.oracle
  if (witness?.kind !== 'unconfirmed') return null
  const open = witness.rejects.find(r => r.reasonCode === EFFECT_POLICY_OPEN)
  return (open ?? witness.rejects[0])?.oracle ?? null
}

/** The round's param names, and the exchanges whose response served one of its owner canaries. */
function claimFactsOf(state: RoundState): RoundClaimFacts {
  const owned = state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext)
  const served = state.exchanges.filter(e => owned.some(v => e.responseBody.includes(v)))
  return {
    paramNames: new Set(Object.keys(effectiveProveArgs(state.bindings))),
    ownerCanaryServedIn: new Set(served.map(e => e.exchangeId)),
  }
}

/** What every settlement pass of one round shares. */
interface SettlingRound {
  readonly core: ProveHostCore
  readonly state: RoundState
  /** The round's own used canary plaintexts: a broker's fresh mint is the round's, never one candidate's copy. */
  readonly roundPlaintexts: Set<string>
  /** Each candidate's live brokers, bound once (before its first settlement) by oracle + mode. */
  readonly tables: Map<string, DischargerTable>
  readonly onCounter: (name: string, delta?: number) => void
}

/**
 * One declared oracle's settlement: its resolved plan's route settlement arm, else (unrouted) the terminal one, with
 * the live tactic table its open goal discharges through.
 */
async function settleDeclared(
  round: SettlingRound,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
  roles: RoleOverlay,
): Promise<SettledCandidate> {
  const { core, state, onCounter } = round
  const input = { ...called, oracle: settlementOracleName(called.oracle) }
  const plan = resolveAutoArmerPlan(input, onCounter)
  // Settle strictly through the untouched confirmation kernel (script return value is ignored), one generated
  // settlement per resolved settlement kind (no canonical-name branch here).
  const armed = armRouteSettlements(
    GENERATED_ARM_SETTLEMENTS,
    () => settleTerminalArm({ core, state, input }, roles),
    async p => settlePreparedArm({ core, state, input, usedPlaintexts, plan: p }, roles),
    onCounter,
  )
  // Bound BEFORE the first settlement and kept across passes: a role-denial witness any pass lands counts as new.
  const key = `${called.oracle}\0${called.mode ?? ''}`
  const held = round.tables.get(key)
  const tactics =
    held ??
    settlementTacticTableOf(
      settlementBrokersOf(
        state,
        liveSettlementBrokerPorts(core, state, round.roundPlaintexts, called),
        { spent: false },
      ),
      plan,
    )
  if (held === undefined) round.tables.set(key, tactics)
  const result = await dispatchArmedSettlement(plan, armed, onCounter)
  if (plan.kind === 'resolved' && called.oracle.trim().toLowerCase() !== plan.route.canonical)
    onCounter('coding_prove.route_alias.settled')
  return { candidateKey: key, result, plan, tactics }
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
