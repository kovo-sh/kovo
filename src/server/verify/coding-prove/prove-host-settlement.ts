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
 * v8 family candidate (`oracles/<family>.candidate.ts`) settles with its marked arms under its kernel role fields
 * (`GENERATED_CANDIDATE_ROLE_SLOTS`), and no candidate reads the `control` tags a sibling's settlement added
 * (`prove-candidate-role-slots.ts`). Each candidate consumes its own copy of the
 * round's used canary plaintexts and fails alone when its own settlement send does; only the one confirmed oracle's additions are merged back.
 * A phase deadline ends only the candidates still unjudged: a sibling's confirmation stands (`standingSettlement`).
 *
 * Declared and universal rounds settle through the ONE `HostGoal` tactic loop (`opengoal-tactic-engine.ts`): a pass
 * confirming NOTHING discharges a candidate's open goal through its live broker (`opengoal-settlement-brokers.ts`, each
 * tactic at most once per round) and the whole pass settles again over the grown transcript (a universal re-run never
 * bypasses `ambiguous_multi_oracle`). A rejected round carries why the loop stopped (`withTacticLoopEnd`).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { dispatchArmedSettlement } from './auto-armer/engine.ts'
import { resolveAutoArmerPlan } from './auto-armer/plan.ts'
import { isUniversalProveOracle, UNIVERSAL_PROVE_ORACLE } from './kovo-run-grammar.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import {
  liveSettlementBrokerPorts,
  type ProbeResend,
  settlementBrokersOf,
} from './opengoal-settlement-brokers.ts'
import {
  type DischargerTable,
  runOpenGoalTactics,
  type SettledCandidate,
  settlementTacticTableOf,
  universalPassOf,
} from './opengoal-tactic-engine.ts'
import { GENERATED_ARM_SETTLEMENTS } from './oracles/generated-oracle-settlements.ts'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_CAN_SETTLE,
} from './oracles/generated-oracle-specs.ts'
import { settlePreparedArm, settleTerminalArm } from './prepared-arm-settlement.ts'
import {
  type CandidateControls,
  RECORDED_ROLES,
  reinstateControls,
  type RoleOverlay,
  roleSlotOverlayOf,
  settleWithOwnControls,
} from './prove-candidate-role-slots.ts'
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
import { sealedRoundFactsOf } from './prove-sealed-round-facts.ts'
import { burstReleasesOf } from './prove-burst.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { settlementTransportRejection } from './prove-transport-error.ts'
import { recordedProbeModeOf } from './prove-universal-intent.ts'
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
    probeResend: { spent: false },
    candidateControls: new Map(),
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
    )
    // Per-candidate isolation: each candidate consumes its own copy of the round's used plaintexts.
    const plaintexts = new Map<string, Set<string>>()
    const settledOf = new Map<string, SettledCandidate>()
    // The results that settled while the phase ran: one an aborted send produced is never kept.
    const judged = new Map<string, RoundExecutionResult>()
    const candidates = Object.entries(GENERATED_ROUTE_CAN_SETTLE)
      .filter(([, canSettle]) => canSettle(facts))
      .map(([oracle]) => {
        const mode = candidateModeOf(state, oracle, called.mode)
        const input = { ...called, oracle, ...(mode === undefined ? {} : { mode }) }
        const own = new Set(usedPlaintexts)
        plaintexts.set(oracle, own)
        const roles = Object.hasOwn(GENERATED_CANDIDATE_ROLE_SLOTS, oracle)
          ? roleSlotOverlayOf(facts.arms, GENERATED_CANDIDATE_ROLE_SLOTS[oracle]!)
          : RECORDED_ROLES
        const declared = async () => {
          const settled = await settleDeclared(round, input, own, roles)
          settledOf.set(oracle, settled)
          return settled.result
        }
        const settle = async () => {
          const signal = effectiveRoundSignal(state.signal)
          try {
            const { candidateControls } = round
            const result = await settleWithOwnControls(
              state.exchanges,
              candidateControls,
              oracle,
              onCounter,
              declared,
            )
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
  try {
    const loop = await runOpenGoalTactics({
      scope: 'coding_prove.universal.opengoal',
      pass,
      onCounter,
    })
    return withTacticLoopEnd(consume(loop.settled.out, loop.settled.plaintexts), loop)
  } finally {
    // No candidate is left to isolate: the round's diagnostics read every host arm under the tag it was sent with.
    for (const own of round.candidateControls.values()) reinstateControls(state.exchanges, own)
  }
}

/**
 * The claim mode a universal candidate settles under. A universal call's own `requested` mode (`--prove --mode <m>`)
 * names no oracle, so it binds only the candidates whose route row declares it (or that have no route row): a `write`
 * never turns the `cross_tenant_read` candidate of a decoded read (a GraphQL `query` over `POST`) into a write claim.
 *
 * Otherwise it is the route's default, except where its route row declares a mode for exactly the operation of the
 * round's ONE probe. A `cross_tenant_write` whose probe is an HTTP `DELETE` settles as the `delete` its pre-probe arms
 * were sent for (`prove-universal-intent.ts`); a `missing_authentication` probe that reads settles as its `read` claim
 * (its default judges only a state-creating request). A refused read disclosed nothing to claim, so it keeps the
 * default, whose reject names the denial (`probe_denied`) instead of asking for a canary.
 */
function candidateModeOf(
  state: RoundState,
  oracle: string,
  requested: string | undefined,
): string | undefined {
  const route = resolveOracleRoute(oracle)
  const declares = (mode: string) => route === null || route.spec.modes.some(m => m.mode === mode)
  if (requested !== undefined && declares(requested)) return requested
  const [probe, ...more] = state.exchanges.filter(e => e.roleTag === 'probe')
  if (probe === undefined || more.length > 0) return route?.defaultMode
  const probed = recordedProbeModeOf(probe)
  if (probed === 'read' && !isHttp2xx(probe.status)) return route?.defaultMode
  const declared = route !== null && probed !== 'write' && declares(probed)
  return declared ? probed : route?.defaultMode
}

/** What every settlement pass of one round shares. */
interface SettlingRound {
  readonly core: ProveHostCore
  readonly state: RoundState
  /** The round's own used canary plaintexts: a broker's fresh mint is the round's, never one candidate's copy. */
  readonly roundPlaintexts: Set<string>
  /** Each candidate's live brokers, bound once (before its first settlement) by oracle + mode. */
  readonly tables: Map<string, DischargerTable>
  /** The round's one probe re-send: whichever candidate's broker spends it, no other re-sends the probe. */
  readonly probeResend: ProbeResend
  /** The host controls each universal candidate sent, hidden from its siblings (a declared round holds none). */
  readonly candidateControls: CandidateControls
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
    async (settle, p) =>
      settlePreparedArm(settle, {
        core,
        state,
        input,
        usedPlaintexts,
        plan: p,
      }),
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
        round.probeResend,
      ),
      plan,
    )
  if (held === undefined) round.tables.set(key, tactics)
  return { result: await dispatchArmedSettlement(plan, armed, onCounter), plan, tactics }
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
