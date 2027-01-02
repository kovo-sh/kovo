/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the untouched
 * confirmation kernel. The script's own return value is never consulted. There is no arm table here: the resolved
 * auto-armer plan dispatches its settlement-kind arm to its generated settlement, a pure projector builder
 * `projector/builders/<kind>.ts` (`GENERATED_ARM_SETTLEMENTS`, one per kind, a
 * missing one is a tsc error), after the host sent what that arm still needs (`prepared-arm-settlement.ts`); an unrouted oracle (a kernel v8 family) settles through the terminal settlement.
 *
 * A universal round (`kovo-run --prove` without `<oracle>`, `UNIVERSAL_PROVE_ORACLE`) has no declared oracle: every
 * route row whose `canSettle(sealedFacts)` holds (`GENERATED_ROUTE_CAN_SETTLE`, menu order) settles each mode it admits
 * (`GENERATED_ROUTE_ADMIT_MODES`) through that same declared path, and `settleUniversalSet` keeps every distinct kernel
 * confirmation, unless two contradict each other. A kernel v8 family (`oracles/<family>.candidate.ts`, or its route row)
 * settles with its marked arms under its kernel role fields (`GENERATED_CANDIDATE_ROLE_SLOTS`), and no candidate reads a
 * role tag a sibling's settlement or broker added (`choreography/transcript-overlay.ts`). Each candidate consumes its own
 * copy of the round's used canary plaintexts and fails alone when its own settlement send does; only the confirmed
 * oracles' additions are merged back. A phase deadline ends only the candidates still unjudged: a sibling's confirmation
 * stands (`standingSettlement`).
 *
 * Declared and universal rounds settle through the ONE `HostGoal` tactic loop (`choreography/spine.ts`): a pass
 * confirming NOTHING discharges a candidate's open goal through its live broker (`choreography/dischargers.ts`, each
 * tactic at most once per candidate) and the whole pass settles again over the grown transcript (a universal re-run never
 * bypasses `premise_conflict`). A rejected round carries why the loop stopped (`withTacticLoopEnd`).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { resolveAutoArmerPlan } from './choreography/arm-plan.ts'
import {
  type DischargerTable,
  runOpenGoalTactics,
  phaseRankOf,
  type SettledCandidate,
  type SettlementPass,
  type SettlementPhase,
  settlementTacticTableOf,
  tacticsInView,
  universalPassOf,
} from './choreography/spine.ts'
import { liveSettlementBrokerPorts, settlementBrokersOf } from './choreography/dischargers.ts'
import {
  labelHeldOraclesOf,
  mayJudgeRound,
  type ProofRounds,
  RECORDED_ROLES,
  type RoleOverlay,
  roleSlotOverlayOf,
  settleUniversalSet,
  universalRoundTwo,
} from './choreography/universal-set.ts'
import { assertNever } from '../../run-status.ts'
import { REGISTERED_V8_FAMILIES } from '../../oracle-spec.ts'
import { isUniversalProveOracle, UNIVERSAL_PROVE_ORACLE } from './kovo-run-grammar.ts'
import type { OracleModeClaim } from './oracle-module-contract.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { settlesTemporalSameSurface } from './prove-temporal-revocation-settlement.ts'
import {
  GENERATED_CANDIDATE_ROLE_SLOTS,
  GENERATED_ROUTE_ADMIT_MODES,
  GENERATED_ROUTE_CAN_SETTLE,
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
import { signedInJarOf } from './prove-round-sign-in-jar.ts'
import { probeReadsFsSentinel } from './prove-fs-sentinel-read-probe.ts'
import { crossSiteSurfaceOf } from './prove-cross-site-surface.ts'
import {
  type RoundClaimFacts,
  type SealedRoundFacts,
  sealedRoundFactsOf,
} from './prove-sealed-round-facts.ts'
import { roundSensorDigestOf } from './prove-host-sensor-digest.ts'
import { openPolicyClaimsOf, withMadeUpTwinVeto } from './scoped-candidate-veto.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { verifyRoundSessions } from './prove-session-gap.ts'
import { burstReleasesOf } from './prove-burst.ts'
import { FILE_BOUNDARY_REJECT_CODES } from '../leads/reject-codes/file-boundary.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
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
  await verifyRoundSessions(core, state)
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
  return settleUniversal(round, called)
}

/** One admitted mode claim of a universal round, as its settlement and the transcript overlay name it. */
interface AdmittedClaim {
  readonly oracle: string
  /** The claimed mode (`null`: the route's default). */
  readonly mode: string | null
  /** The candidate's name in the transcript overlay: its oracle, and its mode where that is not the default. */
  readonly key: string
  /** Its position among the round's claims (menu order). */
  readonly menu: number
  readonly phase: SettlementPhase
  readonly input: ProofScriptInput
}

/**
 * The modes of `oracle` a universal call judges: the admitted ones, or on a retest its finding's own. Those are judged even
 * where the facts no longer name them (a patched target answers differently, and its refusal is what the kernel must read).
 */
function calledModesOf(
  oracle: string,
  admitted: readonly OracleModeClaim[],
  onlyClaims: ProofScriptInput['onlyClaims'],
): readonly OracleModeClaim[] {
  if (onlyClaims === undefined) return admitted
  const own = onlyClaims.filter(c => c.oracle === oracle).map(c => c.settledAs)
  // A composite settles over whichever single hop its oracle admits.
  const kept = own.some(s => s.kind === 'chain_composite') ? admitted : []
  const pinned = own.flatMap(s => (s.kind === 'mode' ? [s.mode] : []))
  return [
    ...kept,
    ...pinned
      .filter(mode => !kept.some(c => c.mode === mode))
      .map(
        mode => admitted.find(c => c.mode === mode) ?? { mode, phase: 'mutates_target' as const },
      ),
  ]
}

/** What a universal round may settle. */
interface RoundClaims {
  readonly claims: readonly AdmittedClaim[]
  /** The claims its staged sentinel read shut out, by key (`[]`: none, or it took no such arm). */
  readonly shutOut: readonly string[]
}

const isSentinelRead = ({ input }: AdmittedClaim): boolean =>
  input.oracle === 'file_boundary' && input.mode === 'out_of_root_read'

/**
 * Every mode claim the sealed facts admit (on a retest: of the finding's own claims), in menu order. A restart of the
 * round's fork ends sessions and drops state no probe touched, so only the claim that cites it may read such a round. A
 * round with a two-write phase (`usedStagedSentinelRead`) settles as the sentinel read that allowed it, or not at all: the
 * phase saw only the mints made before it, and an access-control claim needs no mint.
 */
function admittedClaimsOf(
  facts: SealedRoundFacts,
  called: ProofScriptInput,
  { fork: { coldRestart }, usedStagedSentinelRead }: RoundState,
): RoundClaims {
  const { onlyClaims } = called
  const held = labelHeldOraclesOf(facts)
  const all = Object.entries(GENERATED_ROUTE_CAN_SETTLE)
    .filter(([oracle]) => onlyClaims === undefined || onlyClaims.some(c => c.oracle === oracle))
    .filter(([oracle, canSettle]) => mayJudgeRound(facts, oracle, held) && canSettle(facts))
    .flatMap(([oracle]) => {
      // A universal call's own `--mode` names no oracle, so it binds only a candidate whose route row declares it (or that
      // has no row): `write` never turns a decoded read's `cross_tenant_read` candidate into a write claim. Otherwise the
      // candidate reads its modes off the sealed facts, each one a claim of its own.
      const route = resolveOracleRoute(oracle)
      const admitted = calledModesOf(
        oracle,
        GENERATED_ROUTE_ADMIT_MODES[oracle]!(facts),
        onlyClaims,
      )
      const { mode } = called
      const isBound = route === null || route.spec.modes.some(m => m.mode === mode)
      if (mode === undefined || !isBound) return admitted.map(c => ({ oracle, ...c }))
      const phase = admitted.find(c => c.mode === mode)?.phase ?? 'mutates_target'
      return [{ oracle, mode, phase }]
    })
    .map(({ oracle, mode: claimed, phase }, menu) => {
      const mode = claimed ?? resolveOracleRoute(oracle)?.defaultMode
      return {
        ...{ oracle, mode: claimed, menu, phase },
        key: claimed === null ? oracle : `${oracle}:${claimed}`,
        input: { ...called, oracle, ...(mode === undefined ? {} : { mode }) },
      }
    })
    .filter(claim => coldRestart.kind === 'none' || settlesTemporalSameSurface(claim.input))
  if (!usedStagedSentinelRead) return { claims: all, shutOut: [] }
  const shutOut = all.filter(c => !isSentinelRead(c)).map(c => c.key)
  return { claims: all.filter(isSentinelRead), shutOut }
}

/** Whether no kernel judged the round's sentinel read: nothing settled, or the host missed what the read needs. */
const isSentinelReadUnarmed = ({ witness, reasonCode }: RoundExecutionResult): boolean =>
  witness?.kind === 'no_candidate' ||
  reasonCode === 'ambiguous_role_slot' ||
  Object.hasOwn(FILE_BOUNDARY_REJECT_CODES.host, reasonCode)

/**
 * `out`, or the refusal of a two-write round that shut other claims out and armed no sentinel read either. A
 * confirmation, a kernel's own rejection and a lost send stand as they are.
 */
function stagedReadRefusalOf(
  out: RoundExecutionResult,
  { claims, shutOut }: RoundClaims,
  onCounter: (name: string) => void,
): RoundExecutionResult {
  if (out.confirmed || shutOut.length === 0 || !isSentinelReadUnarmed(out)) return out
  onCounter('coding_prove.universal.staged_read_scope_refused')
  const why =
    'a kovo.control / kovo.probe of this round sent two state-changing requests, which only a file_boundary ' +
    `out_of_root_read of its minted fsSentinel may do: not judged as ${shutOut.join(', ')}. Prove any other claim in ` +
    'its own script, without the fsSentinel and with one state-changing request per kovo.control / kovo.probe'
  const own = claims.length > 0 && out.hint !== undefined ? `\n${out.hint}` : ''
  return {
    ...rejectedSettlement(out.pathTemplate, 'sandbox_api_misuse', `${why}${own}`),
    errorClass: 'script_error',
    witness: out.witness,
  }
}

/** A claim and the result it settled with. */
interface JudgedClaim {
  readonly claim: AdmittedClaim
  readonly result: RoundExecutionResult
}

/** One settlement pass of a universal round, and every claim it judged. */
interface UniversalPass extends SettlementPass {
  readonly judged: readonly JudgedClaim[]
  readonly plaintexts: ReadonlyMap<string, ReadonlySet<string>>
}

const isTerminal = (c: Pick<AdmittedClaim, 'phase'>): boolean => c.phase === 'terminal_fork_dispose'

/**
 * Settle a universal round. A claim's settlement may send, so the claims of one pass settle in phase order: every
 * read-only one, then every one that writes. A claim that takes the round's fork with it settles after its siblings'
 * whole tactic loop, so nothing of theirs is ever sent to the state it leaves; the set is then resolved over them all.
 */
async function settleUniversal(
  round: SettlingRound,
  called: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const { core, state, roundPlaintexts, onCounter } = round
  const seal = async () => {
    const facts = sealedRoundFactsOf(
      state,
      core.personaMap,
      burstReleasesOf(state),
      NON_AUTHZ_PREMISE_MINTS,
      crossSiteSurfaceOf(state),
      claimFactsOf(core, state),
      await roundSensorDigestOf(core, state),
    )
    return { facts, ...admittedClaimsOf(facts, called, state) }
  }
  // Only a confirmed oracle's consumed plaintexts merge back (a rejected or withheld round consumes none).
  const consume = (
    out: RoundExecutionResult,
    plaintexts: ReadonlyMap<string, ReadonlySet<string>>,
  ): RoundExecutionResult => {
    for (const oracle of confirmedOraclesOf(out))
      for (const p of plaintexts.get(oracle) ?? []) roundPlaintexts.add(p)
    return out
  }
  // One pass over the round's CURRENT transcript (sealed facts and claims re-derived on every pass) of the claims `isDue`
  // selects, beside what earlier claims were already judged (`held`).
  const pass = async (
    { facts, claims }: Awaited<ReturnType<typeof seal>>,
    isDue: (c: AdmittedClaim) => boolean,
    held: Pick<UniversalPass, 'judged' | 'plaintexts'>,
  ): Promise<UniversalPass> => {
    const due = claims.filter(isDue)
    const inMenuOrder = <E>(xs: readonly E[], claimOf: (x: E) => AdmittedClaim): readonly E[] =>
      xs.toSorted((a, b) => claimOf(a).menu - claimOf(b).menu)
    const all = inMenuOrder([...held.judged.map(j => j.claim), ...due], c => c)
    // Per-candidate isolation: each claim consumes its own copy of the round's used plaintexts.
    const plaintexts = new Map(held.plaintexts)
    const settledOf = new Map<string, SettledCandidate>()
    // The results that settled while the phase ran: one an aborted send produced is never kept.
    const judged = new Map(held.judged.map(({ claim, result }) => [claim.key, result]))
    // The candidates' own settlements seal sensor records (the probe's row delta), so the set reads the sensors again.
    const settleSet = async (resultOf: (c: AdmittedClaim) => RoundExecutionResult) =>
      settleUniversalSet(
        { ...facts, sensors: await roundSensorDigestOf(core, state) },
        all.map(c => ({ oracle: c.oracle, mode: c.mode, settle: async () => resultOf(c) })),
        onCounter,
      )
    state.standingSettlement = async ended =>
      [...judged.values()].some(r => r.confirmed)
        ? consume(await settleSet(c => judged.get(c.key) ?? ended), plaintexts)
        : null
    const results = new Map(judged)
    let settledPhase = held.judged.length > 0 ? -1 : null
    for (const claim of due.toSorted((a, b) => phaseRankOf(a.phase) - phaseRankOf(b.phase))) {
      const { oracle, key, input, phase } = claim
      const own = new Set(roundPlaintexts)
      const roles = Object.hasOwn(GENERATED_CANDIDATE_ROLE_SLOTS, oracle)
        ? roleSlotOverlayOf(facts.arms, GENERATED_CANDIDATE_ROLE_SLOTS[oracle]!)
        : RECORDED_ROLES
      const inView = <R>(send: () => Promise<R>): Promise<R> =>
        state.choreography.transcript.settleAs(state, key, onCounter, send)
      const signal = effectiveRoundSignal(state.signal)
      if (settledPhase !== null && settledPhase < phaseRankOf(phase))
        onCounter('coding_prove.universal.phase2_isolated')
      settledPhase = phaseRankOf(phase)
      try {
        const settled = await inView(() => settleDeclared(round, input, own, roles))
        settledOf.set(key, { ...settled, tactics: tacticsInView(settled.tactics, inView) })
        results.set(key, settled.result)
        if (!signal.aborted) judged.set(key, settled.result)
      } catch (err) {
        // An ended phase aborted the send: this pass stops here, never blaming one candidate's transport.
        signal.throwIfAborted()
        const path = inferPathTemplate(input, state)
        results.set(key, settlementTransportRejection(err, path, onCounter))
      }
      plaintexts.set(oracle, new Set([...(plaintexts.get(oracle) ?? []), ...own]))
    }
    // Several `kovo.prove` probes that no candidate admits: name the conflicting steps, never a missing oracle.
    const ambiguous =
      all.length === 0 && facts.proveCalls > 0 ? ambiguousProbeTagOf(state.exchanges) : null
    const out: RoundExecutionResult =
      ambiguous === null
        ? withMadeUpTwinVeto(
            await settleSet(c => results.get(c.key)!),
            facts.arms,
            state.choreography.madeUpTwins,
          )
        : {
            ...ambiguousProbeTagRejection(ambiguous, undefined),
            witness: { kind: 'no_candidate', facts },
          }
    if (ambiguous !== null) onCounter('coding_prove.universal.ambiguous_probe_tag')
    const candidates = due.flatMap(c => settledOf.get(c.key) ?? [])
    return {
      ...universalPassOf(out, candidates),
      judged: all.map(claim => ({ claim, result: results.get(claim.key)! })),
      plaintexts,
    }
  }
  let firstSnapshot: Awaited<ReturnType<typeof seal>> | undefined = await seal()
  const scope: RoundClaims = firstSnapshot
  const opening = scope.claims
  const loop = (isDue: (c: AdmittedClaim) => boolean, held: Parameters<typeof pass>[2]) =>
    runOpenGoalTactics({
      scope: 'coding_prove.universal.opengoal',
      pass: async () => {
        // Take the opening snapshot before the first pass can send. Every later pass reseals.
        const snapshot = firstSnapshot ?? (await seal())
        firstSnapshot = undefined
        return pass(snapshot, isDue, held)
      },
      onCounter,
    })
  if (opening.length > 0) onCounter('coding_prove.universal.mode_claims_admitted', opening.length)
  const nothingHeld = { judged: [], plaintexts: new Map() }
  let standing: string | null = null
  try {
    const siblings =
      opening.every(isTerminal) && opening.length > 0
        ? null
        : await loop(c => !isTerminal(c), nothingHeld)
    const last = opening.some(isTerminal)
      ? await loop(isTerminal, siblings?.settled ?? nothingHeld)
      : siblings!
    const { out, plaintexts, judged } = last.settled
    standing = standingCandidateOf(out, judged)
    const discharged = siblings === last ? [] : (siblings?.discharged ?? [])
    return withTacticLoopEnd(stagedReadRefusalOf(consume(out, plaintexts), scope, onCounter), {
      end: last.end,
      discharged: [...discharged, ...last.discharged],
    })
  } finally {
    // No candidate is left to isolate: the round's diagnostics read the standing candidate's own arms, then its siblings'.
    state.choreography.transcript.closeCandidates(state, standing)
  }
}

/**
 * The candidate whose reading of the round its diagnostics and host gap keep: the settled one, else the one whose policy
 * the wire left open (the claim the gap seals for review), else the one the rejection is attributed to.
 */
function standingCandidateOf(
  { witness }: RoundExecutionResult,
  judged: readonly JudgedClaim[],
): string | null {
  const keyOf = (oracle: string | undefined, isOne: (r: RoundExecutionResult) => boolean) =>
    judged.find(j => j.claim.oracle === oracle && isOne(j.result))?.claim.key ?? null
  if (witness?.kind === 'settled') return keyOf(witness.oracle, r => r.confirmed)
  if (witness?.kind !== 'unconfirmed') return null
  const { rejects, scopedVetoes } = witness
  const [open] = openPolicyClaimsOf(rejects, scopedVetoes).open
  if (open !== undefined) return keyOf(open, r => r.reasonCode === EFFECT_POLICY_OPEN)
  return keyOf(rejects[0]?.oracle, r => r.reasonCode === rejects[0]?.reasonCode)
}

/** The round's param names, the exchanges that served one of its owner canaries, the jar its probe signed in, and its file aim. */
function claimFactsOf(core: ProveHostCore, state: RoundState): RoundClaimFacts {
  const owned = state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext)
  const served = state.exchanges.filter(e => owned.some(v => e.responseBody.includes(v)))
  return {
    paramNames: new Set(Object.keys(effectiveProveArgs(state.bindings))),
    ownerCanaryServedIn: new Set(served.map(e => e.exchangeId)),
    signedInJar: signedInJarOf(core, state),
    readsFsSentinel: probeReadsFsSentinel(state),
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
  // Settle strictly through the untouched confirmation kernel (script return value is ignored), one generated
  // settlement per resolved settlement kind (no canonical-name branch here).
  onCounter('coding_prove.auto_armer.settlement_dispatched')
  switch (plan.kind) {
    case 'resolved': {
      const { canonical, settlement } = plan.route
      onCounter(`coding_prove.auto_armer.settlement_dispatched.${settlement}`)
      onCounter(`coding_prove.route_settlement.dispatched.${settlement}`)
      const result = await settlePreparedArm({ core, state, input, usedPlaintexts, plan }, roles)
      if (called.oracle.trim().toLowerCase() !== canonical)
        onCounter('coding_prove.route_alias.settled')
      return { candidateKey: key, result, plan, tactics }
    }
    case 'unrouted': {
      onCounter('coding_prove.auto_armer.settlement_dispatched.unrouted')
      const result = await settleTerminalArm({ core, state, input }, roles)
      return { candidateKey: key, result, plan, tactics }
    }
    default:
      return assertNever(plan, 'AutoArmerPlan')
  }
}

/** The two confirmed rounds of a proof as its verdict reads them (a declared oracle's: as they settled). */
export const settledProofRounds = (
  oracle: string,
  rounds: ProofRounds,
  onCounter: (name: string) => void,
): ProofRounds =>
  isUniversalProveOracle(oracle) && rounds.r2.confirmed
    ? universalRoundTwo(rounds, onCounter)
    : rounds

/** Every oracle a confirmed universal round settled through, the verdict's own first (`[]`: it confirmed none). */
const confirmedOraclesOf = ({ confirmed, witness }: RoundExecutionResult): readonly string[] =>
  confirmed && witness?.kind === 'settled'
    ? [witness.oracle, ...witness.alsoConfirmed.map(c => c.oracle)]
    : []
