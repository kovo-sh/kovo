/**
 * The proof-round runner of the coding prove host (`layer: verify`): one isolated round (sandbox open, script phase,
 * host settlement, cleanups, quiesce release) and its replays. Split out of
 * `prove-host.ts`, which owns preflight, the two-round verdict and explore mode.
 *
 * C96 M3 fail-fast short-circuits (Round-1 rejections only; they never confirm anything):
 *   - SC-1 `lazy_quiesce_unacquired`: a quiet-window round arms its target-origin lease at round open and takes it on
 *     its first target-origin hop (`armQuietWindowAtRoundOpen`), so a script that fails before any traffic never
 *     holds `OriginQuiesceBarrier`.
 */
import type { Context } from 'node:vm'
import { assertNever } from '../../../shared/run-status.ts'
import type { ProofCleanupWarning, ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import {
  closeAndDrainScope,
  runDeferredCleanups,
  runHostSettlementPhase,
} from './prove-round-lifecycle.ts'
import type {
  RecordedProveExchange as RecordedRoundExchange,
  RejectedRoundRecord,
} from './prove-rejection-diagnostics.ts'
import { armSettlementClock } from './prove-settlement-clock.ts'
import { settlementTransportRejection } from './prove-transport-error.ts'
import { PROOF_ROUND_IO } from './prove-explore.ts'
import { type VmRejectionScope } from './vm-rejection-scope.ts'
import {
  ProveSandboxApiMisuseError,
  recordProveNote,
  type ProveScriptNote,
} from './prove-sandbox-api.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { releaseRoundQuiesce, roundSettlementHoldsOf } from './prove-round-origin-lease.ts'
import {
  inferPathTemplate,
  scrubMintedSecretsFromBody,
  type BracketPeerCustody,
  type PreProbeObserve,
  type RoundExecutionResult,
  type RoundState,
  type VaultAtomReads,
} from './prove-round-state.ts'
import { closeSettledRound, type ClosedRound } from './prove-host-gap.ts'
import { recordChainNavigations } from './prove-browser-exec-settlement.ts'
import { replayWithHarmlessSibling } from './prove-browser-exec-sibling-replay.ts'
import { sendChainOwnBaseline } from './prove-chain-own-baseline.ts'
import { settleChainReceipt, withChainHint } from './prove-chain-settlement.ts'
import { maskForgedSessionSecrets } from './prove-forge-session-ledger.ts'
import { openRoundSandbox } from './prove-host-sandbox.ts'
import { withRateLimitRoundOracle, withSettlementPacing } from './prove-rate-limit-probe.ts'
import { pinRestoreVerificationSlot } from './prove-origin-state-epoch.ts'
import {
  armQuietWindowAtRoundOpen,
  burstContaminatedBy,
  quietWindowHoldOf,
  releaseQuietWindow,
  type RoundHoldPlan,
} from './prove-quiet-window.ts'
import {
  dbRowQuiesceRacesOf,
  openSettlementTap,
  tapSettlement,
} from './prove-settlement-tenancy-tap.ts'
import {
  entropyServes,
  type CheckedOutForkEntropy,
  type ForkNeed,
} from '../../core/ports/fork-entropy.ts'
import { pinCanonicalRound, proveAutoForkDialOf } from './prove-auto-fork.ts'
import { FORK_COUNTER } from './prove-fork-checkout.ts'
import {
  ranOnCopiesOnly,
  type SecondOriginHops,
  type SiblingReplayPass,
} from './prove-fork-round-ledger.ts'
import { forkNeedOf } from './prove-sensor-clone-reach.ts'
import { countHostSensors } from './prove-host-sensor-digest.ts'
import { countForkIsolation, type AttestedForkIsolation } from './prove-fork-isolation.ts'
import { sendDecoyHandleRead } from './prove-decoy-handle-replay.ts'
import { enterSettlementFork, releaseRoundFork } from './prove-fork-universe.ts'
import { settleRoundIsolation } from './prove-round-quiesce.ts'
import {
  checkRoundPair,
  preRoundIsolationOf,
  roundFirstSightSummaryOf,
  withFirstSightSummary,
  withRoundPairCheck,
  type RoundFirstSight,
} from './prove-auto-infer.ts'
import { roundSettlementIntentOf } from './choreography/control-arm-builders.ts'
import {
  ROUND2_TIMEOUT_AFTER_ROUND1_NOTE,
  round2RetryBudgetOf,
  round2TimeoutNoteDetailOf,
  round2TransientTimeoutOf,
} from './prove-round2-timeout-retry.ts'
import type { RoundProbeAdjudication } from './prove-round-probe.ts'
import { replaysWithBracketPeer } from './prove-db-peer-deferral.ts'
import { replaysWithoutObserve } from './prove-read-observe.ts'
import { quietReplayHoldOf, type WindowRace } from './prove-window-race.ts'
import { earlierRoundOf, type EarlierRound } from './prove-own-earlier-round.ts'

/** The run-scoped host state a proof round reads (owned by `CodingProveHost`). */
export interface ProveRoundRunner {
  readonly core: ProveHostCore
  /** Which vault credentials the proof's session reads present, fixed for both of its rounds. */
  readonly vaultAtomReads: VaultAtomReads
  /** The round's script phase (`prove-host.ts`): a rejecting result on script failure, else `null`. */
  readonly scriptPhase: ProveRoundScriptPhase
  /** The host's round settlement through the untouched kernel (`prove-host.ts` wires `settleRound`). */
  readonly settle: (
    core: ProveHostCore,
    state: RoundState,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
  ) => Promise<RoundExecutionResult>
}

/**
 * Run a proof round's script to completion, then halt it (`roundAbort`); a rejecting result on script failure (or a
 * refused quiet window, `quietWindowRefusalOf`), else `null`.
 */
export type ProveRoundScriptPhase = (
  core: ProveHostCore,
  round: 1 | 2,
  input: ProofScriptInput,
  state: RoundState,
  vmContext: Context,
  scope: VmRejectionScope,
  opts: {
    readonly roundAbort: AbortController
    readonly timeoutMs: number
    readonly cancel: AbortSignal | null
    /** Release the script's pending timers (a race replay runs the script once per twin). */
    readonly clearTimers: () => void
  },
) => Promise<RoundExecutionResult | null>

/** C96 M3 fail-fast short-circuit of a round (`coding_prove.round<N>.short_circuit.<kind>`). */
type RoundShortCircuit = 'lazy_quiesce_unacquired'

const countShortCircuit = (core: ProveHostCore, round: 1 | 2, kind: RoundShortCircuit): void =>
  core.onCounter?.(`coding_prove.round${round}.short_circuit.${kind}`)

/** A proof round's out-facts for rejection diagnostics (console snapshot, mint kinds, exact-value mint scrub). */
export interface ProveRoundOut {
  /** The closed round's transcript, every host arm under the tag it was sent with. */
  transcript: RecordedRoundExchange[]
  lines: readonly string[]
  mintKinds: readonly string[]
  /** The handles of the round's `victimCanary` mints (never a plaintext). */
  victimHandles: readonly string[]
  browserRoleTags: readonly (string | null)[]
  /** Settlement-param names the round's script bound in-script (`kovo.bind({ params })`). */
  boundParams: readonly string[]
  scrub: (text: string) => string
  /** Another worker's traffic voided the round's burst window (`burstContaminatedBy`). */
  burstContaminated: boolean
  /** Who else wrote inside the windows a rejected round settled on (`prove-window-race.ts`). */
  windowRace: WindowRace
  /** The round's `afterEach` cleanup failures (snapshot taken once its cleanup phase ended). */
  cleanupWarnings: readonly ProofCleanupWarning[]
  /** A plane only the live target serves was refused because the host auto-forked the round (`prove-auto-fork.ts`). */
  canonicalDemanded: boolean
  /** The entropy of every fork the round was served ({@link RoundForkLedger.served}). */
  served: readonly CheckedOutForkEntropy[]
  /** Every hop of the round dialed a lab copy ({@link ranOnCopiesOnly}). */
  copiesOnly: boolean
  /** The seal of a settled round whose whole wire ran on one clean `S_0` fork (`null`: live, on twins, or refused). */
  forkIsolation: AttestedForkIsolation | null
  /** What the round had come to need of its forks when it ended. */
  forkNeed: ForkNeed
  /** A race needs the whole-round replay on fresh forks (`prove-twin-race.ts`), its second-origin hops as named. */
  raceTwinsDemanded: SecondOriginHops | null
  /** A stored execution lacked only its clean twin (`prove-browser-exec-sibling-replay.ts`). */
  siblingDemanded: boolean
  /** Every finished attempt of the proof through this one, oldest first (what its next round may have re-run). */
  attempts: readonly EarlierRound[]
  /** The tag-free probe the round's settlement adjudicated (`null`: none). */
  probeAdjudication: RoundProbeAdjudication | null
  /** What the host did with the round's own pre-probe `observe` (`prove-read-observe.ts`). */
  preProbeObserve: PreProbeObserve
  /** Whether the round's DB write bracket left its peer replay out (`prove-db-peer-deferral.ts`). */
  bracketPeer: BracketPeerCustody
  /** The control hold the round ran with, or the longer one its settlement asked for (`RoundState`). */
  asyncFsControlHoldMs: number
  /** The settled round's firstSight summary (`prove-auto-infer.ts`); `null`: the round never reached settlement. */
  firstSight: RoundFirstSight | null
}

/** One proof round attempt: its closed round, host notes, recorded exchanges and out-facts. */
export interface ProveRoundAttempt extends ClosedRound {
  readonly notes: Map<string, ProveScriptNote>
  readonly exchanges: RecordedRoundExchange[]
  readonly out: ProveRoundOut
}

/** Which round of the two-round proof runs: Round 2 always carries the Round 1 it must reproduce. */
export type ProveRoundTurn =
  | { readonly round: 1 }
  | { readonly round: 2; readonly priorRound1: ProveRoundAttempt }

const pendingRoundOut = (): ProveRoundOut => ({
  transcript: [],
  lines: [],
  mintKinds: [],
  victimHandles: [],
  browserRoleTags: [],
  boundParams: [],
  burstContaminated: false,
  windowRace: 'none',
  cleanupWarnings: [],
  canonicalDemanded: false,
  served: [],
  copiesOnly: false,
  forkIsolation: null,
  forkNeed: { kind: 'fresh_state' },
  raceTwinsDemanded: null,
  siblingDemanded: false,
  attempts: [],
  probeAdjudication: null,
  preProbeObserve: 'unsent',
  bracketPeer: 'deferrable',
  asyncFsControlHoldMs: 0,
  firstSight: null,
  scrub: () => {
    throw new Error('prove round scrub read before its round opened')
  },
})

export const roundRecordOf = (
  exchanges: readonly RecordedRoundExchange[],
  out: ProveRoundOut,
): RejectedRoundRecord => ({
  exchanges,
  probeAdjudication: out.probeAdjudication,
  console: out.lines,
  mintKinds: out.mintKinds,
  browserRoleTags: out.browserRoleTags,
  boundParams: out.boundParams,
  scrub: out.scrub,
})

/**
 * Where a proof round's HTTP hops run (`hops`): its own fork wherever one can be checked out, pinned to the live target,
 * or its whole script once per race twin, each on that twin's own fresh fork (`race_twins_second_origin`: with its hops to
 * a second approved origin live). `boot`: which forks may serve it.
 */
interface RoundUniversePlan {
  readonly hops: 'auto_fork' | 'canonical' | 'race_twins' | 'race_twins_second_origin'
  readonly boot: RoundState['fork']['boot']
}

function applyUniversePlan({ hops, boot }: RoundUniversePlan, fork: RoundState['fork']): void {
  fork.boot = boot
  switch (hops) {
    case 'auto_fork':
      return
    case 'canonical':
      return pinCanonicalRound(fork)
    case 'race_twins':
    case 'race_twins_second_origin': {
      const secondOrigin = hops === 'race_twins' ? 'refused' : 'live'
      fork.raceTwins = { kind: 'replaying', secondOrigin, pass: null, runs: [], plan: null }
      return
    }
    default:
      return assertNever(hops, 'RoundUniversePlan')
  }
}

/**
 * The plan of the replay of `out`'s round. It keeps what that round came to need of its forks: a replay checks them out
 * before its script mints again, and a race replay before its script runs at all.
 */
const replayPlanOf = (hops: RoundUniversePlan['hops'], out: ProveRoundOut): RoundUniversePlan => ({
  hops,
  boot: replayBootOf(out.forkNeed),
})

function replayBootOf(need: ForkNeed): RoundUniversePlan['boot'] {
  switch (need.kind) {
    case 'fresh_state':
      return 'by_need'
    case 'independent_boot':
      return 'independent_only'
    case 'cold_restart_container':
      return 'restartable_container'
    default:
      return assertNever(need, 'ForkNeed')
  }
}

/** Whether the round came to need more of its fork than one it was served can give (a boot, or a container, of its own). */
const outgrewClone = ({ served, forkNeed }: ProveRoundOut): boolean =>
  served.some(entropy => !entropyServes(entropy, forkNeed))

/**
 * How a round opens: free to send its pre-probe `observe`, or without it for the rest of the proof; and with a DB bracket
 * peer replay it may defer, or one it must send; and with the drop-dir hold its controls need.
 */
interface RoundOpening {
  readonly observe: Exclude<PreProbeObserve, 'sent'>
  readonly bracketPeer: Extract<BracketPeerCustody, 'deferrable' | 'required'>
  /** Above `0`: the round runs on its own fork and holds each control this long (`prove-fs-snapshot-poll.ts`). */
  readonly asyncFsControlHoldMs: number
}

const FIRST_OPENING: RoundOpening = {
  observe: 'unsent',
  bracketPeer: 'deferrable',
  asyncFsControlHoldMs: 0,
}

/** The opening of whatever runs after `attempt` in the same proof: no replay plan is ever lifted. */
const openingAfter = ({ out }: ProveRoundAttempt): RoundOpening => ({
  observe: out.preProbeObserve === 'ablated' ? 'ablated' : 'unsent',
  bracketPeer: out.bracketPeer === 'required' ? 'required' : 'deferrable',
  asyncFsControlHoldMs: out.asyncFsControlHoldMs,
})

/**
 * A round that holds its controls runs its whole wire, listings included, on its own fork, checked out before the script
 * starts (a listing taken before the first hop would pin the round live). No fork: refused before anything is sent.
 */
async function heldForkRefusal(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult | null> {
  if (state.asyncFsControlHoldMs === 0) return null
  let why = 'the target serves no fork'
  try {
    const dial = await proveAutoForkDialOf(core, state, new URL(core.targetOrigin).origin)
    if (dial !== null) return null
  } catch (err) {
    if (!(err instanceof ProveSandboxApiMisuseError)) throw err
    why = err.message
  }
  core.onCounter?.('coding_prove.file_boundary.async_control_hold.no_fork')
  return rejectedSettlement(
    inferPathTemplate(input, state),
    'fs_async_control_watch_short',
    `The write landed after the response, and the control could not be watched as long on a fresh fork: ${why}.`,
    'file_boundary',
  )
}

/** Whether a settled round asked for a longer control hold than it ran with, and the lab can fork it a replay. */
function replaysWithFsControlHold(
  core: ProveHostCore,
  { result, out }: ProveRoundAttempt,
  ranWithMs: number,
): boolean {
  if (result.confirmed || out.asyncFsControlHoldMs <= ranWithMs) return false
  if (core.forkUniverse.kind !== 'bound') return false
  core.onCounter?.('coding_prove.file_boundary.async_control_hold.replay')
  return true
}

/** One isolated proof round: sandbox, script phase, host settlement, refused-then-done scan, cleanups, quiesce release. */
async function runIsolatedRound(
  runner: ProveRoundRunner,
  round: 1 | 2,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  timeoutMs: number,
  notes: Map<string, ProveScriptNote>,
  roundOut: ProveRoundOut,
  cancel: AbortSignal | null,
  universe: RoundUniversePlan,
  opening: RoundOpening,
  earlier: readonly EarlierRound[],
  hold: RoundHoldPlan,
  sibling: SiblingReplayPass,
): Promise<ClosedRound> {
  const { core } = runner
  const sandbox = openRoundSandbox(
    core,
    core.runLedger.nextSessionSeq(),
    round,
    input,
    usedPlaintexts,
    notes,
    [],
    PROOF_ROUND_IO,
    cancel,
  )
  const { state, roundAbort, vmContext, scope } = sandbox
  applyUniversePlan(universe, state.fork)
  state.fork.sibling = sibling
  state.preProbeObserve = opening.observe
  state.bracketPeer = opening.bracketPeer
  state.asyncFsControlHoldMs = opening.asyncFsControlHoldMs
  state.earlierRounds = earlier
  state.vaultAtomReads = runner.vaultAtomReads
  // Restore custody re-probes run after the script's `afterEach` restores, before the sandbox's own jar releases.
  pinRestoreVerificationSlot(state)
  roundOut.scrub = t =>
    maskForgedSessionSecrets(scrubMintedSecretsFromBody(t, state), state.forgedSessions)
  // SC-1: a quiesce-window round takes its target-origin lease on its first hop there, before it reaches the wire.
  armQuietWindowAtRoundOpen(core, state, input.oracle, hold)
  // The settlement kernel records its evaluations (verdicts untouched), so a raced DB bracket is counted at round end.
  const settlementTap = openSettlementTap()
  try {
    const scriptFailure =
      (await heldForkRefusal(core, state, input)) ??
      (await runner.scriptPhase(core, round, input, state, vmContext, scope, {
        roundAbort,
        timeoutMs,
        cancel,
        clearTimers: sandbox.timers.clearAll,
      }))
    // The script phase halted the script (`roundAbort`): any straggling continuation now parks, while host
    // settlement (anonymous controls, settlement replays) runs under its own phase signal.
    if (scriptFailure) {
      // Whatever a harmless pass rendered before its script failed is no clean twin.
      if (sibling.kind === 'harmless_sibling' && sibling.outcome.kind === 'captured')
        sibling.outcome = { kind: 'failed', reason: 'sibling_script_failed' }
      return { result: scriptFailure, hostGap: null }
    }
    // A harmless pass stored no payload: there is nothing to judge, and its fork is already gone.
    if (sibling.kind === 'harmless_sibling') {
      const path = inferPathTemplate(input, state)
      return {
        result: rejectedSettlement(path, 'browser_exec_clean_twin_missing', ''),
        hostGap: null,
      }
    }
    // The script is halted: every hop the round sends from here is the host's own.
    state.scriptPhase = { kind: 'ended', lastTick: state.hostClock.tick }
    // Settle BEFORE `afterEach` cleanups so a deferred DELETE cannot launder publicness into a 404.
    // A settlement send's transport failure rejects the round (fail closed) instead of crashing the prove call.
    // A declared `kovo.chain()` is then settled as a kernel composite judged under the caller's oracle class
    // (settles the round only as that class; never un-confirms the single-hop result).
    // C93 M1: bounded by `min(timeoutMs, barrierHoldRemainingMs)` and linked to the run's cancellation.
    const holds = roundSettlementHoldsOf(core, state.session)
    const { runtime, onCounter } = core
    const clock = armSettlementClock({ runtime, timeoutMs, holds, cancel, onCounter })
    // Noted before the chain settles, so a chain transport failure keeps the closed round's facts.
    let hostGap: ClosedRound['hostGap'] = null
    const close = async (result: RoundExecutionResult): Promise<RoundExecutionResult> => {
      const closed = closeSettledRound(core, state, input, result)
      hostGap = closed.hostGap
      await recordChainNavigations(state, sandbox.browserCustody, name => core.onCounter?.(name))
      const baseline = await withSettlementPacing(() => sendChainOwnBaseline(core, state))
      if (baseline.kind === 'incomplete') return withChainHint(closed.result, baseline.hint)
      return settleChainReceipt(core, state, closed.result, input.oracle)
    }
    const settled = await runHostSettlementPhase(clock, () =>
      tapSettlement(settlementTap, async () => {
        // A forked round settles on the fork its probe ran in (disposed with the round, below).
        enterSettlementFork(state)
        const result = await withSettlementPacing(() =>
          runner.settle(core, state, input, usedPlaintexts),
        )
        await withSettlementPacing(() => sendDecoyHandleRead(core, state, result))
        roundOut.forkIsolation = countForkIsolation(state, core.onCounter)
        countHostSensors(core, state)
        return close(result)
      }),
    ).catch(async (err: unknown): Promise<RoundExecutionResult> => {
      const ended = settlementTransportRejection(err, inferPathTemplate(input, state), onCounter)
      // Only the deadline leaves settled results standing: a cancelled run or a lost hold ends the whole round.
      if (ended.reasonCode !== 'settlement_phase_ended' || ended.facts.gap.end !== 'deadline')
        return ended
      const standing = await state.standingSettlement?.(ended)
      return standing ? tapSettlement(settlementTap, () => close(standing)) : ended
    })
    roundOut.burstContaminated = burstContaminatedBy(state, settled)
    roundOut.windowRace = state.choreography.windowRace
    // Every settled round (confirmed or rejected) records what the host's firstSight inference bound.
    roundOut.firstSight = roundFirstSightSummaryOf(core, state)
    const { inferred, precedence } = roundOut.firstSight
    core.onCounter?.(`coding_prove.first_sight.${inferred.status}.${precedence}`)
    return { result: withFirstSightSummary(settled, roundOut.firstSight), hostGap }
  } finally {
    // C100 M3: the verdict is fixed; a non-quiet-window round's cleanups never hold an exclusive origin lock.
    settleRoundIsolation(core, state.session)
    // Cleanups ALWAYS run (script error, timeout, settlement throw) under their own async-context signal.
    await runDeferredCleanups(state.deferred, timeoutMs, core.onCounter, {
      realm: vmContext,
      clock: state.clock,
    })
    roundOut.cleanupWarnings = [...sandbox.cleanupWarnings]
    // Nothing should still be on the wire when the round's quiesce leases release; a write that outlived the drain
    // grace is retired as an uncertain epoch by the release (`retireUncertainEpoch`).
    await closeAndDrainScope(core.runtime, scope, timeoutMs, core.onCounter)
    await releaseRoundFork(state, core)
    roundOut.canonicalDemanded = state.fork.canonicalDemanded
    roundOut.served = state.fork.served
    roundOut.copiesOnly = ranOnCopiesOnly(state.fork)
    roundOut.forkNeed = forkNeedOf(state)
    const { raceTwins } = state.fork
    roundOut.raceTwinsDemanded = raceTwins.kind === 'demanded' ? raceTwins.secondOrigin : null
    roundOut.siblingDemanded = state.fork.sibling.kind === 'demanded'
    if (releaseQuietWindow(core, state.session))
      countShortCircuit(core, round, 'lazy_quiesce_unacquired')
    releaseRoundQuiesce(core, state.session)
    // DBOP M2: a DB-bracket settlement the kernel rejected on a seq-span race.
    if (dbRowQuiesceRacesOf(settlementTap).length > 0)
      core.onCounter?.('coding_prove.db_row_read.quiesce_race_settled')
    core.wire.endSession(state.session)
    roundOut.transcript = state.choreography.transcript.recorded(state)
    roundOut.attempts = [...earlier, earlierRoundOf(state)]
    roundOut.probeAdjudication = state.probeAdjudication
    roundOut.preProbeObserve = state.preProbeObserve
    roundOut.bracketPeer = state.bracketPeer
    roundOut.asyncFsControlHoldMs = state.asyncFsControlHoldMs
    roundOut.lines = state.console.snapshot()
    roundOut.mintKinds = [...new Set([...state.mints.values()].map(m => m.kind))]
    roundOut.victimHandles = [...state.mints].flatMap(([handle, m]) =>
      m.kind === 'victimCanary' ? [handle] : [],
    )
    roundOut.browserRoleTags = state.browserAttestations.map(r => r.roleTag)
    roundOut.boundParams = [...state.bindings.params.keys()]
  }
}

/**
 * One proof round and its replays; an upstream-cancelled run never replays. A round whose quiesce window settled
 * `foreign_mutations_in_window` is replayed once when parallel workers made every foreign write (`prove-window-race.ts`).
 * A round rejected over its own non-read pre-probe `observe` is replayed once without it (`prove-read-observe.ts`).
 * A round whose out-of-root write landed later than its control was watched is replayed once on a fresh fork that holds
 * the control as long (`prove-fs-snapshot-poll.ts`); every later round of the proof opens with that hold.
 * A judged round that did not confirm, its creditable DB bracket lacking only its peer, is replayed once with it, and that
 * replay counts only when it confirms (`prove-db-peer-deferral.ts`).
 * A Round 2 after a confirmed Round 1 that ended on a transient timeout is retried once ({@link retryRound2OnTimeout}).
 */
export async function runRoundInQuietWindow(
  runner: ProveRoundRunner,
  turn: ProveRoundTurn,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  timeoutMs: number,
  cancel: AbortSignal | null,
): Promise<ProveRoundAttempt> {
  const run = (opening: RoundOpening, earlier: readonly EarlierRound[]) =>
    quietWindowAttempt(
      runner,
      turn.round,
      input,
      usedPlaintexts,
      timeoutMs,
      cancel,
      opening,
      earlier,
    )
  const opening = turn.round === 1 ? FIRST_OPENING : openingAfter(turn.priorRound1)
  const first = await run(opening, turn.round === 1 ? [] : turn.priorRound1.out.attempts)
  const observed =
    !cancel?.aborted && replaysWithoutObserve(runner.core, first)
      ? supersedeAttempt(
          first,
          await run({ ...openingAfter(first), observe: 'ablated' }, first.out.attempts),
        )
      : first
  const held =
    !cancel?.aborted &&
    replaysWithFsControlHold(runner.core, observed, opening.asyncFsControlHoldMs)
      ? supersedeAttempt(observed, await run(openingAfter(observed), observed.out.attempts))
      : observed
  const settled =
    !cancel?.aborted && replaysWithBracketPeer(runner.core, held)
      ? confirmedOr(
          held,
          await run({ ...openingAfter(held), bracketPeer: 'required' }, held.out.attempts),
        )
      : held
  if (turn.round === 1) return settled
  const { priorRound1 } = turn
  const attempt = await retryRound2OnTimeout(
    runner,
    input,
    usedPlaintexts,
    cancel,
    priorRound1,
    settled,
  )
  return pairWithRound1(runner.core, input, priorRound1, attempt)
}

/**
 * One round attempt plus its replays (unpaired: the caller pairs Round 2 with Round 1): one on an independent boot when
 * its mints need a host-bound sensor that never reached the template clone it ran on, or it restarts its fork and that one
 * has no container of its own, unless it already demanded the live
 * target; one on the live target when the auto-forked round needed a plane no fork serves (its writes went with the
 * fork); one on fresh forks, one per race twin, when it met a race only those can run; two on fresh forks when a stored
 * execution lacked only its clean twin (`prove-browser-exec-sibling-replay.ts`), which count only when the second confirms; and one under a
 * fresh exclusive lease when other workers' traffic voided its burst or its proof window (`prove-window-race.ts`).
 */
async function quietWindowAttempt(
  runner: ProveRoundRunner,
  round: 1 | 2,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  timeoutMs: number,
  cancel: AbortSignal | null,
  opening: RoundOpening,
  earlier: readonly EarlierRound[],
): Promise<ProveRoundAttempt> {
  const { core } = runner
  // A held round checks its fork out before its script mints the sentinel, which no template clone can carry.
  const boot = opening.asyncFsControlHoldMs > 0 ? 'independent_only' : 'by_need'
  let universe: RoundUniversePlan = { hops: 'auto_fork', boot }
  const attempt = async (
    before: readonly EarlierRound[],
    hold: RoundHoldPlan = 'by_claim',
    sibling: SiblingReplayPass = { kind: 'none' },
  ): Promise<ProveRoundAttempt> => {
    const notes = new Map<string, ProveScriptNote>()
    const out = pendingRoundOut()
    const closed = await withRateLimitRoundOracle(input.oracle, () =>
      runIsolatedRound(
        runner,
        round,
        input,
        usedPlaintexts,
        timeoutMs,
        notes,
        out,
        cancel,
        universe,
        opening,
        before,
        hold,
        sibling,
      ),
    )
    return { ...closed, notes, exchanges: out.transcript, out }
  }
  let first = await attempt(earlier)
  // A demanded live replay needs no fork, so it never waits on a boot that may fail. An independent boot may still reach
  // the first hop only the live target serves, so the live replay is asked for after it too.
  const outgrown = !first.out.canonicalDemanded && outgrewClone(first.out)
  if (!first.result.confirmed && outgrown && !cancel?.aborted) {
    core.onCounter?.('coding_prove.fork.independent_boot_replay')
    universe = replayPlanOf('auto_fork', first.out)
    first = supersedeAttempt(first, await attempt(first.out.attempts))
  }
  if (!first.result.confirmed && first.out.canonicalDemanded && !cancel?.aborted) {
    core.onCounter?.('coding_prove.fork.prove_auto_canonical_replay')
    universe = replayPlanOf('canonical', first.out)
    first = supersedeAttempt(first, await attempt(first.out.attempts))
  }
  const secondOrigin = first.out.raceTwinsDemanded
  if (!first.result.confirmed && secondOrigin !== null && !cancel?.aborted) {
    core.onCounter?.('coding_prove.fork.race_twin_replay')
    const live = secondOrigin === 'live'
    if (live) core.onCounter?.('coding_prove.fork.race_twin_replay.second_origin_live')
    universe = replayPlanOf(live ? 'race_twins_second_origin' : 'race_twins', first.out)
    first = supersedeAttempt(first, await attempt(first.out.attempts))
  }
  if (first.result.confirmed || cancel?.aborted) return first
  if (first.out.siblingDemanded) {
    universe = replayPlanOf('auto_fork', first.out)
    let before = first.out.attempts
    const replayed = await replayWithHarmlessSibling(
      core,
      first,
      async pass => {
        const next = await attempt(before, 'by_claim', pass)
        before = next.out.attempts
        return next
      },
      cancel,
    )
    if (replayed !== null) first = confirmedOr(first, replayed)
    if (first.result.confirmed || cancel?.aborted) return first
  }
  const hold = quietReplayHoldOf(core, quietWindowHoldOf(input.oracle), first.out)
  return hold === null ? first : supersedeAttempt(first, await attempt(first.out.attempts, hold))
}

/**
 * The superseding attempt's verdict is the round's; the discarded attempt's cleanup failures are never swallowed.
 */
function supersedeAttempt(
  discarded: ProveRoundAttempt,
  next: ProveRoundAttempt,
): ProveRoundAttempt {
  next.out.cleanupWarnings = [...discarded.out.cleanupWarnings, ...next.out.cleanupWarnings]
  return next
}

/** `replay` when it confirmed, else `standing`: a replay that proves nothing never costs the round its open lead. */
const confirmedOr = (standing: ProveRoundAttempt, replay: ProveRoundAttempt): ProveRoundAttempt =>
  replay.result.confirmed ? supersedeAttempt(standing, replay) : supersedeAttempt(replay, standing)

/**
 * W3-1: a Round 2 whose Round 1 already confirmed and that ended on a transient execution timeout (the kernel never
 * judged it: `sandbox_timeout` / a non-cancelled `settlement_phase_ended`) is retried ONCE in a fresh isolated round on
 * a `Math.min(ORIGIN_QUIESCE_HOLD_MAX_MS, remainingRunMs)` budget. The retry's own kernel verdict is Round 2's
 * (still paired with Round 1), so a kernel rejection / clean-twin veto is never retried and a Round-1-only finding is
 * never persisted: a retry that fails again stays rejected, with a host note naming Round 1's route and the timeout.
 */
async function retryRound2OnTimeout(
  runner: ProveRoundRunner,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  cancel: AbortSignal | null,
  r1: ProveRoundAttempt,
  settled: ProveRoundAttempt,
): Promise<ProveRoundAttempt> {
  const { core } = runner
  const timeout = round2TransientTimeoutOf(settled.result)
  if (!r1.result.confirmed || timeout === null || cancel?.aborted) return settled
  const budget = round2RetryBudgetOf(core.runHorizon, core.runtime.wallNow())
  if (budget.kind === 'no_budget') {
    core.onCounter?.('coding_prove.round2_timeout_retry.no_budget')
    const detail = round2TimeoutNoteDetailOf(input.oracle, r1.result, [timeout], null)
    recordProveNote(settled.notes, ROUND2_TIMEOUT_AFTER_ROUND1_NOTE, detail)
    return settled
  }
  core.onCounter?.('coding_prove.round2_timeout_retry.attempted')
  core.onCounter?.(`coding_prove.round2_timeout_retry.bound_by.${budget.boundBy}`)
  const retry = supersedeAttempt(
    settled,
    await quietWindowAttempt(
      runner,
      2,
      input,
      usedPlaintexts,
      budget.timeoutMs,
      cancel,
      openingAfter(settled),
      settled.out.attempts,
    ),
  )
  if (retry.result.confirmed) {
    core.onCounter?.('coding_prove.round2_timeout_retry.succeeded')
    return retry
  }
  core.onCounter?.('coding_prove.round2_timeout_retry.exhausted')
  const again = round2TransientTimeoutOf(retry.result)
  const timeouts = again === null ? [timeout] : [timeout, again]
  const detail = round2TimeoutNoteDetailOf(input.oracle, r1.result, timeouts, retry.result)
  recordProveNote(retry.notes, ROUND2_TIMEOUT_AFTER_ROUND1_NOTE, detail)
  return retry
}

/**
 * Round 1 -> Round 2 pairing: Round 2 must reproduce the firstSight binding a confirmed Round 1 settled on, and any
 * divergence (verdict flip, binding mismatch, status or hop) names the exact first divergent hop as `round_diff`.
 */
function pairWithRound1(
  core: ProveHostCore,
  input: ProofScriptInput,
  r1: ProveRoundAttempt,
  attempt: ProveRoundAttempt,
): ProveRoundAttempt {
  if (r1.result.confirmed && lineageDiverged(r1, attempt))
    core.onCounter?.(`${FORK_COUNTER}.clone_lineage_diverged`)
  const [s1, s2] = [r1.out.firstSight, attempt.out.firstSight]
  if (!r1.result.confirmed || !s1 || !s2) return attempt
  const check = checkRoundPair(
    { confirmed: r1.result.confirmed, exchanges: r1.exchanges, firstSight: s1 },
    { confirmed: attempt.result.confirmed, exchanges: attempt.exchanges, firstSight: s2 },
    preRoundIsolationOf(input, roundSettlementIntentOf(2, input)),
  )
  if (check.diff !== null) core.onCounter?.(`coding_prove.round_diff.${check.diff.divergenceKind}`)
  return { ...attempt, result: withRoundPairCheck(attempt.result, check) }
}

/**
 * Whether a proof that confirmed on a template clone was then judged and rejected on an independent boot: what Round 1
 * saw may have been the clones' shared seeds. A Round 2 that timed out was never judged, so it says nothing of the kind.
 */
function lineageDiverged(r1: ProveRoundAttempt, r2: ProveRoundAttempt): boolean {
  return (
    !r2.result.confirmed &&
    round2TransientTimeoutOf(r2.result) === null &&
    r1.out.served.some(e => e.kind === 'template_clone') &&
    r2.out.served.some(e => e.kind === 'independent_boot')
  )
}
