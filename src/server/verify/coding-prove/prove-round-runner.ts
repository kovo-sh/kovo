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
import { isErr } from '../../core/fx/result.ts'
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
import { recordProveNote, type ProveScriptNote } from './prove-sandbox-api.ts'
import {
  recoveredVerdictOf,
  settlementDueOf,
  type ScriptPhaseOutcome,
} from './prove-script-phase-outcome.ts'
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
import { settleRoundChain } from './prove-wire-chain.ts'
import { maskForgedSessionSecrets } from './prove-forge-session-ledger.ts'
import { openRoundSandbox } from './prove-host-sandbox.ts'
import { withRateLimitRoundOracle, withSettlementPacing } from './prove-rate-limit-probe.ts'
import { pinRestoreVerificationSlot } from './prove-origin-state-epoch.ts'
import {
  armQuietWindowAtRoundOpen,
  burstContaminatedBy,
  quietWindowHoldOf,
  releaseQuietWindow,
} from './prove-quiet-window.ts'
import {
  dbRowQuiesceRacesOf,
  openSettlementTap,
  tapSettlement,
} from './prove-settlement-tenancy-tap.ts'
import type { CheckedOutForkEntropy } from '../../core/ports/fork-entropy.ts'
import { copyDialError, proveAutoForkDialOf } from './prove-auto-fork.ts'
import { FORK_COUNTER } from './prove-fork-checkout.ts'
import { ranOnCopiesOnly } from './prove-fork-round-ledger.ts'
import { forkNeedOf } from './prove-sensor-clone-reach.ts'
import { countDegradedSensors, countHostSensors } from './prove-host-sensor-digest.ts'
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
import {
  applyRoundPlan,
  nextReplayOf,
  replayBootOf,
  type NextReplay,
  type RoundPlan,
} from './prove-round-replay.ts'
import { NO_REPLAY, quietLeaseAskOf, type QuietLeaseAsk } from './prove-window-race.ts'
import { earlierRoundOf, type EarlierRound } from './prove-own-earlier-round.ts'

/** The run-scoped host state a proof round reads (owned by `CodingProveHost`). */
export interface ProveRoundRunner {
  readonly core: ProveHostCore
  /** Which vault credentials the proof's session reads present, fixed for both of its rounds. */
  readonly vaultAtomReads: VaultAtomReads
  /** The round's script phase (`prove-host.ts`). */
  readonly scriptPhase: ProveRoundScriptPhase
  /** The host's round settlement through the untouched kernel (`prove-host.ts` wires `settleRound`). */
  readonly settle: (
    core: ProveHostCore,
    state: RoundState,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
  ) => Promise<RoundExecutionResult>
}

/** Run a proof round's script to completion, then halt it (`roundAbort`), and say how it ended. */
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
) => Promise<ScriptPhaseOutcome>

/** C96 M3 fail-fast short-circuit of a round (`coding_prove.round<N>.short_circuit.<kind>`). */
type RoundShortCircuit = 'lazy_quiesce_unacquired'

const countShortCircuit = (core: ProveHostCore, round: 1 | 2, kind: RoundShortCircuit): void =>
  core.onCounter?.(`coding_prove.round${round}.short_circuit.${kind}`)

/** What a closed proof round leaves: made whole once the round has closed, so nobody holds a half-filled one. */
export interface ProveRoundOut {
  /** The closed round's transcript, every host arm under the tag it was sent with. */
  readonly transcript: RecordedRoundExchange[]
  /** The script's console. */
  readonly lines: readonly string[]
  readonly mintKinds: readonly string[]
  /** The handles of the round's `victimCanary` mints (never a plaintext). */
  readonly victimHandles: readonly string[]
  readonly browserRoleTags: readonly (string | null)[]
  /** Settlement-param names the round's script bound in-script (`kovo.bind({ params })`). */
  readonly boundParams: readonly string[]
  /** Masks the exact values the round minted. */
  readonly scrub: (text: string) => string
  /** The round's `afterEach` cleanup failures (snapshot taken once its cleanup phase ended). */
  readonly cleanupWarnings: readonly ProofCleanupWarning[]
  /** The one replay it asks for (`nothing` once it confirmed). */
  readonly next: NextReplay
  /** The entropy of every fork the round was served ({@link RoundForkLedger.served}). */
  readonly served: readonly CheckedOutForkEntropy[]
  /** Every hop of the round dialed a lab copy ({@link ranOnCopiesOnly}). */
  readonly copiesOnly: boolean
  /** The seal of a settled round whose whole wire ran on one clean `S_0` fork (`null`: live, on twins, or refused). */
  readonly forkIsolation: AttestedForkIsolation | null
  /** The forks a replay of it may run on, by what it came to need of its own. */
  readonly replayBoot: RoundPlan['boot']
  /** Every finished attempt of the proof through this one, oldest first (what its next round may have re-run). */
  readonly attempts: readonly EarlierRound[]
  /** The tag-free probe the round's settlement adjudicated (`null`: none). */
  readonly probeAdjudication: RoundProbeAdjudication | null
  /** What the host did with the round's own pre-probe `observe` (`prove-read-observe.ts`). */
  readonly preProbeObserve: PreProbeObserve
  /** Whether the round's DB write bracket left its peer replay out (`prove-db-peer-deferral.ts`). */
  readonly bracketPeer: BracketPeerCustody
  /** The control hold the round ran with, or the longer one its settlement asked for (`RoundState`). */
  readonly asyncFsControlHoldMs: number
  /** The settled round's firstSight summary (`prove-auto-infer.ts`); `null`: the round never reached settlement. */
  readonly firstSight: RoundFirstSight | null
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
  // A live replay is pinned before it opens: its target may well serve copies, and the round may use none.
  const isPinnedLive =
    core.forkUniverse.kind === 'bound' && state.fork.universe.plan.kind === 'shared_recon_readonly'
  const dial = await proveAutoForkDialOf(core, state, new URL(core.targetOrigin).origin)
  if (!isErr(dial) && dial.value !== null) return null
  const why = isErr(dial)
    ? copyDialError(dial.error).message
    : isPinnedLive
      ? 'this round must stay on the original target, the only one that serves all it uses'
      : 'the target serves no fork'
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

/** What every attempt of one proof round shares. */
interface RoundRun {
  readonly runner: ProveRoundRunner
  readonly round: 1 | 2
  readonly input: ProofScriptInput
  readonly usedPlaintexts: Set<string>
  readonly timeoutMs: number
  readonly cancel: AbortSignal | null
}

/** What a round's script phase and settlement come to, before its cleanups. */
interface JudgedRound extends ClosedRound, Pick<ProveRoundOut, 'forkIsolation' | 'firstSight'> {
  /** What its settlement asks for over other traffic in its windows. */
  readonly quiet: QuietLeaseAsk
}

/** A round that ended before the host settled it. */
const unsettled = (result: RoundExecutionResult): JudgedRound => ({
  ...{ result, hostGap: null, quiet: NO_REPLAY, forkIsolation: null, firstSight: null },
})

/** One isolated proof round: sandbox, script phase, host settlement, cleanups, quiesce release. */
async function runIsolatedRound(
  run: RoundRun,
  plan: RoundPlan,
  opening: RoundOpening,
  earlier: readonly EarlierRound[],
): Promise<ProveRoundAttempt> {
  const { runner, round, input, usedPlaintexts, timeoutMs, cancel } = run
  const { core } = runner
  const notes = new Map<string, ProveScriptNote>()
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
  const { state, vmContext, scope } = sandbox
  applyRoundPlan(plan, state.fork)
  state.preProbeObserve = opening.observe
  state.bracketPeer = opening.bracketPeer
  state.asyncFsControlHoldMs = opening.asyncFsControlHoldMs
  state.earlierRounds = earlier
  state.vaultAtomReads = runner.vaultAtomReads
  // Restore custody re-probes run after the script's `afterEach` restores, before the sandbox's own jar releases.
  pinRestoreVerificationSlot(state)
  // SC-1: a quiesce-window round takes its target-origin lease on its first hop there, before it reaches the wire.
  armQuietWindowAtRoundOpen(core, state, input.oracle, plan.hold)
  // The settlement kernel records its evaluations (verdicts untouched), so a raced DB bracket is counted at round end.
  const settlementTap = openSettlementTap()
  const [end] = await Promise.allSettled([judgeRound(run, sandbox, settlementTap)])
  // The round ALWAYS closes, even when its judging threw (a bug of ours, thrown on below).
  // C100 M3: the verdict is fixed; a non-quiet-window round's cleanups never hold an exclusive origin lock.
  settleRoundIsolation(core, state.session)
  countDegradedSensors(core, state)
  // Cleanups run under their own async-context signal.
  await runDeferredCleanups(state.deferred, timeoutMs, core.onCounter, {
    realm: vmContext,
    clock: state.clock,
  })
  const cleanupWarnings = [...sandbox.cleanupWarnings]
  // Nothing should still be on the wire when the round's quiesce leases release; a write that outlived the drain
  // grace is retired as an uncertain epoch by the release (`retireUncertainEpoch`).
  await closeAndDrainScope(core.runtime, scope, timeoutMs, core.onCounter)
  await releaseRoundFork(state, core)
  if (releaseQuietWindow(core, state.session))
    countShortCircuit(core, round, 'lazy_quiesce_unacquired')
  releaseRoundQuiesce(core, state.session)
  // DBOP M2: a DB-bracket settlement the kernel rejected on a seq-span race.
  if (dbRowQuiesceRacesOf(settlementTap).length > 0)
    core.onCounter?.('coding_prove.db_row_read.quiesce_race_settled')
  core.wire.endSession(state.session)
  if (end.status === 'rejected') throw end.reason
  const { result, hostGap, quiet, forkIsolation, firstSight } = end.value
  const transcript = state.choreography.transcript.recorded(state)
  const need = forkNeedOf(state)
  const out: ProveRoundOut = {
    ...{ transcript, cleanupWarnings, forkIsolation, firstSight },
    next: result.confirmed ? NO_REPLAY : nextReplayOf(plan.step, state.fork, need, quiet),
    replayBoot: replayBootOf(need),
    served: state.fork.served,
    copiesOnly: ranOnCopiesOnly(state.fork),
    attempts: [...earlier, earlierRoundOf(state)],
    probeAdjudication: state.probeAdjudication,
    preProbeObserve: state.preProbeObserve,
    bracketPeer: state.bracketPeer,
    asyncFsControlHoldMs: state.asyncFsControlHoldMs,
    lines: state.console.snapshot(),
    mintKinds: [...new Set([...state.mints.values()].map(m => m.kind))],
    victimHandles: [...state.mints].flatMap(([handle, m]) =>
      m.kind === 'victimCanary' ? [handle] : [],
    ),
    browserRoleTags: state.browserAttestations.map(r => r.roleTag),
    boundParams: [...state.bindings.params.keys()],
    scrub: t =>
      maskForgedSessionSecrets(scrubMintedSecretsFromBody(t, state), state.forgedSessions),
  }
  return { result, hostGap, notes, exchanges: transcript, out }
}

/** The script phase of an open round, then its host settlement. */
async function judgeRound(
  { runner, round, input, usedPlaintexts, timeoutMs, cancel }: RoundRun,
  sandbox: ReturnType<typeof openRoundSandbox>,
  settlementTap: ReturnType<typeof openSettlementTap>,
): Promise<JudgedRound> {
  const { core } = runner
  const { state, roundAbort, vmContext, scope } = sandbox
  const { sibling } = state.fork
  const unforked = await heldForkRefusal(core, state, input)
  const phase: ScriptPhaseOutcome =
    unforked !== null
      ? { kind: 'refused', result: unforked }
      : await runner.scriptPhase(core, round, input, state, vmContext, scope, {
          roundAbort,
          timeoutMs,
          cancel,
          clearTimers: sandbox.timers.clearAll,
        })
  const due = settlementDueOf(state, input, phase)
  // The script phase halted the script (`roundAbort`): any straggling continuation now parks, while host
  // settlement (anonymous controls, settlement replays) runs under its own phase signal.
  if (due.kind === 'unsettled') {
    // Whatever a harmless pass rendered before its script failed is no clean twin.
    if (sibling.kind === 'harmless_sibling' && sibling.outcome.kind === 'captured')
      sibling.outcome = { kind: 'failed', reason: 'sibling_script_failed' }
    return unsettled(due.result)
  }
  // A harmless pass stored no payload: there is nothing to judge, and its fork is already gone.
  if (sibling.kind === 'harmless_sibling') {
    const path = inferPathTemplate(input, state)
    return unsettled(rejectedSettlement(path, 'browser_exec_clean_twin_missing', ''))
  }
  // The script is halted: every hop the round sends from here is the host's own.
  state.scriptPhase = { kind: 'ended', lastTick: state.hostClock.tick }
  // Settle BEFORE `afterEach` cleanups so a deferred DELETE cannot launder publicness into a 404.
  // A settlement send's transport failure rejects the round (fail closed) instead of crashing the prove call.
  // A chain the round's wire shows is then settled as a kernel composite judged under the caller's oracle class
  // (settles the round only as that class; never un-confirms the single-hop result).
  // C93 M1: bounded by `min(timeoutMs, barrierHoldRemainingMs)` and linked to the run's cancellation.
  const holds = roundSettlementHoldsOf(core, state.session)
  const { runtime, onCounter } = core
  const clock = armSettlementClock({ runtime, timeoutMs, holds, cancel, onCounter })
  // Noted before the chain settles, so a chain transport failure keeps the closed round's facts.
  let hostGap: ClosedRound['hostGap'] = null
  let forkIsolation: AttestedForkIsolation | null = null
  const close = async (judged: RoundExecutionResult): Promise<RoundExecutionResult> => {
    const result =
      due.kind === 'stored_execution'
        ? recoveredVerdictOf(due.fault, judged, settlementTap.causal)
        : judged
    if (due.kind === 'stored_execution' && result === due.fault) return result
    const closed = closeSettledRound(core, state, due.input, result)
    hostGap = closed.hostGap
    // A faulted script is judged on its stored execution alone, never on a chain it may not have finished.
    if (due.kind === 'stored_execution') return closed.result
    await recordChainNavigations(state, sandbox.browserCustody, name => core.onCounter?.(name))
    return settleRoundChain(core, state, closed.result, input.oracle)
  }
  const settled = await runHostSettlementPhase(clock, () =>
    tapSettlement(settlementTap, async () => {
      // A forked round settles on the fork its probe ran in (disposed with the round, below).
      enterSettlementFork(state)
      const result = await withSettlementPacing(() =>
        runner.settle(core, state, due.input, usedPlaintexts),
      )
      await withSettlementPacing(() => sendDecoyHandleRead(core, state, result))
      forkIsolation = countForkIsolation(state, core.onCounter)
      await countHostSensors(core, state)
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
  // Nothing judged the stored execution: the script's own failure stays the round's.
  if (due.kind === 'stored_execution') {
    const isJudged = settled !== due.fault && settled.errorClass === undefined
    core.onCounter?.(
      `coding_prove.script_fault.stored_execution.${isJudged ? 'judged' : 'unjudged'}`,
    )
    if (!isJudged) return unsettled(due.fault)
  }
  const quiet = quietLeaseAskOf(
    quietWindowHoldOf(input.oracle),
    burstContaminatedBy(state, settled),
    state.choreography.windowRace,
  )
  // Every settled round (confirmed or rejected) records what the host's firstSight inference bound.
  const firstSight = roundFirstSightSummaryOf(core, state)
  const { inferred, precedence } = firstSight
  core.onCounter?.(`coding_prove.first_sight.${inferred.status}.${precedence}`)
  const result = withFirstSightSummary(settled, firstSight)
  return { result, hostGap, quiet, forkIsolation, firstSight }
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
  const run: RoundRun = { runner, round: turn.round, input, usedPlaintexts, timeoutMs, cancel }
  const opening = turn.round === 1 ? FIRST_OPENING : openingAfter(turn.priorRound1)
  let settled = await quietWindowAttempt(
    run,
    opening,
    turn.round === 1 ? [] : turn.priorRound1.out.attempts,
  )
  const replay = (of: ProveRoundAttempt, change: Partial<RoundOpening>) =>
    quietWindowAttempt(run, { ...openingAfter(of), ...change }, of.out.attempts)
  if (!cancel?.aborted && replaysWithoutObserve(runner.core, settled))
    settled = supersedeAttempt(settled, await replay(settled, { observe: 'ablated' }))
  if (
    !cancel?.aborted &&
    replaysWithFsControlHold(runner.core, settled, opening.asyncFsControlHoldMs)
  )
    settled = supersedeAttempt(settled, await replay(settled, {}))
  if (!cancel?.aborted && replaysWithBracketPeer(runner.core, settled))
    settled = confirmedOr(settled, await replay(settled, { bracketPeer: 'required' }))
  if (turn.round === 1) return settled
  const { priorRound1 } = turn
  const attempt = await retryRound2OnTimeout(run, priorRound1, settled)
  return pairWithRound1(runner.core, input, priorRound1, attempt)
}

/**
 * One round attempt plus the replays it and they ask for ({@link NextReplay}, in the order of `prove-round-replay.ts`),
 * unpaired: the caller pairs Round 2 with Round 1. A replay's verdict replaces the attempt's it replayed, but for a
 * harmless-sibling replay, whose two passes count only when the second confirms.
 */
async function quietWindowAttempt(
  run: RoundRun,
  opening: RoundOpening,
  earlier: readonly EarlierRound[],
): Promise<ProveRoundAttempt> {
  const { input, cancel } = run
  const { core } = run.runner
  const count = (replay: string) => core.onCounter?.(`coding_prove.${replay}`)
  const attempt = (plan: RoundPlan, before: readonly EarlierRound[]) =>
    withRateLimitRoundOracle(input.oracle, () => runIsolatedRound(run, plan, opening, before))
  /** Serves what `standing`, which ran on `plan`, asks for `next`. */
  const serve = async (
    standing: ProveRoundAttempt,
    plan: RoundPlan,
    next: NextReplay,
  ): Promise<ProveRoundAttempt> => {
    if (cancel?.aborted) return standing
    const replay = async (change: Partial<RoundPlan> & Pick<RoundPlan, 'step'>) => {
      const changed = { ...plan, ...change }
      const ran = supersedeAttempt(standing, await attempt(changed, standing.out.attempts))
      return serve(ran, changed, ran.out.next)
    }
    const boot = standing.out.replayBoot
    switch (next.kind) {
      case 'nothing':
        return standing
      case 'independent_boot':
        count('fork.independent_boot_replay')
        return replay({ step: next.kind, hops: 'auto_fork', boot })
      case 'live_target':
        count('fork.prove_auto_canonical_replay')
        return replay({ step: next.kind, hops: 'canonical', boot })
      case 'race_twins': {
        count('fork.race_twin_replay')
        const live = next.secondOrigin === 'live'
        if (live) count('fork.race_twin_replay.second_origin_live')
        return replay({
          step: next.kind,
          hops: live ? 'race_twins_second_origin' : 'race_twins',
          boot,
        })
      }
      case 'harmless_sibling': {
        const forked: RoundPlan = { ...plan, step: next.kind, hops: 'auto_fork', boot }
        let before = standing.out.attempts
        const replayed = await replayWithHarmlessSibling(
          core,
          standing,
          async sibling => {
            const pass = await attempt({ ...forked, sibling }, before)
            before = pass.out.attempts
            return pass
          },
          cancel,
        )
        const kept = replayed === null ? standing : confirmedOr(standing, replayed)
        return kept.result.confirmed ? kept : serve(kept, forked, next.otherwise)
      }
      case 'quiet_lease':
        count(
          next.disturbed === 'burst'
            ? 'quiesce.exclusive_burst_replay'
            : 'quiesce.window_race_replay',
        )
        return replay({ step: next.kind, hold: next.hold })
      default:
        return assertNever(next, 'NextReplay')
    }
  }
  const plan: RoundPlan = {
    ...{ step: 'first', hops: 'auto_fork', hold: 'by_claim', sibling: { kind: 'none' } },
    // A held round checks its fork out before its script mints the sentinel, which no template clone can carry.
    boot: opening.asyncFsControlHoldMs > 0 ? 'independent_only' : 'by_need',
  }
  const first = await attempt(plan, earlier)
  return serve(first, plan, first.out.next)
}

/**
 * The superseding attempt's verdict is the round's; the discarded attempt's cleanup failures are never swallowed.
 */
const supersedeAttempt = (
  discarded: ProveRoundAttempt,
  next: ProveRoundAttempt,
): ProveRoundAttempt => ({
  ...next,
  out: {
    ...next.out,
    cleanupWarnings: [...discarded.out.cleanupWarnings, ...next.out.cleanupWarnings],
  },
})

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
  run: RoundRun,
  r1: ProveRoundAttempt,
  settled: ProveRoundAttempt,
): Promise<ProveRoundAttempt> {
  const { input, cancel } = run
  const { core } = run.runner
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
      { ...run, timeoutMs: budget.timeoutMs },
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
