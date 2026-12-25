/**
 * The proof-round runner of the coding prove host (`layer: verify`): one isolated round (sandbox open, script phase,
 * host settlement, auto refused-then-done scan, cleanups, quiesce release) and its quiet-window replay. Split out of
 * `prove-host.ts`, which owns preflight, the two-round verdict and explore mode.
 *
 * C96 M3 fail-fast short-circuits (Round-1 rejections only; a confirmation still needs both rounds to confirm on
 * their own quiesced wire through the untouched kernel):
 *   - SC-1 `lazy_quiesce_unacquired`: a quiet-window round arms its target-origin lease at round open and takes it on
 *     its first target-origin hop (`armQuietWindowAtRoundOpen`), so a script that fails before any traffic never
 *     holds `OriginQuiesceBarrier`.
 *   - SC-2 `crash_refused_then_done_skipped`: a round whose script crashed, timed out or was cancelled (or whose quiet window
 *     was refused) is never scanned for auto refused-then-done.
 *   - SC-4 `dry_quiesce_ineligible`: a quiet-window race round is replayed over real HTTP only when the pure kernel,
 *     re-judging the round's own race-rejected input on a synthetic clean window, could confirm it
 *     (`dryQuiesceEligibilityOf`, a boolean gate whose kernel results are discarded).
 */
import type { Context } from 'node:vm'
import type {
  AutoRefusedThenDoneRow,
  ProofCleanupWarning,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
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
import type { ProveHostCore } from './prove-host-core.ts'
import { releaseRoundQuiesce, roundSettlementHoldsOf } from './prove-round-origin-lease.ts'
import {
  inferPathTemplate,
  scrubMintedSecretsFromBody,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import type { settleRound } from './prove-host-settlement.ts'
import { settleChainReceipt } from './prove-chain-settlement.ts'
import { openRoundSandbox } from './prove-host-sandbox.ts'
import { pinRestoreVerificationSlot } from './prove-origin-state-epoch.ts'
import {
  armQuietWindowAtRoundOpen,
  dryQuiesceEligibilityOf,
  releaseQuietWindow,
  takeQuietWindowRace,
} from './prove-quiet-window.ts'
import {
  dbRowQuiesceRacesOf,
  openSettlementTap,
  tapSettlement,
} from './prove-settlement-tenancy-tap.ts'
import { autoRefusedThenDoneOfRound } from './prove-auto-refused-then-done.ts'
import { drainPageCreateLanding } from './prove-page-create-span.ts'
import { pinCanonicalRound } from './prove-auto-fork.ts'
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
import { roundSettlementIntentOf } from './prove-arm-plan.ts'
import {
  ROUND2_TIMEOUT_AFTER_ROUND1_NOTE,
  round2RetryBudgetOf,
  round2TimeoutNoteDetailOf,
  round2TransientTimeoutOf,
} from './prove-round2-timeout-retry.ts'
import { replaysWithoutObserve } from './prove-read-observe.ts'

/** The run-scoped host state a proof round reads (owned by `CodingProveHost`). */
export interface ProveRoundRunner {
  readonly core: ProveHostCore
  /** The next run-unique round session sequence number (shared with explore rounds). */
  readonly nextSessionSeq: () => number
  /** Run-scoped: auto refused-then-done candidates whose kernel confirmation was already filed. */
  readonly autoRefusedThenDoneFiled: Set<string>
  /** The round's script phase (`prove-host.ts`): a rejecting result on script failure, else `null`. */
  readonly scriptPhase: ProveRoundScriptPhase
  /** The host's round settlement through the untouched kernel (`prove-host.ts` wires `settleRound`). */
  readonly settle: typeof settleRound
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
  },
) => Promise<RoundExecutionResult | null>

/** C96 M3 fail-fast short-circuit of a round (`coding_prove.round<N>.short_circuit.<kind>`). */
type RoundShortCircuit =
  | 'lazy_quiesce_unacquired'
  | 'crash_refused_then_done_skipped'
  | 'dry_quiesce_ineligible'

const countShortCircuit = (core: ProveHostCore, round: 1 | 2, kind: RoundShortCircuit): void =>
  core.onCounter?.(`coding_prove.round${round}.short_circuit.${kind}`)

/**
 * A round's quiet-window race state: `none` (no race), else the SC-4 dry-check eligibility of its replay
 * ({@link dryQuiesceEligibilityOf}).
 */
type QuietWindowRaceOut = 'none' | 'eligible' | 'ineligible' | 'unprobed'

/**
 * A proof round's out-facts for rejection diagnostics (console snapshot, mint kinds, exact-value mint scrub) and
 * whether its quiesce window settled the quiet-window race (`takeQuietWindowRace`).
 */
export interface ProveRoundOut {
  lines: readonly string[]
  mintKinds: readonly string[]
  browserRoleTags: readonly (string | null)[]
  /** Settlement-param names the round's script bound in-script (`kovo.bind({ params })`). */
  boundParams: readonly string[]
  scrub: (text: string) => string
  quietWindowRace: QuietWindowRaceOut
  /** The round's auto refused-then-done kernel filings (`prove-auto-refused-then-done.ts`). */
  autoRefusedThenDone: readonly AutoRefusedThenDoneRow[]
  /** The round's `afterEach` cleanup failures (snapshot taken once its cleanup phase ended). */
  cleanupWarnings: readonly ProofCleanupWarning[]
  /** A plane only the live target serves was refused because the host auto-forked the round (`prove-auto-fork.ts`). */
  canonicalDemanded: boolean
  /** The settled round's firstSight summary (`prove-auto-infer.ts`); `null`: the round never reached settlement. */
  firstSight: RoundFirstSight | null
}

/** One proof round attempt: its result, host notes, recorded exchanges and out-facts. */
export interface ProveRoundAttempt {
  readonly result: RoundExecutionResult
  readonly notes: Map<string, ProveScriptNote>
  readonly exchanges: RecordedRoundExchange[]
  readonly out: ProveRoundOut
}

const pendingRoundOut = (): ProveRoundOut => ({
  lines: [],
  mintKinds: [],
  browserRoleTags: [],
  boundParams: [],
  quietWindowRace: 'none',
  autoRefusedThenDone: [],
  cleanupWarnings: [],
  canonicalDemanded: false,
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
  console: out.lines,
  mintKinds: out.mintKinds,
  browserRoleTags: out.browserRoleTags,
  boundParams: out.boundParams,
  scrub: out.scrub,
})

/** Where a proof round's HTTP hops run: its own fork wherever one can be checked out, or pinned to the live target. */
type RoundUniversePlan = 'auto_fork' | 'canonical'

/** One isolated proof round: sandbox, script phase, host settlement, refused-then-done scan, cleanups, quiesce release. */
async function runIsolatedRound(
  runner: ProveRoundRunner,
  round: 1 | 2,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  timeoutMs: number,
  notes: Map<string, ProveScriptNote>,
  exchanges: RecordedRoundExchange[],
  roundOut: ProveRoundOut,
  cancel: AbortSignal | null,
  universe: RoundUniversePlan,
): Promise<RoundExecutionResult> {
  const { core } = runner
  const sandbox = openRoundSandbox(
    core,
    runner.nextSessionSeq(),
    round,
    input,
    usedPlaintexts,
    notes,
    exchanges,
    PROOF_ROUND_IO,
    cancel,
  )
  const { state, roundAbort, vmContext, scope } = sandbox
  if (universe === 'canonical') pinCanonicalRound(state.fork)
  // Restore custody re-probes run after the script's `afterEach` restores, before the sandbox's own jar releases.
  pinRestoreVerificationSlot(state)
  roundOut.scrub = t => scrubMintedSecretsFromBody(t, state)
  // SC-1: a quiesce-window round takes its target-origin lease on its first hop there, before it reaches the wire.
  armQuietWindowAtRoundOpen(core, state, input.oracle)
  // SC-4: the settlement kernel records its tenancy / causal evaluations (verdicts untouched) for the race dry check.
  const settlementTap = openSettlementTap()
  let scriptRan = false
  try {
    const scriptFailure = await runner.scriptPhase(core, round, input, state, vmContext, scope, {
      roundAbort,
      timeoutMs,
      cancel,
    })
    // The script phase halted the script (`roundAbort`): any straggling continuation now parks, while host
    // settlement (anonymous controls, settlement replays) runs under its own phase signal.
    if (scriptFailure) return scriptFailure
    scriptRan = true
    // Settle BEFORE `afterEach` cleanups so a deferred DELETE cannot launder publicness into a 404.
    // A settlement send's transport failure rejects the round (fail closed) instead of crashing the prove call.
    // A declared `kovo.chain()` is then settled as a kernel composite judged under the caller's oracle class
    // (settles the round only as that class; never un-confirms the single-hop result).
    // C93 M1: bounded by `min(timeoutMs, barrierHoldRemainingMs)` and linked to the run's cancellation.
    const holds = roundSettlementHoldsOf(core, state.session)
    const { runtime, onCounter } = core
    const clock = armSettlementClock({ runtime, timeoutMs, holds, cancel, onCounter })
    const settled = await runHostSettlementPhase(clock, () =>
      tapSettlement(settlementTap, async () => {
        // A live page create still landing its DB reads settles only after they sealed (or voided) its span.
        await drainPageCreateLanding(state)
        // A forked round settles on the fork its probe ran in (disposed with the round, below).
        enterSettlementFork(state)
        const result = await runner.settle(core, state, input, usedPlaintexts)
        return settleChainReceipt(core, state, result, input.oracle)
      }),
    ).catch((err: unknown) =>
      settlementTransportRejection(err, inferPathTemplate(input, state.exchanges), core.onCounter),
    )
    // Every settled round (confirmed or rejected) records what the host's firstSight inference bound.
    roundOut.firstSight = roundFirstSightSummaryOf(core, state)
    const { inferred, precedence } = roundOut.firstSight
    core.onCounter?.(`coding_prove.first_sight.${inferred.status}.${precedence}`)
    return withFirstSightSummary(settled, roundOut.firstSight)
  } finally {
    // SC-2: auto refused-then-done (never throws, sends nothing) scans only a script that ran to completion on a live
    // run; a crashed / timed-out / cancelled script's partial transcript is never scanned.
    if (scriptRan && !cancel?.aborted)
      roundOut.autoRefusedThenDone = autoRefusedThenDoneOfRound(
        core,
        state,
        runner.autoRefusedThenDoneFiled,
      )
    else countShortCircuit(core, round, 'crash_refused_then_done_skipped')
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
    if (releaseQuietWindow(core, state.session))
      countShortCircuit(core, round, 'lazy_quiesce_unacquired')
    releaseRoundQuiesce(core, state.session)
    roundOut.quietWindowRace = takeQuietWindowRace(core, state.session)
      ? dryQuiesceEligibilityOf(core.kernel, settlementTap)
      : 'none'
    // DBOP M2: a DB-bracket settlement the kernel rejected on a seq-span race (the replay's observable input).
    if (dbRowQuiesceRacesOf(settlementTap).length > 0)
      core.onCounter?.('coding_prove.db_row_read.quiesce_race_settled')
    core.wire.endSession(state.session)
    roundOut.lines = state.console.snapshot()
    roundOut.mintKinds = [...new Set([...state.mints.values()].map(m => m.kind))]
    roundOut.browserRoleTags = state.browserAttestations.map(r => r.roleTag)
    roundOut.boundParams = [...state.bindings.params.keys()]
  }
}

/**
 * One proof round; a round whose quiesce window settled `foreign_mutations_in_window` (a sibling worker's mutation
 * racing the lease boundary, never the script's own) is replayed ONCE in a freshly acquired quiet window, and that
 * replay's kernel verdict is the round's. An upstream-cancelled run never replays, nor does a round the SC-4 dry check
 * proves would still reject on a quiet wire (`dry_quiesce_ineligible`: the replay could not change the verdict).
 * A round rejected over its own non-read pre-probe `observe` is replayed once without it (`prove-read-observe.ts`).
 * A Round 2 after a confirmed Round 1 that ended on a transient timeout is retried once ({@link retryRound2OnTimeout}).
 */
export async function runRoundInQuietWindow(
  runner: ProveRoundRunner,
  round: 1 | 2,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  timeoutMs: number,
  cancel: AbortSignal | null,
): Promise<ProveRoundAttempt> {
  const run = () => quietWindowAttempt(runner, round, input, usedPlaintexts, timeoutMs, cancel)
  const first = await run()
  const settled =
    !cancel?.aborted && replaysWithoutObserve(runner.core, usedPlaintexts, first)
      ? supersedeAttempt(first, await run())
      : first
  const attempt =
    round === 2
      ? await retryRound2OnTimeout(runner, input, usedPlaintexts, cancel, settled)
      : settled
  return pairWithRound1(runner.core, round, input, usedPlaintexts, attempt)
}

/**
 * One round attempt plus its replays (unpaired: the caller pairs Round 2 with Round 1): one on the live target when the
 * auto-forked round needed a plane no fork serves (its writes went with the fork), and one quiet-window replay.
 */
async function quietWindowAttempt(
  runner: ProveRoundRunner,
  round: 1 | 2,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  timeoutMs: number,
  cancel: AbortSignal | null,
): Promise<ProveRoundAttempt> {
  const { core } = runner
  let universe: RoundUniversePlan = 'auto_fork'
  const attempt = async (): Promise<ProveRoundAttempt> => {
    const notes = new Map<string, ProveScriptNote>()
    const [exchanges, out] = [[] as RecordedRoundExchange[], pendingRoundOut()]
    const result = await runIsolatedRound(
      runner,
      round,
      input,
      usedPlaintexts,
      timeoutMs,
      notes,
      exchanges,
      out,
      cancel,
      universe,
    )
    return { result, notes, exchanges, out }
  }
  let first = await attempt()
  if (!first.result.confirmed && first.out.canonicalDemanded && !cancel?.aborted) {
    core.onCounter?.('coding_prove.fork.prove_auto_canonical_replay')
    universe = 'canonical'
    first = supersedeAttempt(first, await attempt())
  }
  const race = first.out.quietWindowRace
  if (first.result.confirmed || race === 'none' || cancel?.aborted) return first
  core.onCounter?.(`coding_prove.quiesce.dry_check.${race}`)
  if (race === 'ineligible') {
    countShortCircuit(core, round, 'dry_quiesce_ineligible')
    return first
  }
  core.onCounter?.('coding_prove.quiesce.quiet_window_replay')
  const replay = await attempt()
  const verdict = replay.result.confirmed ? 'confirmed' : 'rejected'
  core.onCounter?.(`coding_prove.quiesce.quiet_window_replay.${verdict}`)
  return supersedeAttempt(first, replay)
}

/**
 * The superseding attempt's verdict is the round's; the discarded attempt's kernel filings still reach the seam's
 * FindingSink (their keys are already filed) and its cleanup failures are never swallowed.
 */
function supersedeAttempt(
  discarded: ProveRoundAttempt,
  next: ProveRoundAttempt,
): ProveRoundAttempt {
  next.out.autoRefusedThenDone = [
    ...discarded.out.autoRefusedThenDone,
    ...next.out.autoRefusedThenDone,
  ]
  next.out.cleanupWarnings = [...discarded.out.cleanupWarnings, ...next.out.cleanupWarnings]
  return next
}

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
  settled: ProveRoundAttempt,
): Promise<ProveRoundAttempt> {
  const { core } = runner
  const r1 = confirmedRound1.get(usedPlaintexts)
  const timeout = round2TransientTimeoutOf(settled.result)
  if (!r1?.result.confirmed || timeout === null || cancel?.aborted) return settled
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
    await quietWindowAttempt(runner, 2, input, usedPlaintexts, budget.timeoutMs, cancel),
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
 * A confirmed Round 1 awaiting its Round 2, keyed by the proof call's own `usedPlaintexts` ledger (one fresh set per
 * two-round proof, shared by both rounds). Taken (deleted) by Round 2; a proof that never reaches Round 2 drops its
 * entry with the ledger (weak key), so nothing outlives the proof call.
 */
const confirmedRound1 = new WeakMap<Set<string>, ProveRoundAttempt>()

/**
 * Round 1 -> Round 2 pairing: Round 2 must reproduce the firstSight binding a confirmed Round 1 settled on, and any
 * divergence (verdict flip, binding mismatch, status or hop) names the exact first divergent hop as `round_diff`.
 */
function pairWithRound1(
  core: ProveHostCore,
  round: 1 | 2,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  attempt: ProveRoundAttempt,
): ProveRoundAttempt {
  if (round === 1) {
    if (attempt.result.confirmed) confirmedRound1.set(usedPlaintexts, attempt)
    else confirmedRound1.delete(usedPlaintexts)
    return attempt
  }
  const r1 = confirmedRound1.get(usedPlaintexts)
  confirmedRound1.delete(usedPlaintexts)
  const [s1, s2] = [r1?.out.firstSight, attempt.out.firstSight]
  if (!r1 || !s1 || !s2) return attempt
  const check = checkRoundPair(
    { confirmed: r1.result.confirmed, exchanges: r1.exchanges, firstSight: s1 },
    { confirmed: attempt.result.confirmed, exchanges: attempt.exchanges, firstSight: s2 },
    preRoundIsolationOf(input, roundSettlementIntentOf(round, input)),
  )
  if (check.diff !== null) core.onCounter?.(`coding_prove.round_diff.${check.diff.divergenceKind}`)
  return { ...attempt, result: withRoundPairCheck(attempt.result, check) }
}
