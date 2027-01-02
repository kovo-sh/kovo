/**
 * Prove-host `timing_dose` trial collection (`layer: verify`, the oracle's one sending step): the script sends ONE
 * request carrying a host-minted `kovo.mint('timingDose', { unitSeconds })` dose handle (dose 0); the host replays that
 * request verbatim over the mint's randomized interleaved dose schedule, swapping in a fresh dose literal per trial and
 * timing every trial itself. The mechanism is the mint's catalog mode, never a default. The baseline carrier is the
 * dose arg's value in a host-recorded benign request (same method + path, no mint handle). The script's return value
 * and any script-measured timing are never consulted. The collected trials settle in the pure custody builder
 * (`projector/builders/timing-dose.ts`).
 * ABN-H1: the schedule must fit the settlement phase's deadline ceiling (`prove-timing-dose-budget.ts`) before any
 * trial is sent (an over-ceiling quantized schedule is rescaled to the largest fitting unit, same send order); each
 * trial races its own host deadline, and the first censored trial ends the schedule (the kernel rejects it as censored).
 */
import { timingDoseBaselineCarrier, type TimedDoseTrial } from '../inline/timing-dose-carriers.ts'
import type { TimingDoseSettlementRejectCode } from '../leads/reject-codes/timing-dose.ts'
import { mintTimingDoseHandle, nonAuthzMintLedgerOf } from './prove-host-mints.ts'
import { timingDoseRescaledSchedule, timingDoseSchedulePlan } from './prove-timing-dose-budget.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** Re-send `src` verbatim with each `[from, to]` handle swapped (the settlement's own replay primitive). */
type ProveReplayExchange = (
  src: RecordedRoundExchange,
  swaps: readonly (readonly [string, string])[],
) => Promise<RecordedRoundExchange>

/** One host-timed trial, its host-recorded replay in `req` (`null`: censored at its deadline, no exchange). */
export type CollectedDoseTrial = Omit<TimedDoseTrial, 'req'> & {
  readonly req: RecordedRoundExchange | null
}

/** What the host collected for a `timing_dose` round: a gap that sent nothing, or the timed trials of one carrier. */
export type TimingDoseCollection =
  | {
      readonly kind: 'gap'
      readonly reasonCode: Exclude<
        TimingDoseSettlementRejectCode,
        'timing_dose_schedule_over_budget'
      >
    }
  | {
      readonly kind: 'over_budget'
      readonly why: string
      readonly carrier: RecordedRoundExchange
    }
  | {
      readonly kind: 'timed'
      readonly mechanism: string
      readonly carrier: RecordedRoundExchange
      readonly baselineCarrier: string
      /** The schedule the host ran (seconds, send order), and the rescale it names when it is not the minted one. */
      readonly schedule: readonly number[]
      readonly rescaleNote: string
      readonly trials: readonly CollectedDoseTrial[]
    }

/** The script's raw dose request (mint handles in place, before host substitution). */
function rawDoseRequest(ex: RecordedRoundExchange) {
  const url = new URL(ex.rawRequestUrl, ex.origin)
  return {
    method: ex.method,
    pathAndQuery: `${url.pathname}${url.search}`,
    requestHeaders: ex.rawRequestHeaders,
    requestBody: ex.rawRequestBody,
  }
}

/** One host-timed trial: its replay settled inside its deadline, or was censored at it (no exchange). */
type TimedReplay =
  | { readonly kind: 'settled'; readonly ex: RecordedRoundExchange }
  | { readonly kind: 'censored' }

/** Race one trial's replay against its host deadline. */
async function withinTrialDeadline(
  send: Promise<RecordedRoundExchange>,
  deadlineMs: number,
): Promise<TimedReplay> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const censored = new Promise<TimedReplay>(resolve => {
    timer = setTimeout(() => resolve({ kind: 'censored' }), deadlineMs)
  })
  try {
    return await Promise.race([send.then(ex => ({ kind: 'settled' as const, ex })), censored])
  } finally {
    clearTimeout(timer)
  }
}

/** Rescale telemetry: the minted unit did not fit the settlement budget and the host ran the largest fitting `u*`. */
const UNIT_RESCALED_COUNTER = 'coding_prove.timing_dose.unit_rescaled'

/** The schedule the host actually runs: the minted one, or its rescale to fit the deadline ceiling (or the refusal). */
type RunSchedule =
  | {
      readonly kind: 'run'
      readonly schedule: readonly number[]
      readonly trialDeadlinesMs: readonly number[]
      readonly note: string
    }
  | { readonly kind: 'refused'; readonly why: string }

function runSchedule(
  mechanism: string,
  minted: readonly number[],
  budgetMs: number,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): RunSchedule {
  const plan = timingDoseSchedulePlan(minted, budgetMs)
  if (plan.kind === 'within_ceiling')
    return { kind: 'run', schedule: minted, trialDeadlinesMs: plan.trialDeadlinesMs, note: '' }
  const rescale = timingDoseRescaledSchedule(minted, budgetMs)
  if (rescale.kind === 'rescaled') {
    onCounter?.(UNIT_RESCALED_COUNTER)
    const { schedule, trialDeadlinesMs } = rescale
    const note =
      ` The host rescaled unitSeconds ${rescale.fromUnitSeconds} -> ${rescale.unitSeconds} to fit the ` +
      `settlement budget's ${Math.round(plan.ceilingMs)} ms deadline ceiling.`
    return { kind: 'run', schedule, trialDeadlinesMs, note }
  }
  const over =
    `The dose schedule needs ${Math.round(plan.scheduleDoseMs)} ms of dosed time but the settlement budget's ` +
    `deadline ceiling is ${Math.round(plan.ceilingMs)} ms`
  const why =
    ` and the largest fitting unit ${rescale.unitSeconds} s is under the ${mechanism} floor of ` +
    `${rescale.floorSeconds} s: retry with more settlement budget.`
  return { kind: 'refused', why: `${over}${why}` }
}

/**
 * Collect a `timing_dose` round's host-timed interleaved dose trials, sent through `replay`. `budgetMs` is the settlement
 * phase's remaining budget (`settlementPhaseRemainingMs`).
 */
export async function collectTimingDoseTrials(
  state: RoundState,
  replay: ProveReplayExchange,
  budgetMs: number,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): Promise<TimingDoseCollection> {
  const mint = nonAuthzMintLedgerOf(state).timingDoses.at(-1)
  if (!mint) return { kind: 'gap', reasonCode: 'missing_timing_dose_mint' }
  const carrier = state.exchanges.find(e => e.usedHandles.includes(mint.handle))
  if (!carrier) return { kind: 'gap', reasonCode: 'missing_timing_dose_carrier' }
  const baselines = state.exchanges.filter(
    e => e.usedHandles.length === 0 && e.method === carrier.method && e.path === carrier.path,
  )
  const baselineCarrier = timingDoseBaselineCarrier(rawDoseRequest(carrier), mint.handle, baselines)
  if (baselineCarrier === null) return { kind: 'gap', reasonCode: 'missing_timing_dose_baseline' }
  const { mechanism } = mint
  const run = runSchedule(mechanism, mint.schedule, budgetMs, onCounter)
  if (run.kind === 'refused') return { kind: 'over_budget', why: run.why, carrier }
  const { schedule, note: rescaleNote } = run

  // Sequential host-timed trials: each replay is awaited (or censored at its deadline) before the next is sent.
  const trials: CollectedDoseTrial[] = []
  for (const [i, doseSeconds] of schedule.entries()) {
    const trialDeadlineMs = run.trialDeadlinesMs[i]!
    const dose = mintTimingDoseHandle(state, mint.mechanism, doseSeconds)
    const startedAt = performance.now()
    const send = replay(carrier, [[mint.handle, dose]])
    const timed = await withinTrialDeadline(send, trialDeadlineMs)
    const latencyMs = performance.now() - startedAt
    if (timed.kind === 'censored') {
      // The censored straggler is already recorded (`completed: false`); the phase end aborts it, and its late
      // outcome is never a sample. Its observation closes at the next host seq, after every earlier trial.
      send.catch(() => undefined)
      const at = { seq: ++state.seq, doseSeconds, latencyMs: trialDeadlineMs, trialDeadlineMs }
      trials.push({ ...at, completed: false, status: 0, req: null })
      break
    }
    const { ex } = timed
    const at = { seq: ex.seq, doseSeconds, latencyMs, trialDeadlineMs }
    trials.push({ ...at, completed: true, status: ex.status, req: ex })
    // A trial at its deadline is censored: the kernel rejects it, so no further trial is spent.
    if (!(latencyMs < trialDeadlineMs)) break
  }
  return { kind: 'timed', mechanism, carrier, baselineCarrier, schedule, rescaleNote, trials }
}
