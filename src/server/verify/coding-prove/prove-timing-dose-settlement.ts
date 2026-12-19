/**
 * Prove-host `timing_dose` settlement (`layer: verify`): the script sends ONE request carrying a host-minted
 * `kovo.mint('timingDose', { unitSeconds })` dose handle (dose 0); the host replays that request verbatim over the
 * mint's randomized interleaved dose schedule, swapping in a fresh dose literal per trial and timing every trial
 * itself, then relays the untouched kernel `evaluateTimingDose` verdict. The mechanism is the mint's catalog mode,
 * never a default; each trial's dose wire provenance is the decoded request arg that varied across the replays.
 * The baseline carrier is that arg's value in a host-recorded benign request (same method + path, no mint handle).
 * The script's return value and any script-measured timing are never consulted.
 * ABN-H1: the schedule must fit the settlement phase's deadline ceiling (`prove-timing-dose-budget.ts`) before any
 * trial is sent (an over-ceiling quantized schedule is rescaled to the largest fitting unit, same send order); each trial races its own host deadline, and the first censored trial ends the schedule (the kernel
 * rejects it as censored). A kernel reject names the observed zero-dose Mann-Whitney separability unit floor.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import {
  timingDoseBaselineCarrier,
  timingDoseTrials,
  type TimedDoseTrial,
} from '../inline/timing-dose-carriers.ts'
import type { SharedSettlementRejectCode } from '../leads/reject-codes/shared.ts'
import type { TimingDoseSettlementRejectCode } from '../leads/reject-codes/timing-dose.ts'
import { mintTimingDoseHandle, nonAuthzMintLedgerOf } from './prove-host-mints.ts'
import {
  timingDoseRescaledSchedule,
  timingDoseSchedulePlan,
  timingDoseUnitFloor,
} from './prove-timing-dose-budget.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { machineCode } from './prove-terminal-evidence.ts'

/** Re-send `src` verbatim with each `[from, to]` handle swapped (the settlement's own replay primitive). */
type ProveReplayExchange = (
  src: RecordedRoundExchange,
  swaps: readonly (readonly [string, string])[],
) => Promise<RecordedRoundExchange>

const TIMING_DOSE_HINT =
  "Mint kovo.mint('timingDose', { unitSeconds }) with mode = the delay mechanism and send the returned handle as " +
  'the delay argument of ONE request; the host replays it over its own interleaved dose schedule. Also send the same ' +
  'request without the handle, the delay argument set to its ordinary data value, which every dose must extend.'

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
  | { readonly kind: 'refused'; readonly hint: string }

function runSchedule(
  mechanism: string,
  minted: readonly number[],
  budgetMs: number,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): RunSchedule {
  const plan = timingDoseSchedulePlan(minted, budgetMs)
  if (plan.kind === 'within_ceiling')
    return { kind: 'run', schedule: minted, trialDeadlinesMs: plan.trialDeadlinesMs, note: '' }
  const rescale = timingDoseRescaledSchedule(mechanism, minted, budgetMs)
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
    rescale.kind === 'unquantized_mechanism'
      ? `: mint a smaller unitSeconds.`
      : ` and the largest fitting unit ${rescale.unitSeconds} s is under the ${mechanism} floor of ` +
        `${rescale.floorSeconds} s: retry with more settlement budget.`
  return { kind: 'refused', hint: `${over}${why} ${TIMING_DOSE_HINT}` }
}

/**
 * `timing_dose` -> host-timed interleaved dose trials -> `evaluateTimingDose`. `budgetMs` is the settlement phase's
 * remaining budget (`settlementPhaseRemainingMs`).
 */
export async function settleTimingDose(
  state: RoundState,
  input: ProofScriptInput,
  replay: ProveReplayExchange,
  budgetMs: number,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  // Closed union: a pre-kernel reject code not registered in `reject-codes/timing-dose.ts` is a compile error.
  const reject = (
    reasonCode: TimingDoseSettlementRejectCode,
    path = pathTemplate,
    hint = TIMING_DOSE_HINT,
  ): RoundExecutionResult => ({
    confirmed: false,
    pathTemplate: path,
    failedStage: 'timing_dose',
    reasonCode,
    hint,
  })
  const mint = nonAuthzMintLedgerOf(state).timingDoses.at(-1)
  if (!mint) return reject('missing_timing_dose_mint')
  const carrier = state.exchanges.find(e => e.usedHandles.includes(mint.handle))
  if (!carrier) return reject('missing_timing_dose_carrier')
  const resolvedPath = normalizePathTemplate(carrier.path)
  const baselines = state.exchanges.filter(
    e => e.usedHandles.length === 0 && e.method === carrier.method && e.path === carrier.path,
  )
  const baselineCarrier = timingDoseBaselineCarrier(rawDoseRequest(carrier), mint.handle, baselines)
  if (baselineCarrier === null) return reject('missing_timing_dose_baseline')
  const run = runSchedule(mint.mechanism, mint.schedule, budgetMs, onCounter)
  if (run.kind === 'refused')
    return reject('timing_dose_schedule_over_budget', pathTemplate, run.hint)
  const { schedule } = run

  // Sequential host-timed trials: each replay is awaited (or censored at its deadline) before the next is sent.
  type Trial = Omit<TimedDoseTrial, 'req'> & { readonly exchangeId: string | null }
  const trials: Trial[] = []
  const sent: (RecordedRoundExchange | null)[] = []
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
      trials.push({ ...at, completed: false, status: 0, exchangeId: null })
      sent.push(null)
      break
    }
    const { ex } = timed
    const at = { seq: ex.seq, doseSeconds, latencyMs, trialDeadlineMs }
    trials.push({ ...at, completed: true, status: ex.status, exchangeId: ex.exchangeId })
    sent.push(ex)
    // A trial at its deadline is censored: the kernel rejects it, so no further trial is spent.
    if (!(latencyMs < trialDeadlineMs)) break
  }

  // Host-sent wire bytes (dose literal substituted): the only arg varying across replays is the dose carrier.
  const out = dispatchNonAuthzCustody({
    family: 'timing_dose',
    input: {
      mechanism: mint.mechanism,
      baselineCarrier,
      trials: timingDoseTrials(
        trials.map(({ exchangeId: _, ...t }, i) => ({ ...t, req: sent[i]! })),
      ),
    },
  })
  if (!out.confirmed) {
    // The relay fallback is typed against the shared registry's closed union (registered, never `refuted`).
    const reasonCode = machineCode<SharedSettlementRejectCode>(
      'custody_oracle_rejected',
      out.reasonCode,
    )
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: reasonCode,
      reasonCode,
      hint: `${out.reason}${run.note}${unitFloorNote(mint.mechanism, schedule, trials)}`,
    }
  }
  return {
    confirmed: out.confirmed,
    pathTemplate: resolvedPath,
    reasonCode: machineCode('kernel_confirmed', out.reasonCode),
    receipt: {
      oracle: out.oracle,
      mode: mint.mechanism,
      vulnClass: mint.mechanism === 'shell_sleep' ? 'blind_time_cmdi' : 'blind_time_sqli',
      exchangeIds: [carrier.exchangeId, ...trials.flatMap(t => t.exchangeId ?? [])],
    },
  }
}

/** ` <floor coaching>` when the minted unit sits below the observed zero-dose separability floor, else empty. */
function unitFloorNote(
  mechanism: string,
  schedule: readonly number[],
  trials: readonly Omit<TimedDoseTrial, 'req'>[],
): string {
  const zero = trials.flatMap(t =>
    t.doseSeconds === 0 && t.completed && t.latencyMs < t.trialDeadlineMs ? [t.latencyMs] : [],
  )
  const floor = timingDoseUnitFloor(mechanism, zero)
  const unit = Math.min(...schedule.filter(d => d > 0))
  if (floor.kind !== 'floor' || !(unit < floor.unitSeconds)) return ''
  const spread = Math.round(floor.zeroDoseSpreadMs)
  return ` Zero-dose jitter spans ${spread} ms: mint unitSeconds >= ${floor.unitSeconds} for ${mechanism}.`
}
