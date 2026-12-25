/**
 * ABN-H1 timing-dose observation integrity + settlement budget (Rung-1, < 5s, loopback-free doubles) (@kernel):
 *  - kernel `timing_dose` rejects a dosed-arm 504 / 403 status plateau, a bare scalar delay parameter, and a trial
 *    censored at (or aborted before) its host deadline; the clean quantized 0.05 s twin confirms (corpus
 *    `c13-fp-timing-abn-h1-plateau-censored-bare-scalar`). Each plateau decoy confirms once its statuses are made
 *    uniform, so the status gate alone decides it;
 *  - `prove-timing-dose-budget.ts`: the 0.8 deadline ceiling and the Mann-Whitney separability unit floor quantized
 *    to the one dose-literal encoder's 1 ms resolution (every mechanism: fractional `SLEEP` / `WAITFOR DELAY '.fff'`);
 *  - settlement: a schedule over the ceiling sends no trial; a trial at its deadline is censored and ends the schedule;
 *  - `ProveSettlementPhaseEndedError` maps to a typed `settlement_phase_ended` (`inconclusive`), never transport glue.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTimingDose,
  type TimingDoseInput,
} from '../src/server/kernel/oracles/timing-dose.ts'
import { TIMING_DOSE_DEADLINE_CEILING_RATIO } from '../src/server/run-safety-budgets.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  armSettlementClock,
  ProveSettlementPhaseEndedError,
  settlementPhaseRemainingMs,
} from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { timingDoseSchedulePlan } from '../src/server/verify/coding-prove/prove-timing-dose-budget.ts'
import { settle as settleTimingDose } from '../src/server/verify/coding-prove/projector/builders/timing-dose.ts'
import { collectTimingDoseTrials } from '../src/server/verify/coding-prove/prove-timing-dose-settlement.ts'
import {
  ProveHttpTransportError,
  settlementTransportRejection,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'c13-fp-timing-abn-h1-plateau-censored-bare-scalar'
interface Pin {
  id: string
  side: 'fp' | 'tp'
  input: TimingDoseInput
  expected: { confirmed: boolean; reasonCode: string }
}
const doc = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as { id: string; c13TimingPins: Pin[] }
const pinOf = (id: string): Pin => doc.c13TimingPins.find(p => p.id === id)!

describe('timing_dose observation integrity (@kernel)', () => {
  it('rejecting FP pins (a) 504 / 403 plateau, (b) bare scalar, (c) censored; (d) quantized twin confirms', () => {
    assert.equal(doc.id, CASE_ID)
    const want: Record<string, string> = {
      'abn-h1-timing-504-gateway-plateau': 'timing_dose_status_plateau',
      'abn-h1-timing-403-block-plateau': 'timing_dose_status_plateau',
      'abn-h1-timing-bare-scalar': 'timing_dose_bare_scalar_carrier',
      'abn-h1-timing-censored-at-deadline': 'timing_dose_censored_trial',
      'abn-h1-timing-aborted-trial': 'timing_dose_censored_trial',
      'abn-h1-timing-quantized-clean-twin': 'timing_dose_confirmed',
    }
    assert.deepEqual(doc.c13TimingPins.map(p => p.id).sort(), Object.keys(want).sort())
    for (const p of doc.c13TimingPins) {
      const v = evaluateTimingDose(p.input)
      assert.equal(v.reasonCode, want[p.id], `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.side === 'tp', p.id)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, p.id)
    }
  })

  it('each plateau decoy is decided by the status gate alone (uniform statuses would confirm)', () => {
    for (const id of ['abn-h1-timing-504-gateway-plateau', 'abn-h1-timing-403-block-plateau']) {
      const { input } = pinOf(id)
      const uniform = { ...input, trials: input.trials.map(t => ({ ...t, status: 200 })) }
      assert.equal(evaluateTimingDose(uniform).confirmed, true, id)
    }
  })

  it('a censored trial (deadline reached, aborted, or no bounded deadline) never confirms the twin', () => {
    const twin = pinOf('abn-h1-timing-quantized-clean-twin').input
    const at = (i: number, patch: Record<string, unknown>): TimingDoseInput => ({
      ...twin,
      trials: twin.trials.map((t, k) => (k === i ? { ...t, ...patch } : t)),
    })
    const deadline = twin.trials[3]!.trialDeadlineMs
    for (const patch of [
      { latencyMs: deadline },
      { completed: false },
      { completed: 'true' },
      { trialDeadlineMs: Number.NaN },
      { trialDeadlineMs: undefined },
      { trialDeadlineMs: 300_001, latencyMs: 300_000 },
    ]) {
      const v = evaluateTimingDose(at(3, patch))
      assert.equal(v.reasonCode, 'timing_dose_censored_trial', JSON.stringify(patch))
    }
    for (const status of [0, 101, 600, 200.5, '200', undefined]) {
      const all = { ...twin, trials: twin.trials.map(t => ({ ...t, status: status as number })) }
      assert.equal(evaluateTimingDose(all).reasonCode, 'timing_dose_status_plateau', String(status))
    }
  })

  it('neither new kernel code refutes the claim (no lead poisoning)', () => {
    for (const code of ['timing_dose_censored_trial', 'timing_dose_status_plateau']) {
      assert.equal(classifyKernelRejectCode(code), 'inconclusive', code)
      assert.equal(isKernelRefutation(code), false, code)
    }
  })
})

describe('prove-timing-dose-budget', () => {
  const schedule = (unit: number) => Array.from({ length: 6 }, () => [0, unit, 2 * unit]).flat()

  it('0.8 deadline ceiling: unit 1 fits a 30 s budget, unit 2 does not; deadlines sum to the budget', () => {
    assert.equal(TIMING_DOSE_DEADLINE_CEILING_RATIO, 0.8)
    const plan = timingDoseSchedulePlan(schedule(1), 30_000)
    assert.equal(plan.kind, 'within_ceiling')
    if (plan.kind !== 'within_ceiling') return
    const sum = plan.trialDeadlinesMs.reduce((a, b) => a + b, 0)
    assert.ok(Math.abs(sum - 30_000) < 1e-6, String(sum))
    for (const [i, d] of schedule(1).entries()) assert.ok(plan.trialDeadlinesMs[i]! > d * 1000)
    assert.deepEqual(timingDoseSchedulePlan(schedule(2), 30_000), {
      kind: 'over_ceiling',
      scheduleDoseMs: 36_000,
      ceilingMs: 24_000,
    })
    for (const budget of [0, -1, Number.NaN]) {
      assert.equal(timingDoseSchedulePlan(schedule(0.05), budget).kind, 'over_ceiling')
    }
    assert.equal(timingDoseSchedulePlan([], 30_000).kind, 'over_ceiling')
  })
})

const ORIGIN = 'http://127.0.0.1:4100'
/** The probe ids of every direct kernel evaluation, in order. */
const judged: (readonly string[])[] = []
const core = {
  kernelSnapshots: boundKernelSnapshotTestPort({
    onDirectKernelEvaluated: ids => void judged.push(ids),
  }),
  runId: 'run-timing-dose-abn-h1',
  catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
  evidence: { kind: 'unbound', reason: 'unit-test' },
} as unknown as ProveHostCore

function roundState(): RoundState {
  return {
    ...newRoundExecLedgers(),
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
    ...{ seq: 100, notes: new Map() },
  } as unknown as RoundState
}

function exchange(state: RoundState, q: string, usedHandles: string[] = []): RecordedProveExchange {
  state.seq += 1
  const pathAndQuery = `/search?q=${encodeURIComponent(q)}`
  return {
    ...{
      exchangeId: `ex-${state.seq}`,
      seq: state.seq,
      origin: ORIGIN,
      method: 'GET',
      path: '/search',
    },
    ...{
      pathAndQuery,
      query: { q },
      rawRequestUrl: `${ORIGIN}${pathAndQuery}`,
      rawRequestHeaders: {},
    },
    ...{
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
    },
    ...{ status: 200, responseHeaders: {}, responseBody: '[]', responseJson: [] },
    ...{
      actorPersona: 'alice',
      actorTenant: 't1',
      actorRole: 'member',
      credentialFingerprint: null,
    },
    ...{ roleTag: usedHandles.length ? 'probe' : 'control', usedHandles },
  }
}

/** Mint + benign baseline + dosed request; `replayFor(seconds)` answers each host trial (never resolving = hung). */
async function settle(budgetMs: number, replayFor: (seconds: number) => Promise<void> | null) {
  judged.length = 0
  const state = roundState()
  const mint = roundMintApi(core, state, new Set(), 'mysql_sleep')
  const handle = mint('timingDose', { unitSeconds: 0.06 }) as string
  state.exchanges.push(exchange(state, 'abc'))
  state.exchanges.push(exchange(state, `abc' AND SLEEP(${handle})-- `, [handle]))
  let sent = 0
  try {
    const input = { oracle: 'timing_dose', mode: 'mysql_sleep', script: '' } as never
    const collection = await collectTimingDoseTrials(
      state,
      async (src, swaps) => {
        sent += 1
        let q = src.query['q']!
        let seconds = 0
        for (const [from, to] of swaps) {
          const literal = state.mints.get(to)!.plaintext
          q = q.split(from).join(literal)
          seconds = Number(literal)
        }
        await (replayFor(seconds) ?? new Promise<never>(() => undefined))
        return exchange(state, q)
      },
      budgetMs,
      undefined,
    )
    const out = settleTimingDose({
      envelope: sealRoundEnvelope(core, state),
      core,
      state,
      input,
      prepared: { kind: 'timing_dose', collection },
    })
    return { out, sent, carrier: state.exchanges[1]!.exchangeId }
  } finally {
    for (const cleanup of state.deferred) cleanup()
  }
}

describe('timing_dose settlement budget + censoring', () => {
  it('a schedule over the 0.8 ceiling with no fitting unit is refused before any trial is sent', async () => {
    // 18 trials at unit 0.06 s dose 1.08 s in total: over 0.8 x 20 ms, and even one 1 ms quantum (18 ms) won't fit.
    const { out, sent } = await settle(20, () => Promise.resolve())
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'timing_dose_schedule_over_budget')
    assert.equal(classifyKernelRejectCode(out.reasonCode), 'flash_suppliable')
    assert.equal(sent, 0)
    assert.deepEqual(judged, [], 'refused before the kernel: nothing to account for')
  })

  it('a hung dosed trial is censored at its deadline and ends the schedule (never a sample count)', async () => {
    const started = performance.now()
    const { out, sent, carrier } = await settle(2_000, s => (s === 0 ? Promise.resolve() : null))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'timing_dose_censored_trial', String(out.hint))
    assert.deepEqual(judged, [[carrier]], 'a kernel reject is accounted for by its dose carrier')
    assert.ok(sent < 18, `schedule stopped at the censored trial (sent ${sent})`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'censored-trial-ends-schedule',
      ms: performance.now() - started,
      budgetMs: 1_500,
    })
  })

  it('clean twin: a linear sink inside its deadlines confirms', async () => {
    const sleep = (s: number) => new Promise<void>(r => setTimeout(r, s * 1000))
    const { out, sent, carrier } = await settle(5_000, sleep)
    assert.equal(out.reasonCode, 'timing_dose_confirmed', String(out.hint))
    assert.equal(sent, 18)
    assert.deepEqual(judged, [[carrier]])
  })
})

describe('settlement phase end reclassification', () => {
  it('a phase-clock end is a typed inconclusive settlement_phase_ended, never transport glue', () => {
    const end = new ProveSettlementPhaseEndedError('deadline', {
      kind: 'operator_timeout',
      budgetMs: 5,
    })
    assert.equal(end instanceof ProveHttpTransportError, false)
    const counters = new Map<string, number>()
    const onCounter = (n: string) => counters.set(n, (counters.get(n) ?? 0) + 1)
    const phase = settlementTransportRejection(end, '/search', onCounter)
    assert.equal(phase.reasonCode, 'settlement_phase_ended')
    assert.equal(phase.failedStage, 'settlement_phase_ended')
    assert.equal(phase.errorClass, 'sandbox_timeout')
    assert.equal(classifyKernelRejectCode(phase.reasonCode), 'inconclusive')
    assert.equal(counters.get('coding_prove.settlement_phase_ended.deadline'), 1)
    const transport = settlementTransportRejection(
      new ProveHttpTransportError('reset', 'ECONNRESET'),
      '/search',
      onCounter,
    )
    assert.equal(transport.reasonCode, 'settlement_transport_error')
    assert.equal(classifyKernelRejectCode(transport.reasonCode), 'glue')
    assert.throws(() => settlementTransportRejection(new Error('host defect'), '/x', onCounter))
  })

  it('settlementPhaseRemainingMs reads only an armed phase signal, and 0 once it ends', () => {
    const clock = armSettlementClock({
      runtime: liveHostRuntime,
      timeoutMs: 30_000,
      holds: [],
      cancel: null,
      onCounter: undefined,
    })
    const left = settlementPhaseRemainingMs(clock.signal)
    assert.ok(left > 29_000 && left <= 30_000, String(left))
    assert.equal(settlementPhaseRemainingMs(new AbortController().signal), 0)
    clock.disarm()
    assert.equal(settlementPhaseRemainingMs(clock.signal), 0)
  })
})
