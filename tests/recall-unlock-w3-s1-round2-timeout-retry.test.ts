/**
 * W3-1 / W4-3: a Round 2 that ended on a transient execution timeout after a confirmed Round 1 is retried ONCE on a
 * `Math.min(ORIGIN_QUIESCE_HOLD_MAX_MS, remainingRunMs)` budget; a kernel rejection or a settlement phase the run's
 * cancellation ended is never retried, and a twice-timed-out Round 2 stays rejected (never a Round-1-only finding).
 * Real round runner + real host core; only the script phase and the kernel settlement are scripted (synthetic app).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ORIGIN_QUIESCE_HOLD_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  runRoundInQuietWindow,
  type ProveRoundAttempt,
  type ProveRoundRunner,
} from '../src/server/verify/coding-prove/prove-round-runner.ts'
import {
  ROUND2_TIMEOUT_AFTER_ROUND1_NOTE,
  round2RetryBudgetOf,
  type ProveRunHorizon,
} from '../src/server/verify/coding-prove/prove-round2-timeout-retry.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SettlementPhaseEnd } from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://app-a.test'
const INPUT: ProofScriptInput = { oracle: 'tenant_isolation', script: '/* synthetic */' }

const CONFIRMED: RoundExecutionResult = {
  confirmed: true,
  pathTemplate: '/api/app-a/items/:id',
  reasonCode: 'kernel_confirmed:synthetic',
  receipt: { decidingExchangeId: 'x1' },
}
const SANDBOX_TIMEOUT: RoundExecutionResult = {
  confirmed: false,
  failedStage: 'sandbox_timeout',
  reasonCode: 'sandbox_timeout',
  errorClass: 'sandbox_timeout',
  hint: 'synthetic round timeout',
}
const phaseEnded = (end: SettlementPhaseEnd): RoundExecutionResult => ({
  confirmed: false,
  failedStage: 'settlement_phase_ended',
  reasonCode: 'settlement_phase_ended',
  errorClass: 'sandbox_timeout',
  hint: 'synthetic settlement phase ended',
  facts: {
    kind: 'control_or_budget_gap',
    gap: { gap: 'settlement_phase_ended', end, budgetKind: 'operator_timeout' },
  },
})
const PHASE_ENDED = phaseEnded('deadline')
const CLEAN_TWIN_VETO: RoundExecutionResult = {
  confirmed: false,
  failedStage: 'tenancy_canary_rejected',
  reasonCode: 'tenancy_canary_rejected:clean_twin_veto',
  hint: 'synthetic clean-twin veto',
}

/** One scripted step per round execution: a script-phase failure, or a settled kernel verdict. */
type Step = { readonly script: RoundExecutionResult } | { readonly settle: RoundExecutionResult }

function harness(steps: Step[], runHorizon: ProveRunHorizon) {
  const counters: string[] = []
  const timeouts: { round: number; timeoutMs: number }[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'w3-s1',
    targetOrigin: ORIGIN,
    personas: [],
    send: async () => {
      throw new Error('synthetic rounds send nothing')
    },
    runHorizon,
    onCounter: name => void counters.push(name),
  })
  const next = (): Step => {
    const step = steps.shift()
    assert.ok(step, 'more round executions than scripted steps')
    return step
  }
  let pending: RoundExecutionResult | null = null
  const runner: ProveRoundRunner = {
    core,
    vaultAtomReads: { kind: 'whole_login' },
    scriptPhase: async (_core, round, _input, _state, _vm, _scope, opts) => {
      timeouts.push({ round, timeoutMs: opts.timeoutMs })
      const step = next()
      if ('script' in step) return { kind: 'refused', result: step.script }
      pending = step.settle
      return { kind: 'completed' }
    },
    settle: async () => {
      assert.ok(pending, 'settle without a scripted verdict')
      const r = pending
      pending = null
      return r
    },
  }
  const prove = async (timeoutMs: number): Promise<[ProveRoundAttempt, ProveRoundAttempt]> => {
    const used = new Set<string>()
    const a1 = await runRoundInQuietWindow(runner, { round: 1 }, INPUT, used, timeoutMs, null)
    assert.equal(a1.result.confirmed, true, 'Round 1 confirms in every scenario')
    const turn = { round: 2, priorRound1: a1 } as const
    const a2 = await runRoundInQuietWindow(runner, turn, INPUT, used, timeoutMs, null)
    assert.equal(steps.length, 0, 'every scripted round execution ran')
    return [a1, a2]
  }
  return { prove, runner, counters, timeouts }
}

const UNBOUNDED: ProveRunHorizon = { kind: 'unbounded', reason: 'test_round_timeout_only' }
const retryCounters = (counters: readonly string[]) =>
  counters.filter(c => c.startsWith('coding_prove.round2_timeout_retry.'))

test('(a) Round 1 confirmed + Round 2 sandbox_timeout: one hold-ceiling retry confirms Round 2', async () => {
  const h = harness(
    [{ settle: CONFIRMED }, { script: SANDBOX_TIMEOUT }, { settle: CONFIRMED }],
    UNBOUNDED,
  )
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, true)
  assert.deepEqual(h.timeouts, [
    { round: 1, timeoutMs: 1_000 },
    { round: 2, timeoutMs: 1_000 },
    { round: 2, timeoutMs: ORIGIN_QUIESCE_HOLD_MAX_MS },
  ])
  assert.deepEqual(retryCounters(h.counters), [
    'coding_prove.round2_timeout_retry.attempted',
    'coding_prove.round2_timeout_retry.bound_by.hold_ceiling',
    'coding_prove.round2_timeout_retry.succeeded',
  ])
  assert.equal(a2.notes.has(ROUND2_TIMEOUT_AFTER_ROUND1_NOTE), false)
})

test('(a2) a settlement_phase_ended Round 2 is retried the same way', async () => {
  const h = harness(
    [{ settle: CONFIRMED }, { settle: PHASE_ENDED }, { settle: CONFIRMED }],
    UNBOUNDED,
  )
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, true)
  assert.equal(h.timeouts.length, 3)
})

test('(b) Round 1 confirmed + Round 2 clean-twin kernel veto: zero retries, stays rejected', async () => {
  const h = harness([{ settle: CONFIRMED }, { settle: CLEAN_TWIN_VETO }], UNBOUNDED)
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, false)
  assert.equal(a2.result.reasonCode, CLEAN_TWIN_VETO.reasonCode)
  assert.equal(h.timeouts.length, 2)
  assert.deepEqual(retryCounters(h.counters), [])
  assert.equal(a2.notes.has(ROUND2_TIMEOUT_AFTER_ROUND1_NOTE), false)
})

test('(b2) a Round 2 script error is never retried', async () => {
  const scriptError: RoundExecutionResult = {
    confirmed: false,
    reasonCode: 'script_error',
    errorClass: 'script_error',
  }
  const h = harness([{ settle: CONFIRMED }, { script: scriptError }], UNBOUNDED)
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, false)
  assert.deepEqual(retryCounters(h.counters), [])
})

test('(c) Round 2 times out twice: stays rejected with a host note naming Round 1 and the timeout', async () => {
  const h = harness(
    [{ settle: CONFIRMED }, { script: SANDBOX_TIMEOUT }, { settle: PHASE_ENDED }],
    UNBOUNDED,
  )
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, false, 'never a Round-1-only finding')
  assert.equal(a2.result.reasonCode, 'settlement_phase_ended')
  assert.equal(h.timeouts.length, 3, 'at most one retry')
  assert.deepEqual(retryCounters(h.counters), [
    'coding_prove.round2_timeout_retry.attempted',
    'coding_prove.round2_timeout_retry.bound_by.hold_ceiling',
    'coding_prove.round2_timeout_retry.exhausted',
  ])
  const note = a2.notes.get(ROUND2_TIMEOUT_AFTER_ROUND1_NOTE)?.detail ?? ''
  assert.match(note, /Round 1 confirmed tenant_isolation on \/api\/app-a\/items\/:id/)
  assert.match(note, /sandbox_timeout, settlement_phase_ended/)
  assert.match(note, /not a kernel rejection/)
})

test('(c2) a Round 2 after a REJECTED Round 1 is never retried', async () => {
  const h = harness([{ script: SANDBOX_TIMEOUT }, { script: SANDBOX_TIMEOUT }], UNBOUNDED)
  const used = new Set<string>()
  const a1 = await runRoundInQuietWindow(h.runner, { round: 1 }, INPUT, used, 1_000, null)
  assert.equal(a1.result.confirmed, false)
  const turn = { round: 2, priorRound1: a1 } as const
  const a2 = await runRoundInQuietWindow(h.runner, turn, INPUT, used, 1_000, null)
  assert.equal(a2.result.confirmed, false)
  assert.equal(h.timeouts.length, 2)
  assert.deepEqual(retryCounters(h.counters), [])
})

test('(d) the retry budget is clamped to the remaining run deadline', async () => {
  const deadline = Date.now() + 700
  const h = harness([{ settle: CONFIRMED }, { script: SANDBOX_TIMEOUT }, { settle: CONFIRMED }], {
    kind: 'bounded',
    deadlineMs: () => deadline,
  })
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, true)
  const retry = h.timeouts[2]!
  assert.ok(retry.timeoutMs > 0 && retry.timeoutMs <= 700, `clamped: ${retry.timeoutMs}`)
  assert.ok(h.counters.includes('coding_prove.round2_timeout_retry.bound_by.run_deadline'))
})

test('(d2) budget arithmetic: Math.min(ORIGIN_QUIESCE_HOLD_MAX_MS, remainingRunMs), no budget left', () => {
  const now = 1_000_000
  assert.deepEqual(round2RetryBudgetOf(UNBOUNDED, now), {
    kind: 'retry',
    timeoutMs: ORIGIN_QUIESCE_HOLD_MAX_MS,
    boundBy: 'hold_ceiling',
  })
  const bounded = (ms: number): ProveRunHorizon => ({ kind: 'bounded', deadlineMs: () => now + ms })
  assert.deepEqual(round2RetryBudgetOf(bounded(7_000), now), {
    kind: 'retry',
    timeoutMs: 7_000,
    boundBy: 'run_deadline',
  })
  assert.deepEqual(round2RetryBudgetOf(bounded(ORIGIN_QUIESCE_HOLD_MAX_MS + 5_000), now), {
    kind: 'retry',
    timeoutMs: ORIGIN_QUIESCE_HOLD_MAX_MS,
    boundBy: 'hold_ceiling',
  })
  assert.deepEqual(round2RetryBudgetOf(bounded(0), now), {
    kind: 'no_budget',
    remainingRunMs: 0,
  })
})

test('(d3) an expired run deadline skips the retry and fails closed with the host note', async () => {
  const expired = Date.now() - 1
  const h = harness([{ settle: CONFIRMED }, { script: SANDBOX_TIMEOUT }], {
    kind: 'bounded',
    deadlineMs: () => expired,
  })
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, false)
  assert.equal(h.timeouts.length, 2)
  assert.deepEqual(retryCounters(h.counters), ['coding_prove.round2_timeout_retry.no_budget'])
  assert.match(
    a2.notes.get(ROUND2_TIMEOUT_AFTER_ROUND1_NOTE)?.detail ?? '',
    /no retry budget remained/,
  )
})

test('(e) a settlement_phase_ended Round 2 the run cancellation ended is never retried', async () => {
  const h = harness([{ settle: CONFIRMED }, { settle: phaseEnded('cancelled') }], UNBOUNDED)
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, false, 'never a Round-1-only finding')
  assert.equal(h.timeouts.length, 2, 'zero retries')
  assert.deepEqual(retryCounters(h.counters), [])
  assert.equal(a2.notes.has(ROUND2_TIMEOUT_AFTER_ROUND1_NOTE), false)
})

test('(e2) a lost-hold settlement_phase_ended is transient: retried once on the hold ceiling', async () => {
  const h = harness(
    [{ settle: CONFIRMED }, { settle: phaseEnded('hold_lost') }, { settle: CLEAN_TWIN_VETO }],
    UNBOUNDED,
  )
  const [, a2] = await h.prove(1_000)
  assert.equal(a2.result.confirmed, false, 'the retry kernel veto stands')
  assert.equal(a2.result.reasonCode, CLEAN_TWIN_VETO.reasonCode)
  assert.deepEqual(
    h.timeouts.map(t => t.timeoutMs),
    [1_000, 1_000, ORIGIN_QUIESCE_HOLD_MAX_MS],
  )
})
