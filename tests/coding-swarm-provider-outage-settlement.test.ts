/**
 * Provider-outage run settlement (`CHAOS-QUOTA: a`, `run-failure-settlement.ts`), in-process (< 5s, no network):
 *   - a Root whose first turn draws a hard quota failure fails the engine with ONE `SwarmRunFailedError` whose typed
 *     settlement is `provider_outage_no_progress` (kind `quota`), so the seam settles the run `failed`;
 *   - clean twins: a non-provider throw, a non-isolatable request-level provider failure, or an outage after verdict
 *     progress (a kernel prove / a board confirmation) stay `engine_failure` (the seam's partial-progress settlement).
 * The real-stack twin (502 on turn 0 retried, quota before the first verdict settles `failed`) is
 * `tests/sim/synth-llm-provider-outage-settlement.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  classifySwarmRunFailure,
  SwarmRunFailedError,
  swarmRunFailureSettlement,
} from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'

/** A Root LLM port whose first turn throws `err`. */
function throwingLlm(err: unknown): SwarmLlmPort {
  return {
    model: 'mock',
    calls: () => 0,
    spendUsd: () => 0,
    complete: async () => {
      throw err
    },
  }
}

function swarmRuntime(llm: SwarmLlmPort) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'anonymous', authenticated: false, tenant: null, role: null }],
    broker: {
      send: async () => ({ status: 200, headers: { 'x-kovo-exchange-id': 'ex-1' }, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: testKernelPort({
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
    repo: sourceRepoPort(),
  }
  return { rt, c: (k: string) => counters.get(`coding_swarm.${k}`) }
}

async function runFailure(
  err: unknown,
): Promise<{ error: unknown; c: (k: string) => number | undefined }> {
  const f = swarmRuntime(throwingLlm(err))
  const signal = AbortSignal.timeout(10_000)
  const error = await withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
    codingSwarmEngine.run(f.rt, { target: TARGET, budgetUsd: 1, signal, deadlineMs: undefined }),
  ).then(
    () => null,
    (e: unknown) => e,
  )
  return { error, c: f.c }
}

describe('a provider outage before any verdict settles the run failed', () => {
  test('a quota failure on the Root first turn -> provider_outage_no_progress (quota)', async () => {
    const quota = new ProviderFailureError('The provider quota was exhausted.', {
      kind: 'quota',
      status: 402,
    })
    const { error, c } = await runFailure(quota)
    assert.ok(error instanceof SwarmRunFailedError, `typed run failure, got ${String(error)}`)
    assert.ok(error instanceof AggregateError, 'still the AggregateError of every failure')
    assert.deepEqual(error.errors, [quota])
    assert.deepEqual(error.settlement, {
      kind: 'provider_outage_no_progress',
      providerFailureKind: 'quota',
      status: 402,
      failedSessions: 1,
    })
    assert.match(error.message, /provider_outage:quota before any verdict.*QuotaExhaustedError/)
    assert.deepEqual(swarmRunFailureSettlement(error), error.settlement)
    assert.equal(c('stop.root_failed'), 1)
    assert.equal(c('run_failure.provider_outage_no_progress'), 1)
  })

  test('clean twin: a non-provider Root throw stays engine_failure', async () => {
    const { error, c } = await runFailure(new Error('tool loop bug'))
    assert.ok(error instanceof SwarmRunFailedError)
    assert.deepEqual(error.settlement, { kind: 'engine_failure' })
    assert.equal(c('run_failure.engine_failure'), 1)
  })

  test('clean twin: a request-level 400 provider failure (not isolatable, not hard) stays engine_failure', async () => {
    const rejected = new ProviderFailureError('HTTP 400', { kind: 'rate_limited', status: 400 })
    const { error } = await runFailure(rejected)
    assert.ok(error instanceof SwarmRunFailedError)
    assert.deepEqual(error.settlement, { kind: 'engine_failure' })
  })
})

describe('classifySwarmRunFailure is the one settlement classifier', () => {
  const quota = new ProviderFailureError('quota', { kind: 'quota', status: 402 })
  const transport = new ProviderFailureError('dropped', { kind: 'stream_drop' })
  const none = { provesRun: 0, confirmed: 0 }

  test('every failure an outage and zero verdict progress -> outage (first outage names the class)', () => {
    assert.deepEqual(classifySwarmRunFailure([transport, quota], none), {
      kind: 'provider_outage_no_progress',
      providerFailureKind: 'stream_drop',
      status: null,
      failedSessions: 2,
    })
  })

  test('verdict progress (a prove or a confirmation) or any non-outage failure -> engine_failure', () => {
    assert.deepEqual(classifySwarmRunFailure([quota], { provesRun: 1, confirmed: 0 }), {
      kind: 'engine_failure',
    })
    assert.deepEqual(classifySwarmRunFailure([quota], { provesRun: 0, confirmed: 1 }), {
      kind: 'engine_failure',
    })
    assert.deepEqual(classifySwarmRunFailure([quota, new Error('ledger != board')], none), {
      kind: 'engine_failure',
    })
    assert.throws(() => classifySwarmRunFailure([], none), /no failure to classify/)
  })

  test('an error the engine never classified reads as engine_failure', () => {
    assert.deepEqual(swarmRunFailureSettlement(new Error('pre-swarm crashed')), {
      kind: 'engine_failure',
    })
    assert.deepEqual(swarmRunFailureSettlement(quota), { kind: 'engine_failure' })
  })
})
