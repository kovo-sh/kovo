/**
 * Root coordinator transient provider-outage recovery (`root-provider-outage.ts`), in-process on a fake clock (< 5s):
 *   (a) a Root turn throwing a soft `stream_drop` (the pool could not route around it) sleeps through the shared
 *       circuit cooldown, re-sends the SAME request (KV prefix intact, no turn counted) and completes via
 *       `finish_scan` without `root_failed`;
 *   (b) a hard `auth` failure still fails fast with `root_failed` (never absorbed);
 *   (c) a soft outage whose cooldown would outlast the live run deadline fails closed with `root_failed`.
 */
import assert from 'node:assert/strict'
import { afterEach, describe, mock, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SwarmRunFailedError } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { FAILURE_POLICY } from '../src/server/runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'
const COOLDOWN_MS = FAILURE_POLICY.cooldown.transient.firstFailureMs

function finishReply(): SwarmLlmResponse {
  const args = JSON.stringify({ disposition: 'verified', summary: 'done' })
  return {
    text: '',
    toolCalls: [{ id: 'f1', type: 'function', function: { name: 'finish_scan', arguments: args } }],
    finishReason: 'tool_calls',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    model: 'mock',
  }
}

/** A Root port whose first call throws `first`; every later call finishes the scan. */
function outageOnceLlm(first: unknown) {
  const seen: SwarmLlmRequest[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    complete: async req => {
      seen.push(req)
      if (seen.length === 1) throw first
      return finishReply()
    },
  }
  return { port, seen }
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

/**
 * Run the engine on fake timers (`setTimeout` only; `Date` stays real), advancing the fake clock by the cooldown once
 * the Root absorbed the outage. Resolves to the engine error (or `null`).
 */
async function runOnFakeClock(llm: SwarmLlmPort, deadlineInMs: number) {
  const f = swarmRuntime(llm)
  mock.timers.enable({ apis: ['setTimeout'] })
  let settled = false
  const run = withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
    codingSwarmEngine.run(f.rt, {
      target: TARGET,
      budgetUsd: 1,
      signal: new AbortController().signal,
      deadlineMs: Date.now() + deadlineInMs,
    }),
  )
    .then(
      () => null,
      (e: unknown) => e,
    )
    .finally(() => (settled = true))
  let ticked = false
  while (!settled) {
    await new Promise(r => setImmediate(r))
    if (!ticked && f.c('root.provider_outage.absorbed') === 1) {
      ticked = true
      mock.timers.tick(COOLDOWN_MS)
    }
  }
  return { error: await run, c: f.c }
}

afterEach(() => mock.timers.reset())

describe('the Root absorbs a transient provider outage within the run horizon', () => {
  test('(a) a soft stream_drop is slept through and the same turn re-sent; the run finishes', async () => {
    const drop = new ProviderFailureError(
      'v9 turn 0 failed across 1 profile(s): Azure [stream_drop]',
      {
        kind: 'stream_drop',
        retryable: true,
        hard: false,
      },
    )
    const { port, seen } = outageOnceLlm(drop)
    const { error, c } = await runOnFakeClock(port, 10 * 60_000)
    assert.equal(error, null, `run completes, got ${String(error)}`)
    assert.equal(c('stop.root_failed'), undefined)
    assert.equal(c('root.provider_outage.absorbed'), 1)
    assert.equal(c('root.provider_outage.absorbed.stream_drop'), 1)
    assert.equal(
      c('root.provider_outage.wait_ms'),
      COOLDOWN_MS,
      'the shared circuit first-strike cooldown',
    )
    assert.equal(c('root.provider_outage.fail_closed'), undefined)
    assert.equal(c('root.finish.inconclusive'), 1, 'finished via finish_scan (confirmed=0)')
    // The re-send is byte-identical (same conversation turn, same history): nothing was appended for the outage.
    assert.deepEqual(seen[1]?.conversation, seen[0]?.conversation)
    assert.deepEqual(seen[1]?.messages, seen[0]?.messages)
  })

  test('(b) a hard auth failure still fails fast with root_failed', async () => {
    const auth = new ProviderFailureError('HTTP 401', { kind: 'auth', status: 401 })
    const { port, seen } = outageOnceLlm(auth)
    const { error, c } = await runOnFakeClock(port, 10 * 60_000)
    assert.ok(error instanceof SwarmRunFailedError, `typed run failure, got ${String(error)}`)
    assert.deepEqual(error.errors, [auth])
    assert.equal(c('stop.root_failed'), 1)
    assert.equal(c('root.provider_outage.absorbed'), undefined)
    assert.equal(seen.length, 1, 'never re-sent')
  })

  test('(c) a soft outage whose cooldown outlasts the run deadline fails closed with root_failed', async () => {
    const drop = new ProviderFailureError('dropped', { kind: 'stream_drop' })
    const { port, seen } = outageOnceLlm(drop)
    const { error, c } = await runOnFakeClock(port, COOLDOWN_MS - 1_000)
    assert.ok(error instanceof SwarmRunFailedError, `typed run failure, got ${String(error)}`)
    assert.equal(c('stop.root_failed'), 1)
    assert.equal(c('root.provider_outage.fail_closed'), 1)
    assert.equal(c('root.provider_outage.absorbed'), undefined)
    assert.equal(seen.length, 1, 'never re-sent')
  })
})
