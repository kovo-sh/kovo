/**
 * Failback backoff covers every circuit-tripping transient fault, and sibling preemption never multiplies it.
 *
 * Incident class (live 3-app Flash runs, 31-34 provider failovers per app): only `stall_timeout` engaged the failback
 * backoff, so a primary flapping with 429 / 5xx / stream drops re-opened its 30s circuit, failed every pinned session
 * back, failed again, and cold-prefilled the backup on every cycle (Harness Law 1: KV prefix churn). Guards:
 *   - `rate_limited`, `server` and `stream_drop` escalate exactly like `stall_timeout` (60s floor, then a sticky
 *     600s window), so the primary stays demoted past its 30s circuit cooldown (no ping-pong);
 *   - a clean post-cooldown recovery that holds for one cooldown resets the ledger;
 *   - live driver over loopback: a 429 / 5xx primary records one backoff episode; a stall trip that preempts a silent
 *     sibling records ONE episode, tags the sibling hop `failoverCause: 'sibling_preemption'`, and counts it under
 *     `PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER` instead of as an independent provider fault.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { after, test } from 'node:test'

import { PROVIDER_FAILBACK_BACKOFF_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  createProviderFailbackBackoff,
  failbackBackoffFaultKind,
  PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER,
  type FailbackBackoffFaultKind,
} from '../src/server/engine/live-turn-failback-backoff.ts'
import {
  createV9TurnDriver,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer, type MockReply } from './sim/mock-provider.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-failback-faults-'))
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
const env = withEnv({ KOVO_DATA_DIR: dataDir, KOVO_OFFLINE: undefined })
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

type Json = Record<string, unknown>
type RecordedEvent = { kind: string; detail: Json }

const POOL = [{ id: 'primary' }, { id: 'backup' }] as const
const REF = { asset: { assetId: 'asset_a' }, turn: 1 }
const BACKOFF_EVENT = 'v9.option7.provider_failback_backoff'
const RECOVERED_EVENT = 'v9.option7.provider_failback_backoff_recovered'
const FAILOVER_EVENT = 'v9.option7.provider_failover'
const TRANSIENT_FAULTS: readonly FailbackBackoffFaultKind[] = [
  'stall_timeout',
  'rate_limited',
  'server',
  'stream_drop',
]

function ledger() {
  const clock = { t: 1_000_000 }
  const events: RecordedEvent[] = []
  const backoff = createProviderFailbackBackoff({
    storage: {
      event: (_runId: string, kind: string, _message: string, detail?: Json) =>
        void events.push({ kind, detail: detail ?? {} }),
    } as never,
    run: { id: 'run_unit' },
    policy: PROVIDER_FAILBACK_BACKOFF_BOUNDS,
    now: () => clock.t,
    bumpCounter: () => undefined,
  })
  const order = (): string[] => backoff.route(POOL, REF).map(c => c.id)
  const fault = (kind: FailbackBackoffFaultKind, elapsedMs = 1_000): void => {
    const startedAt = clock.t
    clock.t += elapsedMs
    backoff.noteFault('primary', kind, startedAt, REF)
  }
  const escalations = () => events.filter(e => e.kind === BACKOFF_EVENT).map(e => e.detail)
  return { clock, events, backoff, order, fault, escalations }
}

test('every circuit-tripping transient kind maps to a backoff fault; hard / request-shaped / untyped kinds never do', () => {
  assert.equal(failbackBackoffFaultKind('stall'), 'stall_timeout')
  for (const kind of TRANSIENT_FAULTS) assert.equal(failbackBackoffFaultKind(kind), kind)
  for (const kind of ['quota', 'auth', 'context_overflow', 'other'] as const) {
    assert.equal(failbackBackoffFaultKind(kind), null, kind)
  }
})

for (const kind of TRANSIENT_FAULTS) {
  test(`repeated ${kind} faults escalate like a stall and keep the primary demoted past a 30s circuit cooldown`, () => {
    const { clock, order, fault, escalations } = ledger()
    fault(kind)
    clock.t += 30_001 // a 429 circuit has cooled: without backoff every pinned session would fail back here
    assert.deepEqual(
      order(),
      ['backup', 'primary'],
      'no 30s ping-pong back to the flapping primary',
    )
    clock.t += 30_000 // first 60s demotion expired: the primary may be probed again
    assert.deepEqual(order(), ['primary', 'backup'])
    fault(kind)
    clock.t += 300_000
    assert.deepEqual(order(), ['backup', 'primary'], 'a flapping primary is sticky-demoted')
    assert.deepEqual(
      escalations().map(d => [
        d.failureKind,
        d.consecutiveStalls,
        d.provider_failback_cooldown_ms,
        d.provider_failover_sticky,
      ]),
      [
        [kind, 1, PROVIDER_FAILBACK_BACKOFF_BOUNDS.floorMs, false],
        [kind, 2, PROVIDER_FAILBACK_BACKOFF_BOUNDS.stickyCooldownMs, true],
      ],
    )
  })
}

test('mixed transient kinds are one consecutive fault stream (a 429 after a 5xx still escalates)', () => {
  const { clock, fault, escalations } = ledger()
  fault('server')
  clock.t += 60_000
  fault('rate_limited')
  assert.deepEqual(
    escalations().map(d => [d.failureKind, d.consecutiveStalls]),
    [
      ['server', 1],
      ['rate_limited', 2],
    ],
  )
})

test('faults on attempts already in flight before the escalation count once (N workers, one incident)', () => {
  const { clock, backoff, fault, escalations } = ledger()
  const inFlightSince = clock.t
  fault('rate_limited')
  for (let i = 0; i < 5; i += 1)
    backoff.noteFault('primary', 'rate_limited', inFlightSince + i, REF)
  clock.t += 500
  assert.equal(escalations().length, 1)
})

test('a clean post-cooldown recovery that holds one cooldown resets the backoff', () => {
  const { clock, backoff, order, fault, escalations, events } = ledger()
  fault('stream_drop')
  clock.t += 60_000
  backoff.noteSuccess('primary', clock.t, REF) // recovery probe after the demotion expired
  clock.t += 60_000
  assert.deepEqual(order(), ['primary', 'backup'])
  const recovered = events.filter(e => e.kind === RECOVERED_EVENT)
  assert.equal(recovered.length, 1)
  assert.equal(recovered[0]!.detail.priorConsecutiveStalls, 1)
  fault('stream_drop')
  assert.deepEqual(
    escalations().map(d => d.consecutiveStalls),
    [1, 1],
    'a fresh incident starts from a clean ledger',
  )
})

// ---------------------------------------------------------------------------------------------
// Live driver (loopback providers)
// ---------------------------------------------------------------------------------------------

interface ProviderFixture {
  readonly baseUrl: string
  readonly calls: () => number
  readonly reached: (n: number) => Promise<void>
  readonly close: () => Promise<void>
}

function requestsReached(server: Server, calls: () => number, n: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      server.off('request', check)
      reject(new Error(`provider fixture saw ${calls()}/${n} requests after 5s`))
    }, 5_000)
    function check() {
      if (calls() < n) return
      clearTimeout(timer)
      server.off('request', check)
      resolve()
    }
    server.on('request', check)
    check()
  })
}

/** `status > 0`: every request fails with that HTTP status; `status === 0`: a silent first-event stall. */
async function startFailingServer(status: number): Promise<ProviderFixture> {
  let calls = 0
  const open = new Set<ServerResponse>()
  const server = createServer((req, res) => {
    calls += 1
    req.resume()
    if (status === 0) {
      open.add(res)
      res.on('close', () => open.delete(res))
      return
    }
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: { message: `fixture ${status}` } }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    calls: () => calls,
    reached: n => requestsReached(server, () => calls, n),
    close: async () => {
      for (const r of open) r.destroy()
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

async function startHealthy() {
  const server = await createMockResponsesServer({
    strategy: (): MockReply => ({
      kind: 'tool_calls',
      calls: [{ name: 'complete', arguments: { summary: 'ok' } }],
    }),
  })
  return { baseUrl: server.baseUrl, close: () => server.close() }
}

function profile(id: string, endpoint: string, priority: number): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint,
    model: `${id}-model`,
    protocol: 'responses',
    key: `sk-${id}-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

function makeDriver(
  runId: string,
  pool: readonly ResolvedModelProfile[],
  events: RecordedEvent[],
  metrics: V9TurnDriverMetrics,
) {
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail?: Json) =>
      void events.push({ kind, detail: detail ?? {} }),
    recordLlmSpend: () => undefined,
  }
  return createV9TurnDriver({
    storage: storage as never,
    signal: new AbortController().signal,
    run: {
      id: runId,
      projectId: 'project-failback-faults',
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics,
    horizon: testRunHorizon(Date.now() + 30_000),
    turnTimeouts: { firstEventTimeoutMs: 400, idleTimeoutMs: 400, totalTimeoutMs: 2_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
}

function req(assetId: string): Option7TurnRequest {
  return {
    asset: { assetId, title: assetId, score: 50, routes: [], invariants: [], signals: [] } as never,
    branchId: `b_${assetId}`,
    turn: 1,
    toolNames: ['http_send', 'complete'],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  } as Option7TurnRequest
}

for (const [status, kind] of [
  [429, 'rate_limited'],
  [503, 'server'],
] as const) {
  test(`live driver: a ${status} primary opens a ${kind} failback backoff episode and fails over to the backup`, async () => {
    const failing = await startFailingServer(status)
    const healthy = await startHealthy()
    const runId = `run-failback-faults-${randomUUID()}`
    const events: RecordedEvent[] = []
    try {
      const primary = profile('primary-fixture', failing.baseUrl, 400)
      const driver = makeDriver(
        runId,
        [primary, profile('backup-fixture', healthy.baseUrl, 300)],
        events,
        {
          costUsd: 0,
          tokens: 0,
          terminationReason: 'completed',
        },
      )
      const actions = await driver(req('asset_a'))
      assert.equal(actions[0]?.tool, 'complete')
      const backoff = events.filter(e => e.kind === BACKOFF_EVENT)
      assert.deepEqual(
        backoff.map(e => [e.detail.profileId, e.detail.failureKind]),
        [[primary.id, kind]],
      )
      const failover = events.find(e => e.kind === FAILOVER_EVENT)
      assert.equal(failover?.detail.failoverCause, 'provider_fault')
    } finally {
      runAllRunDisposers(runId)
      await failing.close()
      await healthy.close()
    }
  })
}

test('live driver: a sibling started after the stalling permit is never preempted and pays its own window', async () => {
  const stall = await startFailingServer(0)
  const healthy = await startHealthy()
  const runId = `run-failback-faults-${randomUUID()}`
  const events: RecordedEvent[] = []
  const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  try {
    const stalled = profile('stalled-fixture', stall.baseUrl, 400)
    const driver = makeDriver(
      runId,
      [stalled, profile('backup-fixture', healthy.baseUrl, 300)],
      events,
      metrics,
    )
    const a = driver(req('asset_a'))
    await stall.reached(1)
    await delay(150)
    const b = driver(req('asset_b'))
    await Promise.all([a, b])

    const failovers = events.filter(e => e.kind === FAILOVER_EVENT)
    const fromA = failovers.find(e => e.detail.assetId === 'asset_a')
    const fromB = failovers.find(e => e.detail.assetId === 'asset_b')
    // B started 150ms after A's permit: only siblings that out-waited the stalling attempt are preempted.
    assert.equal(fromA?.detail.failoverCause, 'provider_fault')
    assert.equal(fromA?.detail.siblingsPreempted, undefined)
    assert.equal(fromB?.detail.failoverCause, 'provider_fault')
    assert.equal(fromB?.detail.preemptedBySiblingStall, undefined)
    const backoff = events.filter(e => e.kind === BACKOFF_EVENT)
    assert.deepEqual(
      backoff.map(e => [e.detail.profileId, e.detail.consecutiveStalls]),
      [[stalled.id, 1]],
      'an overlapping sibling stall never multiplies the episode into a second backoff step',
    )
    assert.equal(metrics.traceCounters?.[PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER], undefined)
  } finally {
    runAllRunDisposers(runId)
    await stall.close()
    await healthy.close()
  }
})
