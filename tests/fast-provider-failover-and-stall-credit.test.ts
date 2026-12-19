/**
 * Fast provider failover + provider-stall deadline credit (Rung-1 loopback, < 5s).
 *
 * Forensic class: a cell burned ~74s of a 120s window on one profile's `stall_timeout` before failing over, because
 *   - a queued-backup attempt still added an uncapped prefill allowance on top of the 15s switch window;
 *   - `response.created` / SSE keepalive frames disarmed the first-event timer and reset the idle timer;
 *   - the 1st persisted `stall` was only `half_open`, so `selectProfilePool` routed sibling cells back to it;
 *   - the discarded provider wait was charged to the run's own deadline.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver, readTurnLlmCounters } from '../src/server/engine/live-turn-driver.ts'
import {
  createProviderStallCreditLedger,
  PROVIDER_STALL_CREDIT_COUNTER,
} from '../src/server/engine/provider-stall-credit.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { v9SessionKey } from '../src/server/engine/v9-session-key.ts'
import { PROVIDER_FAILOVER_WINDOW_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  resolveProviderRuntimePolicy,
  resolveTurnTimeouts,
} from '../src/server/provider-runtime-policy.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { MAX_PROVIDER_STALL_CREDIT_MS } from '../src/server/run-safety-budgets.ts'
import { decideProfileCooldown } from '../src/server/runtime/llm/failure-policy.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
} from '../src/server/runtime/llm/model-settings.ts'
import { isSubstantiveStreamFrame } from '../src/server/runtime/llm/stream-substance.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer, type MockReply } from './sim/mock-provider.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-fast-failover-stall-credit-'))
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

type Upstream = { baseUrl: string; calls: () => number; close: () => Promise<void> }

/** 200 SSE that answers `response.created` + keepalives (comments and `response.in_progress`) but never a token. */
async function startKeepaliveOnlyUpstream(): Promise<Upstream> {
  let calls = 0
  const open = new Set<ServerResponse>()
  const timers = new Set<ReturnType<typeof setInterval>>()
  const server = createServer((req, res) => {
    calls += 1
    open.add(res)
    req.resume()
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
    const created = {
      type: 'response.created',
      response: { id: `resp_${calls}`, status: 'in_progress', output: [] },
    }
    res.write(`event: response.created\ndata: ${JSON.stringify(created)}\n\n`)
    const timer = setInterval(() => {
      res.write(': keepalive\n\n')
      res.write(
        `data: ${JSON.stringify({ type: 'response.in_progress', response: { id: `resp_${calls}`, status: 'in_progress' } })}\n\n`,
      )
    }, 40)
    timers.add(timer)
    res.on('close', () => {
      clearInterval(timer)
      timers.delete(timer)
      open.delete(res)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`,
    calls: () => calls,
    close: async () => {
      for (const t of timers) clearInterval(t)
      for (const r of open) r.destroy()
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

async function startHealthyUpstream(): Promise<Upstream> {
  let calls = 0
  const server = await createMockResponsesServer({
    strategy: (): MockReply => {
      calls += 1
      return {
        kind: 'tool_calls',
        calls: [{ name: 'complete', arguments: { summary: `ok ${calls}` } }],
      }
    },
  })
  return { baseUrl: server.baseUrl, calls: () => calls, close: () => server.close() }
}

type RecordedEvent = { kind: string; detail: Record<string, unknown> | undefined }

/** The real SQLite store with `event` / `recordLlmSpend` captured (the run row does not exist in this harness). */
function captureStore(store: Store, events: RecordedEvent[]): Store {
  return new Proxy(store, {
    get(target, prop) {
      if (prop === 'event') {
        return (
          _runId: string,
          kind: string,
          _message: string,
          detail?: Record<string, unknown>,
        ) => {
          events.push({ kind, detail })
        }
      }
      if (prop === 'recordLlmSpend') return () => undefined
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
}

const workerTurn = (): Option7TurnRequest =>
  ({
    asset: {
      assetId: 'asset_swarm',
      title: 'asset_swarm',
      score: 50,
      routes: [],
      invariants: [],
      signals: [],
    } as never,
    branchId: 'b_failover',
    turn: 1,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  }) as Option7TurnRequest

async function savePool(store: Store, primary: string, scale: string, paid: string): Promise<void> {
  const save = (name: string, endpoint: string, priority: number) =>
    saveModelProfile(
      {
        name,
        endpoint,
        model: `${name}-model`,
        protocol: 'responses',
        key: `sk-${name}-${randomUUID().replace(/-/g, '')}`,
        priority,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 2048,
        thinkingLevel: 'off',
        roleAffinity: 'any',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      store,
      { skipConnectionCheck: true },
    )
  await save('primary-fixture', primary, 400)
  await save('scale-backup-fixture', scale, 300)
  await save('paid-last-fixture', paid, 100)
}

describe('tight hasBackup switch windows', () => {
  test('a queued cold backup switches at 10s + the actual uncached prefill allowance and idles at 12s', () => {
    const policy = resolveProviderRuntimePolicy(
      { model: 'm', thinkingLevel: 'off', roleAffinity: 'fast' },
      { env: {} },
    )
    const cold = resolveTurnTimeouts(policy, { hasBackup: true, uncachedPromptTokens: 150_000 })
    assert.equal(
      cold.firstEventTimeoutMs,
      70_000,
      '10s switch + 150K uncached tokens at 2.5K tok/s',
    )
    assert.equal(cold.idleTimeoutMs, 12_000)
    assert.equal(PROVIDER_FAILOVER_WINDOW_BOUNDS.tiers.fast.idleSwitchMs, 12_000)
    const last = resolveTurnTimeouts(policy, { uncachedPromptTokens: 150_000 })
    assert.ok(
      last.firstEventTimeoutMs >= 60_000,
      'the last candidate keeps the full prefill allowance',
    )
  })

  test('only substantive frames count as stream liveness', () => {
    assert.equal(isSubstantiveStreamFrame({ type: 'response.created', response: {} }), false)
    assert.equal(isSubstantiveStreamFrame({ type: 'response.in_progress', response: {} }), false)
    assert.equal(isSubstantiveStreamFrame({ type: 'response.output_text.delta', delta: '' }), false)
    assert.equal(isSubstantiveStreamFrame({ type: 'ping' }), false)
    assert.equal(isSubstantiveStreamFrame({ type: 'message_start', message: {} }), false)
    assert.equal(
      isSubstantiveStreamFrame({
        choices: [{ index: 0, delta: { role: 'assistant', content: '' } }],
      }),
      false,
    )
    assert.equal(
      isSubstantiveStreamFrame({ type: 'response.output_text.delta', delta: 'hi' }),
      true,
    )
    assert.equal(
      isSubstantiveStreamFrame({ type: 'response.reasoning_summary_text.delta', delta: 'x' }),
      true,
    )
    assert.equal(
      isSubstantiveStreamFrame({ type: 'response.function_call_arguments.delta', delta: '{' }),
      true,
    )
    assert.equal(isSubstantiveStreamFrame({ type: 'response.completed', response: {} }), true)
    assert.equal(
      isSubstantiveStreamFrame({
        type: 'content_block_delta',
        delta: { type: 'text_delta', text: 'a' },
      }),
      true,
    )
    assert.equal(
      isSubstantiveStreamFrame({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0 }] } }] }),
      true,
    )
    assert.equal(
      isSubstantiveStreamFrame({ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }),
      true,
    )
    assert.equal(isSubstantiveStreamFrame('[DONE]'), true)
  })
})

describe('persisted stall quarantine', () => {
  test('the 1st stall opens a 60s cooldown, escalating to 180s then 300s', () => {
    const at = (streak: number) =>
      decideProfileCooldown({
        now: 1_000,
        hard: false,
        kind: 'stall',
        burstExhausted: false,
        streak,
        retryAfterMs: null,
        cooldownUntilMs: null,
      })
    assert.deepEqual(
      [at(1), at(2), at(3), at(7)].map(d => [d.healthState, d.cooldownUntil - 1_000]),
      [
        ['open', 60_000],
        ['open', 180_000],
        ['open', 300_000],
        ['open', 300_000],
      ],
    )
    const server = decideProfileCooldown({
      now: 1_000,
      hard: false,
      kind: 'server',
      burstExhausted: false,
      streak: 1,
      retryAfterMs: null,
      cooldownUntilMs: null,
    })
    assert.equal(
      server.healthState,
      'half_open',
      'non-stall soft failures keep the half-open probe',
    )
  })
})

describe('provider-stall deadline credit ledger', () => {
  test('credits the wall-clock union of discarded outage attempts, never auth / quota / 4xx', () => {
    const ledger = createProviderStallCreditLedger({
      baseDeadlineMs: 100_000,
      maxDurationMs: 120_000,
    })
    assert.equal(ledger.effectiveDeadlineMs(), 100_000, 'no stall: zero change to the run budget')
    assert.equal(
      ledger.credit({ failureKind: 'auth', status: 401, startedAtMs: 0, endedAtMs: 5_000 }),
      null,
    )
    assert.equal(
      ledger.credit({ failureKind: 'server', status: 404, startedAtMs: 0, endedAtMs: 5_000 }),
      null,
    )
    assert.equal(
      ledger.credit({
        failureKind: 'stall_timeout',
        status: null,
        startedAtMs: 0,
        endedAtMs: 10_000,
      })?.creditedMs,
      10_000,
    )
    // A parallel sibling stalling on the same outage window only adds its non-overlapping tail.
    assert.equal(
      ledger.credit({
        failureKind: 'stall_timeout',
        status: null,
        startedAtMs: 2_000,
        endedAtMs: 12_000,
      })?.creditedMs,
      2_000,
    )
    assert.equal(
      ledger.credit({
        failureKind: 'rate_limited',
        status: 429,
        startedAtMs: 20_000,
        endedAtMs: 21_000,
      })?.creditedMs,
      1_000,
    )
    assert.equal(
      ledger.credit({ failureKind: 'server', status: 503, startedAtMs: 30_000, endedAtMs: 30_500 })
        ?.creditedMs,
      500,
    )
    assert.equal(ledger.effectiveDeadlineMs(), 113_500)
  })

  test('the registered ceiling (clamped to maxDurationMs) fails closed on a dead pool', () => {
    const short = createProviderStallCreditLedger({ baseDeadlineMs: 0, maxDurationMs: 4_000 })
    const g = short.credit({
      failureKind: 'stall',
      status: null,
      startedAtMs: 0,
      endedAtMs: 10_000,
    })
    assert.deepEqual([g?.creditedMs, g?.ceilingMs, g?.ceilingReached], [4_000, 4_000, true])
    assert.equal(
      short.credit({ failureKind: 'stall', status: null, startedAtMs: 20_000, endedAtMs: 30_000 })
        ?.creditedMs,
      0,
    )
    assert.equal(short.effectiveDeadlineMs(), 4_000)
    const long = createProviderStallCreditLedger({ baseDeadlineMs: 0, maxDurationMs: 3_600_000 })
    long.credit({
      failureKind: 'stall',
      status: null,
      startedAtMs: 0,
      endedAtMs: 10 * MAX_PROVIDER_STALL_CREDIT_MS,
    })
    assert.equal(long.effectiveDeadlineMs(), MAX_PROVIDER_STALL_CREDIT_MS)
  })
})

describe('keepalive-only primary fails over fast (loopback)', () => {
  test('fails over to backup #2, opens the SQLite cooldown, pins the session, and credits the discarded wait', async () => {
    const primary = await startKeepaliveOnlyUpstream()
    const scale = await startHealthyUpstream()
    const paid = await startHealthyUpstream()
    const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
    const runId = `run-fast-failover-${randomUUID()}`
    const events: RecordedEvent[] = []
    try {
      await savePool(store, primary.baseUrl, scale.baseUrl, paid.baseUrl)
      const pool = selectProfilePool(privateModelProfiles(store))
      assert.deepEqual(
        pool.map(p => p.name),
        ['primary-fixture', 'scale-backup-fixture', 'paid-last-fixture'],
      )
      const driver = createV9TurnDriver({
        storage: captureStore(store, events),
        signal: new AbortController().signal,
        run: {
          id: runId,
          projectId: 'project-fast-failover',
          budgetUsd: 5,
          candidates: [],
          approved: [],
        } as never,
        pool,
        secrets: [],
        metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
        horizon: testRunHorizon(Date.now() + 30_000, 60_000),
        maxDurationMs: 60_000,
        // Accelerated switch windows: keepalives arrive every 40ms, far inside both windows.
        turnTimeouts: { firstEventTimeoutMs: 300, idleTimeoutMs: 300, totalTimeoutMs: 2_500 },
        checkRunLimit: () => null,
        assertRunLimit: () => undefined,
      })
      const startedAt = Date.now()
      const actions = await driver(workerTurn())
      assert.equal(actions[0]?.tool, 'complete', 'backup #2 served the turn')
      assert.equal(primary.calls(), 1)
      assert.equal(scale.calls(), 1)
      assert.equal(paid.calls(), 0, 'the paid profile stays strictly last')

      const failover = events.find(e => e.kind === 'v9.option7.provider_failover')
      assert.equal(failover?.detail?.failureKind, 'stall_timeout')
      const stallMs = Number(failover?.detail?.attemptElapsedMs)
      assert.ok(
        stallMs < 1_500,
        `keepalives never hold the switch window open (stalled ${stallMs}ms)`,
      )
      checkPerfBudget({
        file: import.meta.filename,
        name: 'stall-failover',
        ms: Date.now() - startedAt,
        budgetMs: 4_000,
      })

      // Cross-cell quarantine: the next `selectProfilePool` skips the stalled primary, paid stays last.
      const row = privateModelProfiles(store).find(p => p.name === 'primary-fixture')
      assert.equal(row?.healthState, 'open')
      assert.ok(
        (row?.cooldownUntil ?? 0) - Date.now() > 50_000,
        'a 60s open cooldown, never a half-open probe',
      )
      assert.deepEqual(
        selectProfilePool(privateModelProfiles(store)).map(p => p.name),
        ['scale-backup-fixture', 'paid-last-fixture'],
      )

      // Sticky pin on the healthy backup keeps the conversation's KV prefix hot.
      const scaleId = pool.find(p => p.name === 'scale-backup-fixture')?.id
      const sessionKey = v9SessionKey(runId, 'asset_swarm', 'b_failover')
      assert.equal(runProviderCircuit(runId).getStickyProvider(sessionKey), scaleId)
      await driver({ ...workerTurn(), turn: 2 })
      assert.equal(primary.calls(), 1, 'the stalled primary receives no further turns')
      assert.equal(scale.calls(), 2)

      // Host-attested deadline credit for the discarded wait, reported as turn telemetry.
      const credit = events.find(e => e.kind === 'v9.option7.provider_stall_credit')
      assert.ok(credit, 'the discarded stall wait is credited')
      assert.equal(credit.detail?.creditedMs, credit.detail?.discardedAttemptMs)
      assert.ok(Number(credit.detail?.creditedMs) >= 250)
      assert.equal(credit.detail?.ceilingMs, 60_000)
      assert.equal(
        readTurnLlmCounters(actions)?.[PROVIDER_STALL_CREDIT_COUNTER],
        credit.detail?.creditedMs,
      )
    } finally {
      runAllRunDisposers(runId)
      store.close()
      await primary.close()
      await scale.close()
      await paid.close()
    }
  })

  test('a healthy primary credits 0ms (normal run budgets unchanged)', async () => {
    const primary = await startHealthyUpstream()
    const backup = await startHealthyUpstream()
    const runId = `run-no-credit-${randomUUID()}`
    const events: RecordedEvent[] = []
    const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
    try {
      await savePool(store, primary.baseUrl, backup.baseUrl, backup.baseUrl)
      const driver = createV9TurnDriver({
        storage: captureStore(store, events),
        signal: new AbortController().signal,
        run: {
          id: runId,
          projectId: 'project-no-credit',
          budgetUsd: 5,
          candidates: [],
          approved: [],
        } as never,
        pool: selectProfilePool(privateModelProfiles(store)),
        secrets: [],
        metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
        horizon: testRunHorizon(Date.now() + 30_000),
        turnTimeouts: { firstEventTimeoutMs: 1_000, idleTimeoutMs: 1_000, totalTimeoutMs: 2_500 },
        checkRunLimit: () => null,
        assertRunLimit: () => undefined,
      })
      const actions = await driver(workerTurn())
      assert.equal(actions[0]?.tool, 'complete')
      assert.equal(primary.calls(), 1)
      assert.equal(
        events.some(e => e.kind === 'v9.option7.provider_stall_credit'),
        false,
      )
      assert.equal(readTurnLlmCounters(actions)?.[PROVIDER_STALL_CREDIT_COUNTER], undefined)
    } finally {
      runAllRunDisposers(runId)
      store.close()
      await primary.close()
      await backup.close()
    }
  })
})
