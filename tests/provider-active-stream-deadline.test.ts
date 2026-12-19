/**
 * Active-streaming provider deadline (`PROVIDER_ACTIVE_STREAM_DEADLINE_BOUNDS`).
 *
 * A healthy stream that keeps emitting substantive frames runs past its pre-stream `totalTimeoutMs` (the deadline
 * extends to the active-stream total once output flows), while genuine first-event and idle stalls, and a
 * keepalive-only stream that never produces output, still fail over promptly. The live v9 driver's hard guard extends
 * with the stream, so a single-profile turn streaming past its total is served once (no stall, no re-send).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import {
  PROVIDER_ACTIVE_STREAM_DEADLINE_BOUNDS,
  resolveActiveStreamTotalTimeoutMs,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  createV9TurnDriver,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
} from '../src/server/runtime/llm/model-settings.ts'
import { provider } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-active-stream-deadline-'))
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

const providerKey = 'inert-provider-fixture-key-active-stream-1357'

function sse(event: Record<string, unknown>): string {
  return `data: ${JSON.stringify(event)}\n\n`
}

type Behavior = 'slow_stream' | 'keepalive_only' | 'one_delta_then_silent' | 'silent'

/** Writes `ticks` text deltas `tickMs` apart, then a completed response. */
function streamSlowly(res: ServerResponse, ticks: number, tickMs: number): void {
  res.write(sse({ type: 'response.created', response: { id: 'resp_a', status: 'in_progress' } }))
  res.write(
    sse({
      type: 'response.output_item.added',
      output_index: 0,
      item: { id: 'msg_1', type: 'message', role: 'assistant', status: 'in_progress', content: [] },
    }),
  )
  let sent = 0
  const text: string[] = []
  const timer = setInterval(() => {
    if (res.destroyed) return void clearInterval(timer)
    if (sent < ticks) {
      const delta = `part-${sent} `
      text.push(delta)
      res.write(
        sse({ type: 'response.output_text.delta', output_index: 0, content_index: 0, delta }),
      )
      sent += 1
      return
    }
    clearInterval(timer)
    const message = {
      id: 'msg_1',
      type: 'message',
      role: 'assistant',
      status: 'completed',
      content: [{ type: 'output_text', text: text.join(''), annotations: [] }],
    }
    res.write(sse({ type: 'response.output_item.done', output_index: 0, item: message }))
    res.write(
      sse({
        type: 'response.completed',
        response: {
          id: 'resp_a',
          status: 'completed',
          output: [message],
          usage: { input_tokens: 20, output_tokens: 10 },
        },
      }),
    )
    res.end('data: [DONE]\n\n')
  }, tickMs)
  timer.unref?.()
}

async function startUpstream(behavior: Behavior, ticks = 12, tickMs = 100) {
  let requests = 0
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      requests += 1
      if (behavior === 'silent') return
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.flushHeaders()
      if (behavior === 'slow_stream') return streamSlowly(res, ticks, tickMs)
      if (behavior === 'one_delta_then_silent') {
        res.write(
          sse({
            type: 'response.output_text.delta',
            output_index: 0,
            content_index: 0,
            delta: 'x',
          }),
        )
        return
      }
      const keepalive = setInterval(() => {
        if (res.destroyed) return void clearInterval(keepalive)
        res.write(
          sse({ type: 'response.created', response: { id: 'resp_k', status: 'in_progress' } }),
        )
      }, 50)
      keepalive.unref?.()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`,
    requests: () => requests,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

async function streamOnce(
  behavior: Behavior,
  timeouts: { firstEventMs: number; idleMs: number; totalMs: number },
) {
  const upstream = await startUpstream(behavior)
  const phases: (string | undefined)[] = []
  try {
    const { models, model } = provider(
      {
        endpoint: upstream.baseUrl,
        model: 'mock-active-stream',
        protocol: 'responses',
        key: providerKey,
      },
      'worker-investigation',
      {
        timeouts: { kind: 'explicit', ...timeouts },
        onTelemetry: ev => void phases.push(ev.stallPhase),
      },
    )
    const startedAt = Date.now()
    const stream = models.stream(model, {
      systemPrompt: 'Stream.',
      messages: [{ role: 'user', content: 'Go.', timestamp: Date.now() }],
    })
    for await (const _ev of stream) {
      /* consume */
    }
    const result = await stream.result()
    return { result, elapsedMs: Date.now() - startedAt, phases }
  } finally {
    await upstream.close()
  }
}

test('registered active-stream total: 900s, never below the pre-stream total', () => {
  assert.equal(PROVIDER_ACTIVE_STREAM_DEADLINE_BOUNDS.activeStreamTotalTimeoutMs, 900_000)
  assert.equal(resolveActiveStreamTotalTimeoutMs(45_000), 900_000)
  assert.equal(resolveActiveStreamTotalTimeoutMs(1_200_000), 1_200_000)
})

test('an actively streaming response completes well past its pre-stream totalTimeoutMs', async () => {
  const { result, elapsedMs, phases } = await streamOnce('slow_stream', {
    firstEventMs: 500,
    idleMs: 400,
    totalMs: 300,
  })
  assert.equal(result.stopReason, 'stop', `unexpected ${result.stopReason}: ${result.errorMessage}`)
  assert.ok(elapsedMs > 900, `streamed past the old 300ms total (${elapsedMs}ms)`)
  assert.deepEqual(phases.filter(Boolean), [], 'no llm.stall.* phase recorded')
})

test('a keepalive-only stream (no substantive output) still hits the pre-stream deadline promptly', async () => {
  const { result, elapsedMs, phases } = await streamOnce('keepalive_only', {
    firstEventMs: 5_000,
    idleMs: 5_000,
    totalMs: 300,
  })
  assert.equal(result.stopReason, 'error')
  checkPerfBudget({
    file: import.meta.filename,
    name: 'keepalive_only_deadline',
    ms: elapsedMs,
    budgetMs: 2_000,
  })
  assert.deepEqual(phases.filter(Boolean), ['deadline'])
})

test('a stream that goes idle after output still fails over at the tight idle window', async () => {
  const { result, elapsedMs, phases } = await streamOnce('one_delta_then_silent', {
    firstEventMs: 500,
    idleMs: 250,
    totalMs: 300,
  })
  assert.equal(result.stopReason, 'error')
  checkPerfBudget({
    file: import.meta.filename,
    name: 'idle_watchdog',
    ms: elapsedMs,
    budgetMs: 2_000,
  })
  assert.deepEqual(phases.filter(Boolean), ['idle'])
})

test('a silent upstream still fails over at the tight first-event window', async () => {
  const { result, elapsedMs, phases } = await streamOnce('silent', {
    firstEventMs: 200,
    idleMs: 5_000,
    totalMs: 5_000,
  })
  assert.equal(result.stopReason, 'error')
  checkPerfBudget({
    file: import.meta.filename,
    name: 'first_event_watchdog',
    ms: elapsedMs,
    budgetMs: 2_000,
  })
  assert.deepEqual(phases.filter(Boolean), ['first_event'])
})

const workerTurn: Option7TurnRequest = {
  asset: {
    assetId: 'asset_stream',
    title: 'asset_stream',
    score: 50,
    routes: [],
    invariants: [],
    signals: [],
  } as never,
  branchId: 'b_stream',
  turn: 1,
  toolNames: ['bash'],
  messages: [
    { role: 'system', content: 'Verify the contract.' },
    { role: 'user', content: 'Continue with lead #1.' },
  ],
} as Option7TurnRequest

test('live driver: the hard guard extends with an active stream (served once past the turn total)', async () => {
  const upstream = await startUpstream('slow_stream', 14, 100)
  const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
  const runId = `run-active-stream-${randomUUID()}`
  try {
    await saveModelProfile(
      {
        name: 'active-stream-fixture',
        endpoint: upstream.baseUrl,
        model: 'active-stream-model',
        protocol: 'responses',
        key: `sk-active-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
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
    const events: string[] = []
    const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
    const storage = new Proxy(store, {
      get(target, prop) {
        if (prop === 'event') return (_r: string, kind: string) => void events.push(kind)
        if (prop === 'recordLlmSpend') return () => undefined
        const value = Reflect.get(target, prop, target) as unknown
        return typeof value === 'function'
          ? (value as (...a: unknown[]) => unknown).bind(target)
          : value
      },
    })
    const driver = createV9TurnDriver({
      storage,
      signal: new AbortController().signal,
      run: {
        id: runId,
        projectId: 'project-active-stream',
        budgetUsd: 5,
        candidates: [],
        approved: [],
      } as never,
      pool: selectProfilePool(privateModelProfiles(store)),
      secrets: [],
      metrics,
      horizon: testRunHorizon(Date.now() + 30_000, 60_000),
      maxDurationMs: 60_000,
      turnTimeouts: { firstEventTimeoutMs: 500, idleTimeoutMs: 400, totalTimeoutMs: 400 },
      checkRunLimit: () => null,
      assertRunLimit: () => undefined,
    })
    const startedAt = Date.now()
    await driver(workerTurn)
    assert.ok(Date.now() - startedAt > 1_000, 'the turn streamed past its 400ms total')
    assert.equal(upstream.requests(), 1, 'served once: no stall, no re-send')
    assert.equal(metrics.terminationReason, 'completed')
  } finally {
    runAllRunDisposers(runId)
    store.close()
    await upstream.close()
  }
})
