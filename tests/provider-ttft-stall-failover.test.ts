/**
 * TTFT (time-to-first-token) provider stall failover through the real v9 turn driver, real `EgressGateway` stream
 * transport, and the run-shared provider circuit (Rung-1 loopback, < 5s, accelerated switch windows).
 *
 *   - a primary that accepts the request but never answers a single byte (not even headers) trips the
 *     first-substantive-token watchdog, opens the run-shared circuit, and fails over to the backup with the exact
 *     same prompt bytes (`instructions` / `input` / `tools`: KV prefix preserved, nothing compacted or dropped);
 *   - a primary whose first token lands inside the window keeps streaming past it: never aborted mid-stream.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { after, test } from 'node:test'

import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { buildSseFrames, prepareCalls } from '../scripts/lib/synth-llm/wire.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-ttft-stall-failover-'))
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

/** Accelerated per-turn windows: TTFT 300ms, idle 400ms, total 3s. */
const TTFT_MS = 300
const TURN_TIMEOUTS = { firstEventTimeoutMs: TTFT_MS, idleTimeoutMs: 400, totalTimeoutMs: 3_000 }

type Json = Record<string, unknown>
type RawUpstream = {
  baseUrl: string
  bodies: Json[]
  close: () => Promise<void>
}

async function listenRaw(
  onRequest: (res: ServerResponse, bodies: Json[]) => void | Promise<void>,
): Promise<RawUpstream> {
  const bodies: Json[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')) as Json)
      void onRequest(res, bodies)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`,
    bodies,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

/** Reads the whole request, then never writes a byte: zero headers, zero tokens. */
const startSilentUpstream = (): Promise<RawUpstream> => listenRaw(() => undefined)

/** Streams the first text delta immediately, then one frame every `gapMs` (each gap < idle window). */
const startSlowStreamingUpstream = (gapMs: number): Promise<RawUpstream> =>
  listenRaw(async (res, bodies) => {
    const frames = buildSseFrames(
      {
        responseId: `resp_slow_${bodies.length}`,
        model: 'slow-model',
        text: 'reasoning about the target step by step',
        calls: prepareCalls([{ name: 'complete', arguments: { summary: 'slow ok' } }], 1),
        usage: { input: 20, output: 10, cached: 0 },
      },
      { deltaChunks: 6 },
    )
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
    const firstDelta = frames.findIndex(f => /^event: [^\n]*\.delta\n/.test(f))
    for (const f of frames.slice(0, firstDelta + 1)) res.write(f)
    for (const f of frames.slice(firstDelta + 1)) {
      await sleep(gapMs)
      if (res.destroyed) return
      res.write(f)
    }
    res.end()
  })

type RecordedEvent = { kind: string; detail: Json | undefined }

/** The real SQLite store with `event` / `recordLlmSpend` captured (the run row does not exist in this harness). */
function captureStore(store: Store, events: RecordedEvent[]): Store {
  return new Proxy(store, {
    get(target, prop) {
      if (prop === 'event') {
        return (_runId: string, kind: string, _message: string, detail?: Json) => {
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
      assetId: 'asset_ttft',
      title: 'asset_ttft',
      score: 50,
      routes: [],
      invariants: [],
      signals: [],
    } as never,
    branchId: 'b_ttft',
    turn: 1,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify the contract.' },
      { role: 'user', content: 'Prior finding: lead #7 is still open. Continue.' },
    ],
  }) as Option7TurnRequest

async function savePool(store: Store, primary: string, backup: string): Promise<void> {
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
  await save('ttft-primary-fixture', primary, 400)
  await save('ttft-backup-fixture', backup, 300)
}

function buildDriver(store: Store, runId: string, events: RecordedEvent[]) {
  const pool = selectProfilePool(privateModelProfiles(store))
  assert.deepEqual(
    pool.map(p => p.name),
    ['ttft-primary-fixture', 'ttft-backup-fixture'],
  )
  const driver = createV9TurnDriver({
    storage: captureStore(store, events),
    signal: new AbortController().signal,
    run: {
      id: runId,
      projectId: 'project-ttft',
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: testRunHorizon(Date.now() + 30_000, 60_000),
    maxDurationMs: 60_000,
    turnTimeouts: TURN_TIMEOUTS,
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  return { driver, pool }
}

/** The prompt-bearing request fields (the KV prefix); `model` / auth legitimately differ per profile. */
const promptBytes = (body: Readonly<Json>): string =>
  JSON.stringify({ instructions: body.instructions, input: body.input, tools: body.tools })

test('a primary silent before its first byte trips the TTFT watchdog and fails over with identical prompt bytes', async () => {
  const primary = await startSilentUpstream()
  const backup = await createMockResponsesServer({
    strategy: () => ({
      kind: 'tool_calls',
      calls: [{ name: 'complete', arguments: { summary: 'ok' } }],
    }),
  })
  const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
  const runId = `run-ttft-silent-${randomUUID()}`
  const events: RecordedEvent[] = []
  try {
    await savePool(store, primary.baseUrl, backup.baseUrl)
    const { driver, pool } = buildDriver(store, runId, events)
    const startedAt = Date.now()
    const actions = await driver(workerTurn())
    const elapsedMs = Date.now() - startedAt

    assert.equal(actions[0]?.tool, 'complete', 'the backup served the turn')
    assert.equal(primary.bodies.length, 1, 'the stalled primary saw exactly one attempt')
    const served = backup.telemetry.requests.filter(r => r.stream)
    assert.equal(served.length, 1)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'ttft-failover',
      ms: elapsedMs,
      budgetMs: 2_500,
    })

    // KV prefix preserved: the backup received byte-identical prompt fields (no compaction, rewrite, or drop).
    assert.equal(promptBytes(served[0]!.body), promptBytes(primary.bodies[0]!))
    assert.match(promptBytes(primary.bodies[0]!), /lead #7 is still open/)

    // Structured failover telemetry: the stall kind, the stalled attempt's wall clock, and the next route.
    const failover = events.find(e => e.kind === 'v9.option7.provider_failover')
    assert.ok(failover, 'a provider_failover event is recorded')
    assert.equal(failover.detail?.failureKind, 'stall_timeout')
    const stallMs = Number(failover.detail?.attemptElapsedMs)
    assert.ok(
      stallMs >= TTFT_MS - 50 && stallMs < 1_500,
      `stall clock ${stallMs}ms tracks the TTFT window`,
    )

    // One stall (no served-latency history to exceed) never cools the primary run-wide (load-aware circuit: two
    // independent stalls or one past the rolling p99), yet the session's sticky pin on the backup that served it and
    // the failback backoff keep the next turn on the backup.
    const primaryId = pool.find(p => p.name === 'ttft-primary-fixture')!.id
    assert.equal(runProviderCircuit(runId).getProviderState(primaryId), 'CLOSED')
    await driver({ ...workerTurn(), turn: 2 })
    assert.equal(
      primary.bodies.length,
      1,
      'the sticky backup pin routes the next turn straight to the backup',
    )

    // The discarded TTFT wait is credited back onto the run deadline.
    const credit = events.find(e => e.kind === 'v9.option7.provider_stall_credit')
    assert.ok(credit, 'the discarded stall wait is credited')
    assert.equal(credit.detail?.failureKind, 'stall_timeout')
    assert.ok(Number(credit.detail?.creditedMs) >= TTFT_MS - 50)
  } finally {
    runAllRunDisposers(runId)
    store.close()
    await primary.close()
    await backup.close()
  }
})

test('a primary whose first token lands inside the TTFT window is never aborted mid-stream past it', async () => {
  // 6 text deltas + tool-call frames at 70ms gaps: ~1.1s of streaming (>3x the TTFT window), every gap < idle 400ms.
  const primary = await startSlowStreamingUpstream(70)
  const backup = await createMockResponsesServer({
    strategy: () => ({
      kind: 'tool_calls',
      calls: [{ name: 'complete', arguments: { summary: 'backup' } }],
    }),
  })
  const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
  const runId = `run-ttft-slow-${randomUUID()}`
  const events: RecordedEvent[] = []
  try {
    await savePool(store, primary.baseUrl, backup.baseUrl)
    const { driver, pool } = buildDriver(store, runId, events)
    const startedAt = Date.now()
    const actions = await driver(workerTurn())
    const elapsedMs = Date.now() - startedAt

    assert.equal(actions[0]?.tool, 'complete')
    assert.equal(
      (actions[0] as { summary?: unknown } | undefined)?.summary,
      'slow ok',
      'the slow-streaming primary served the turn',
    )
    assert.ok(elapsedMs > TTFT_MS * 3, `the stream outlived the TTFT window (${elapsedMs}ms)`)
    assert.equal(primary.bodies.length, 1)
    assert.equal(
      backup.telemetry.requests.filter(r => r.stream).length,
      0,
      'no failover once tokens flow',
    )
    assert.equal(
      events.filter(e => e.kind === 'v9.option7.provider_failover').length,
      0,
      'no stall recorded for a streaming provider',
    )
    const primaryId = pool.find(p => p.name === 'ttft-primary-fixture')!.id
    assert.equal(runProviderCircuit(runId).getProviderState(primaryId), 'CLOSED')
  } finally {
    runAllRunDisposers(runId)
    store.close()
    await primary.close()
    await backup.close()
  }
})
