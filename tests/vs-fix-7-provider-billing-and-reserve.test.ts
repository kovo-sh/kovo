/**
 * Aborted-attempt cached-prefix billing, per-profile served-prefix tracking, and the smooth swarm deadline reserve
 * (Rung-1 loopback, < 5s).
 *
 * Forensic class:
 *   - an aborted / preempted attempt billed `requestBytes / 4` input tokens at the full uncached rate, so one stall
 *     preempting N sibling lanes charged the whole warm prompt N times and falsely tripped `budget_paused`;
 *   - the served-prompt map was keyed by conversation only, so a failover hop to a COLD backup profile inherited the
 *     primary's warm prefix (under-estimated prefill and under-billed its abort);
 *   - the swarm deadline reserve jumped from 0 to 15s at a 30s duration (halving a 30s run).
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
import { computeV9DeadlineMs } from '../src/server/engine/live-bootstrap.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { providerOptionsFor } from '../src/server/provider-runtime-policy.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
} from '../src/server/runtime/llm/model-settings.ts'
import { estimateAbortUsage } from '../src/server/runtime/llm/provider-core-options.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer, type MockResponsesServer } from './sim/mock-provider.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-abort-billing-reserve-'))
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

/** Uncached input rate (the profile schema maximum); cached input and output are free, so USD counts uncached tokens. */
const INPUT_COST_PER_MTOK = 500
const USD_PER_UNCACHED_TOKEN = INPUT_COST_PER_MTOK / 1_000_000

type Mode = 'serve' | 'stall'
type SwitchableUpstream = {
  baseUrl: string
  setMode: (mode: Mode) => void
  /** Outbound request byte lengths, in arrival order. */
  requestBytes: number[]
  close: () => Promise<void>
}

/** Front server: `serve` relays to a mock Responses server; `stall` holds the request without ever answering. */
async function startSwitchableUpstream(mock: MockResponsesServer): Promise<SwitchableUpstream> {
  let mode: Mode = 'serve'
  const requestBytes: number[] = []
  const held = new Set<ServerResponse>()
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const raw = Buffer.concat(chunks)
      requestBytes.push(raw.byteLength)
      if (mode === 'stall') {
        held.add(res)
        res.on('close', () => held.delete(res))
        return
      }
      void fetch(`${mock.baseUrl}/responses`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: raw,
      })
        .then(async upstream => {
          const body = Buffer.from(await upstream.arrayBuffer())
          res.writeHead(upstream.status, {
            'content-type': upstream.headers.get('content-type') ?? 'text/event-stream',
          })
          res.end(body)
        })
        .catch(() => res.destroy())
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`,
    setMode: next => {
      mode = next
    },
    requestBytes,
    close: async () => {
      for (const r of held) r.destroy()
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

type Spend = { usd: number; tokens: number }

/** The real SQLite store with `event` muted and `recordLlmSpend` captured per provider call. */
function captureStore(store: Store, spends: Spend[]): Store {
  return new Proxy(store, {
    get(target, prop) {
      if (prop === 'event') return () => undefined
      if (prop === 'recordLlmSpend') {
        return (_runId: string, spend: { usd: number; tokens: number }) => {
          spends.push({ usd: spend.usd, tokens: spend.tokens })
        }
      }
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
}

const workerTurn = (turn: number): Option7TurnRequest =>
  ({
    asset: {
      assetId: 'asset_billing',
      title: 'asset_billing',
      score: 50,
      routes: [],
      invariants: [],
      signals: [],
    } as never,
    branchId: 'b_billing',
    turn,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify the contract. '.repeat(200) },
      { role: 'user', content: `Go (turn ${turn}).` },
    ],
  }) as Option7TurnRequest

const toTokens = (usd: number): number => Math.round(usd / USD_PER_UNCACHED_TOKEN)

describe('aborted-attempt billing', () => {
  test('estimateAbortUsage bills the served prefix as cached, clamped to the prompt', () => {
    assert.deepEqual(estimateAbortUsage(4_000, undefined), {
      inputTokens: 1_000,
      cachedInputTokens: 0,
      outputTokens: 0,
    })
    assert.deepEqual(estimateAbortUsage(4_000, 700.9), {
      inputTokens: 1_000,
      cachedInputTokens: 700,
      outputTokens: 0,
    })
    assert.equal(estimateAbortUsage(4_000, 50_000).cachedInputTokens, 1_000)
    assert.equal(estimateAbortUsage(4_000, Number.NaN).cachedInputTokens, 0)
    assert.equal(estimateAbortUsage(0, 10).inputTokens, 1)
  })

  test('providerOptionsFor forwards the cached-prefix hint only when supplied', () => {
    const warm = providerOptionsFor('run-hint', 'tactical', 'worker', {
      estimatedCachedInputTokens: 512,
    })
    assert.equal(warm.estimatedCachedInputTokens, 512)
    const cold = providerOptionsFor('run-hint', 'tactical', 'worker', {})
    assert.equal('estimatedCachedInputTokens' in cold, false)
  })

  test('a warm stall bills its served prefix cached; the cold failover backup bills in full', async () => {
    const mock = await createMockResponsesServer({
      strategy: () => ({
        kind: 'tool_calls',
        calls: [{ name: 'complete', arguments: { summary: 'ok' } }],
      }),
    })
    const warm = await startSwitchableUpstream(mock)
    const cold = await startSwitchableUpstream(mock)
    const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
    const runId = `run-abort-billing-${randomUUID()}`
    const spends: Spend[] = []
    try {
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
            inputCostPerMtok: INPUT_COST_PER_MTOK,
            cachedInputCostPerMtok: 0,
            outputCostPerMtok: 0,
          },
          store,
          { skipConnectionCheck: true },
        )
      await save('warm-first-fixture', warm.baseUrl, 400)
      await save('cold-backup-fixture', cold.baseUrl, 300)
      const pool = selectProfilePool(privateModelProfiles(store))
      assert.deepEqual(
        pool.map(p => p.name),
        ['warm-first-fixture', 'cold-backup-fixture'],
      )
      const driver = createV9TurnDriver({
        storage: captureStore(store, spends),
        signal: new AbortController().signal,
        run: {
          id: runId,
          projectId: 'project-abort-billing',
          budgetUsd: 50,
          candidates: [],
          approved: [],
        } as never,
        pool,
        secrets: [],
        metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
        horizon: testRunHorizon(Date.now() + 30_000, 60_000),
        maxDurationMs: 60_000,
        turnTimeouts: { firstEventTimeoutMs: 250, idleTimeoutMs: 250, totalTimeoutMs: 2_000 },
        checkRunLimit: () => null,
        assertRunLimit: () => undefined,
      })

      // Turn 1: the first profile serves, warming ITS prefix for this conversation.
      const served = await driver(workerTurn(1))
      assert.equal(served[0]?.tool, 'complete')
      assert.equal(spends.length, 1)

      // Turn 2: both profiles stall before any response (no usage frame) -> two abort estimates.
      warm.setMode('stall')
      cold.setMode('stall')
      await driver(workerTurn(2)).catch(() => undefined)
      assert.equal(warm.requestBytes.length, 2)
      assert.equal(cold.requestBytes.length, 1)
      const [warmAbort, coldAbort] = spends.slice(1)
      assert.ok(
        warmAbort && coldAbort,
        `two abort estimates were billed (${JSON.stringify(spends)})`,
      )

      const warmPrompt = estimateAbortUsage(warm.requestBytes[1]!, undefined).inputTokens
      assert.equal(warmAbort.tokens, warmPrompt)
      const warmUncached = toTokens(warmAbort.usd)
      assert.ok(
        warmUncached < warmPrompt / 2,
        `the warm profile's served prefix bills cached (${warmUncached}/${warmPrompt} uncached)`,
      )

      const coldPrompt = estimateAbortUsage(cold.requestBytes[0]!, undefined).inputTokens
      assert.equal(coldAbort.tokens, coldPrompt)
      assert.equal(
        toTokens(coldAbort.usd),
        coldPrompt,
        'a cold failover backup never inherits the other profile prefix',
      )
    } finally {
      runAllRunDisposers(runId)
      store.close()
      await warm.close()
      await cold.close()
      await mock.close()
    }
  })
})

describe('smooth swarm deadline reserve', () => {
  test('reserve = min(15s, 10% of duration): no 30s cliff, long runs unchanged', () => {
    const t0 = 1_000_000
    const windowMs = (durationMs: number) => computeV9DeadlineMs(t0, durationMs) - t0
    assert.equal(windowMs(29_999), 27_000)
    assert.equal(windowMs(30_000), 27_000)
    assert.equal(windowMs(60_000), 54_000)
    assert.equal(windowMs(150_000), 135_000)
    assert.equal(windowMs(600_000), 585_000)
    assert.equal(windowMs(Number.NaN), 30 * 60_000 - 15_000)
    let previous = 0
    for (let d = 1_000; d <= 200_000; d += 1_000) {
      const w = windowMs(d)
      assert.ok(w > previous, `the working window grows monotonically (${d}ms -> ${w}ms)`)
      previous = w
    }
  })
})
