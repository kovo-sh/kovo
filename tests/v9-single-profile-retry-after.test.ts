/**
 * FO-1 single-profile Retry-After (`< 5s`, 127.0.0.1 Synth-LLM loopback): with ONE profile the v9 driver re-sends the
 * same turn to the same profile, so it must honor the provider's `Retry-After` (clamped by
 * `computeProviderRetryBackoffMs` and the run deadline) instead of re-hitting a rate-limited endpoint immediately.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { createSynthTurnDriver } from './helpers/synth-turn-driver.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const req: Option7TurnRequest = {
  asset: {
    assetId: 'asset_a',
    title: 'asset_a',
    score: 50,
    routes: [],
    invariants: [],
    signals: [],
  } as never,
  branchId: 'b1',
  turn: 1,
  toolNames: [],
  messages: [
    { role: 'system', content: 'Verify the contract.' },
    { role: 'user', content: 'Go.' },
  ],
} as Option7TurnRequest

/** First request: HTTP 429 with a structured rate-limit body + `Retry-After: <seconds>`; then a plain reply. */
function rateLimitedOnce(seconds: number, arrivals: number[]): SynthPolicy {
  return {
    id: 'scripted',
    plan: () => {
      arrivals.push(Date.now())
      return arrivals.length === 1
        ? {
            kind: 'text',
            text: 'never delivered',
            label: '429',
            faults: { http: { kind: 'http_429', retryAfter: 'numeric', seconds } },
          }
        : { kind: 'text', text: 'served after retry', label: 'ok' }
    },
  }
}

test('a single-profile 429 waits out Retry-After before re-sending to the same profile', async () => {
  const server = await createSynthLlmServer()
  const runId = 'run-single-retry-after'
  const arrivals: number[] = []
  try {
    server.registerSession('only', { policy: rateLimitedOnce(1, arrivals), seed: 1 })
    const { driver, events } = createSynthTurnDriver({ runId, server, sessions: [{ sid: 'only' }] })
    const actions = await driver(req)
    assert.equal((actions[0] as { summary?: unknown }).summary, 'served after retry')
    assert.equal(arrivals.length, 2)
    const gapMs = arrivals[1]! - arrivals[0]!
    assert.ok(gapMs >= 900, `the retry honored Retry-After (gap ${gapMs}ms)`)
    const wait = events.find(e => e.kind === 'v9.option7.provider_retry_after')
    assert.equal(wait?.detail?.retryAfterMs, 1000)
    assert.equal(
      wait?.detail?.failureKind,
      'rate_limited',
      'a structured rate-limit body is never reclassified as quota',
    )
  } finally {
    runAllRunDisposers(runId)
    await server.close()
  }
})

test('the Retry-After wait is clamped to the run deadline', async () => {
  const server = await createSynthLlmServer()
  const runId = 'run-single-retry-after-clamped'
  const arrivals: number[] = []
  try {
    server.registerSession('only', { policy: rateLimitedOnce(3600, arrivals), seed: 1 })
    const started = Date.now()
    const { driver, events } = createSynthTurnDriver({
      runId,
      server,
      sessions: [{ sid: 'only' }],
      deadlineMs: started + 1_200,
    })
    await driver(req).catch(() => [])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'the-retry-after-wait-is-clamped',
      ms: Date.now() - started,
      budgetMs: 3_000,
    })
    const wait = events.find(e => e.kind === 'v9.option7.provider_retry_after')
    assert.equal(wait?.detail?.retryAfterMs, 3_600_000)
    assert.ok(
      Number(wait?.detail?.waitMs) <= 1_200,
      `wait clamped (${String(wait?.detail?.waitMs)}ms)`,
    )
  } finally {
    runAllRunDisposers(runId)
    await server.close()
  }
})
