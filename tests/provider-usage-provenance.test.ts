/**
 * Provider usage provenance: measured vs estimated provider usage provenance, the `LlmStallPhase` ADT, and per-turn
 * `workerId` / `ttftMs` capture.
 *
 * Pins that host-estimated usage (an attempt stalled / aborted before a usage frame) never enters measured token
 * totals or cache-hit-rate denominators, that every stall names its watchdog phase (`llm.stall.<phase>`), that waste
 * USD surfaces as `llm.retry_stall_waste_micro_usd`, and that the call's attested session key + time-to-first-token
 * reach `recordTurnContext`. Drives the real `providerPool` through the fetch seam (loopback, no network).
 */
import assert from 'node:assert/strict'
import { afterEach, describe, test } from 'node:test'

import {
  LLM_COUNTERS,
  LLM_STALL_COUNTERS,
  type LlmStallPhase,
} from '../src/server/core/ports/llm-telemetry.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { createTelemetryEmitter } from '../src/server/runtime/llm/provider-core-options.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import {
  disposeRunTokenTelemetry,
  recordProviderUsageTelemetry,
  type ProviderUsageTelemetryInput,
} from '../src/server/runtime/llm/token-telemetry.ts'
import { measuredRunTelemetry, nonZeroRunLlmCounters } from './helpers/run-telemetry.ts'

const runIds: string[] = []
const track = (runId: string): string => {
  runIds.push(runId)
  return runId
}
afterEach(() => {
  for (const id of runIds.splice(0)) disposeRunTokenTelemetry(id)
})

function profile(): ResolvedModelProfile {
  return {
    id: 'prof-ch1',
    name: 'Pool CH1',
    endpoint: 'https://llm-ch1.invalid/v1',
    model: 'model-ch1',
    protocol: 'chat-completions',
    key: 'sk-ch1-fixture-key-0001',
    priority: 100,
    enabled: true,
    contextWindow: 131_072,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 1,
    cachedInputCostPerMtok: 0.1,
    outputCostPerMtok: 2,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

const frame = (f: Record<string, unknown>): string => `data: ${JSON.stringify(f)}\n\n`
const chatChunk = (content: string, finish: string | null) => ({
  id: 'c',
  object: 'chat.completion.chunk',
  choices: [{ index: 0, delta: { role: 'assistant', content }, finish_reason: finish }],
})
const usageFrame = {
  id: 'c',
  object: 'chat.completion.chunk',
  choices: [],
  usage: {
    prompt_tokens: 1_000,
    completion_tokens: 5,
    prompt_tokens_details: { cached_tokens: 800 },
  },
}

/** One SSE chunk, then silence until the attempt's fetch signal aborts (an idle stall mid-body). */
const chunkThenSilence: typeof fetch = async (_url, init) => {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(frame(chatChunk('partial', null))))
      init?.signal?.addEventListener('abort', () => controller.error(init.signal?.reason), {
        once: true,
      })
    },
  })
  return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } })
}

/** No response at all until the attempt's fetch signal aborts (a first-event stall). */
const hangUntilAborted: typeof fetch = (_url, init) =>
  new Promise<Response>((_resolve, reject) => {
    init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true })
  })

async function runTurn(runId: string, fetchStub: typeof fetch, sessionId?: string) {
  const events: ProviderUsageTelemetryInput[] = []
  const { models, model } = providerPool(
    [profile()],
    'worker-investigation',
    {
      runId: track(runId),
      timeouts: { kind: 'explicit', firstEventMs: 150, idleMs: 100, totalMs: 4_000 },
      maxTransportRetries: 0,
      onTelemetry: e => events.push(e),
    },
    { fetch: fetchStub },
  )
  const stream = models.stream(
    model,
    {
      systemPrompt: 'loopback',
      messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }],
      tools: [],
    },
    sessionId ? { sessionId } : undefined,
  )
  try {
    for await (const _event of stream) {
      /* drain */
    }
    await stream.result()
  } catch (err) {
    // A stalled pool attempt surfaces as a typed provider failure; telemetry is what this file pins.
    assert.equal((err as { kind?: unknown }).kind, 'stall', `unexpected failure: ${String(err)}`)
  }
  return events
}

describe('provider usage provenance', () => {
  test('LlmStallPhase maps exhaustively onto llm.stall.<phase> counter keys', () => {
    const phases: LlmStallPhase[] = ['first_event', 'idle', 'deadline']
    assert.deepEqual(Object.keys(LLM_STALL_COUNTERS).sort(), [...phases].sort())
    for (const phase of phases) assert.equal(LLM_STALL_COUNTERS[phase], `llm.stall.${phase}`)
    assert.equal(LLM_COUNTERS.retryStallWasteMicroUsd, 'llm.retry_stall_waste_micro_usd')
  })

  test('estimated usage is billed but never enters measured totals or the cache-hit-rate denominator', () => {
    const runId = track('run-provenance-provenance-math')
    recordProviderUsageTelemetry({
      runId,
      inputTokens: 1_000,
      cachedInputTokens: 800,
      outputTokens: 10,
      costUsd: 0.25,
      usageProvenance: 'measured',
      outcome: 'ok',
    })
    recordProviderUsageTelemetry({
      runId,
      inputTokens: 4_000,
      cachedInputTokens: 0,
      outputTokens: 3,
      costUsd: 0.5,
      usageProvenance: 'estimated',
      outcome: 'stalled',
      stallPhase: 'idle',
    })
    const s = measuredRunTelemetry(runId)
    assert.equal(
      s.cacheHitRate,
      0.8,
      'estimated uncached prompt tokens must not dilute the measured hit rate',
    )
    assert.deepEqual(
      [s.inputTokens, s.cachedInputTokens, s.uncachedInputTokens, s.outputTokens],
      [1_000, 800, 200, 10],
    )
    assert.deepEqual(s.estimatedUsage, {
      attempts: 1,
      inputTokens: 4_000,
      cachedInputTokens: 0,
      outputTokens: 3,
    })
    assert.equal(s.totalCostUsd, 0.75, 'estimated attempts still bill')
    assert.equal(s.retryStallWasteUsd, 0.5)
    assert.deepEqual([s.providerCalls, s.providerStalls], [2, 1])
    assert.deepEqual(s.stallPhases, { first_event: 0, idle: 1, deadline: 0 })
    const counters = nonZeroRunLlmCounters(runId)
    assert.equal(counters[LLM_STALL_COUNTERS.idle], 1)
    assert.equal(
      counters[LLM_STALL_COUNTERS.first_event],
      undefined,
      'zero stall phases stay absent',
    )
    assert.equal(counters[LLM_COUNTERS.retryStallWasteMicroUsd], 500_000)
  })

  test('the emitter threads workerId + ttftMs into recordTurnContext for measured usage only', () => {
    const runId = track('run-provenance-turn-context')
    const emit = createTelemetryEmitter({ runId }, { workerId: 'worker-a', profileId: 'prof-x' })
    assert.ok(emit)
    emit({
      inputTokens: 1_000,
      cachedInputTokens: 500,
      outputTokens: 4,
      usageProvenance: 'measured',
      ttftMs: 42,
    })
    emit({ inputTokens: 9_000, outputTokens: 1, usageProvenance: 'estimated', ttftMs: 7 })
    const s = measuredRunTelemetry(runId)
    assert.deepEqual(Object.keys(s.workerBuckets), ['worker-a'])
    assert.equal(
      s.workerBuckets['worker-a']!.turns,
      1,
      'estimated attempts never count as worker turns',
    )
    assert.equal(s.workerBuckets['worker-a']!.cacheHitRate, 0.5)
    assert.equal(s.turnContext.turns, 1)
    assert.equal(s.turnContext.buckets['0-64K'].avgTtftMs, 42)
    assert.equal(s.turnContext.buckets['0-64K'].maxTtftMs, 42)
  })

  test('a completed stream records measured usage with the attested session key and TTFT', async () => {
    const runId = 'run-provenance-measured-stream'
    const events = await runTurn(
      runId,
      async () =>
        new Response(frame(chatChunk('ok', 'stop')) + frame(usageFrame) + 'data: [DONE]\n\n', {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        }),
      'worker-7',
    )
    const usage = events.filter(e => (e.inputTokens ?? 0) > 0)
    assert.equal(usage.length, 1)
    assert.equal(usage[0]!.usageProvenance, 'measured')
    assert.equal(usage[0]!.workerId, 'worker-7')
    assert.equal(usage[0]!.stallPhase, undefined)
    assert.ok(
      typeof usage[0]!.ttftMs === 'number' && usage[0]!.ttftMs >= 0,
      `ttftMs=${usage[0]!.ttftMs}`,
    )
    const s = measuredRunTelemetry(runId)
    assert.equal(s.cacheHitRate, 0.8)
    assert.equal(s.workerBuckets['worker-7']?.cachedInputTokens, 800)
    assert.equal(s.turnContext.turns, 1)
    assert.ok(s.estimatedUsage.attempts === 0)
  })

  test('an idle stall mid-body is tagged estimated + idle and stays out of measured cache math', async () => {
    const runId = 'run-provenance-idle-stall'
    const events = await runTurn(runId, chunkThenSilence, 'worker-8')
    const stalls = events.filter(e => e.outcome === 'stalled')
    assert.ok(stalls.length >= 1, `expected a stalled attempt, got ${JSON.stringify(events)}`)
    for (const e of stalls) {
      assert.equal(e.stallPhase, 'idle')
      assert.equal(e.usageProvenance, 'estimated')
      assert.equal(e.workerId, 'worker-8')
      assert.ok(typeof e.ttftMs === 'number', 'the substantive first chunk stamps TTFT')
    }
    const s = measuredRunTelemetry(runId)
    assert.deepEqual(
      [s.inputTokens, s.cachedInputTokens, s.uncachedInputTokens, s.cacheHitRate],
      [0, 0, 0, 0],
    )
    assert.equal(s.estimatedUsage.attempts, stalls.length)
    assert.ok(s.estimatedUsage.inputTokens > 0 && s.estimatedUsage.outputTokens > 0)
    assert.equal(s.stallPhases.idle, stalls.length)
    assert.equal(s.turnContext.turns, 0, 'estimated attempts never feed turn buckets')
    const counters = nonZeroRunLlmCounters(runId)
    assert.equal(counters[LLM_STALL_COUNTERS.idle], stalls.length)
    assert.ok(
      (counters[LLM_COUNTERS.retryStallWasteMicroUsd] ?? 0) > 0,
      'stall spend surfaces as waste',
    )
  })

  test('a first-event stall names the first_event phase', async () => {
    const runId = 'run-provenance-first-event-stall'
    const events = await runTurn(runId, hangUntilAborted)
    const stalls = events.filter(e => e.outcome === 'stalled')
    assert.ok(stalls.length >= 1, `expected a stalled attempt, got ${JSON.stringify(events)}`)
    for (const e of stalls) assert.equal(e.stallPhase, 'first_event')
    const s = measuredRunTelemetry(runId)
    assert.equal(s.stallPhases.first_event, stalls.length)
    assert.equal(s.stallPhases.idle + s.stallPhases.deadline, 0)
  })
})
