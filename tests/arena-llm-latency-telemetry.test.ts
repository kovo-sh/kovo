/**
 * Arena per-cell LLM latency telemetry (`scripts/lib/arena-llm-latency.ts`): nearest-rank percentiles, the 10s stall
 * threshold, runtime back-pressure counters (429 / retry backoff), and a pure-numeric JSON round trip carrying no
 * prompt or response text.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ARENA_LLM_STALL_MS,
  createArenaLlmLatencyMeter,
  nearestRankPercentile,
  summarizeArenaLlmLatency,
} from '../scripts/lib/arena-llm-latency.ts'

describe('arena LLM latency telemetry', () => {
  it('nearest-rank percentiles over ascending samples; empty is all-zero', () => {
    const sorted = Array.from({ length: 20 }, (_, i) => (i + 1) * 100)
    assert.equal(nearestRankPercentile(sorted, 50), 1000)
    assert.equal(nearestRankPercentile(sorted, 95), 1900)
    assert.equal(nearestRankPercentile(sorted, 100), 2000)
    assert.equal(nearestRankPercentile([7], 95), 7)
    assert.equal(nearestRankPercentile([], 50), 0)
    assert.deepEqual(summarizeArenaLlmLatency([], {}), {
      llmCalls: 0,
      p50Ms: 0,
      p95Ms: 0,
      maxMs: 0,
      stallsOver10s: 0,
      rateLimit429Count: 0,
      governorWaitMs: 0,
      refusalCount: 0,
      contentFilterCount: 0,
      emptyResponseCount: 0,
      finishLengthCount: 0,
    })
  })

  it('counts stalls at the 10s threshold and reads 429 / backoff counters from the runtime', () => {
    const s = summarizeArenaLlmLatency([12_500.4, 250, ARENA_LLM_STALL_MS, 9_999, 40], {
      'llm.http_429': 3,
      'llm.retry_wait_ms': 4_200,
      'llm.calls': 99,
    })
    assert.deepEqual(s, {
      llmCalls: 5,
      p50Ms: 9_999,
      p95Ms: 12_500,
      maxMs: 12_500,
      stallsOver10s: 2,
      rateLimit429Count: 3,
      governorWaitMs: 4_200,
      refusalCount: 0,
      contentFilterCount: 0,
      emptyResponseCount: 0,
      finishLengthCount: 0,
    })
  })

  it('times successful and failing calls through the observing decorator; JSON is pure numbers', async () => {
    let clock = 0
    const meter = createArenaLlmLatencyMeter(() => clock)
    const durations = [300, 11_000, 50]
    let i = 0
    const port = {
      model: 'm',
      async complete(req: { prompt: string }): Promise<{ text: string }> {
        clock += durations[i++]!
        if (req.prompt === 'boom') throw new Error('upstream')
        return { text: `secret-output-${req.prompt}` }
      },
    }
    const wrapped = meter.wrap(port)
    assert.equal(wrapped.model, 'm')
    assert.deepEqual(await wrapped.complete({ prompt: 'secret-prompt' }), {
      text: 'secret-output-secret-prompt',
    })
    await assert.rejects(wrapped.complete({ prompt: 'boom' }), /upstream/)
    await wrapped.complete({ prompt: 'x' })
    const json = JSON.stringify(meter.snapshot({ 'llm.http_429': 1 }))
    assert.doesNotMatch(json, /secret|boom|upstream/)
    const back = JSON.parse(json) as Record<string, unknown>
    assert.deepEqual(back, {
      llmCalls: 3,
      p50Ms: 300,
      p95Ms: 11_000,
      maxMs: 11_000,
      stallsOver10s: 1,
      rateLimit429Count: 1,
      governorWaitMs: 0,
      refusalCount: 0,
      contentFilterCount: 0,
      emptyResponseCount: 0,
      finishLengthCount: 0,
    })
    for (const v of Object.values(back)) assert.equal(typeof v, 'number')
  })
})
