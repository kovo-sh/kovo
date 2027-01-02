/**
 * Multi-profile `providerPool` failover when siblings sit in a transient circuit-breaker cooldown.
 *
 * Forensic class: a 4-profile pool (400 -> 350 -> 300 -> 200) failed a whole logical call after 1–2 profiles
 * because the cooling siblings were dropped from the call's candidate list and never revisited. The pool now walks
 * every routable profile in priority order and, when all of them fail transiently while a sibling cools down,
 * sleeps (abortable, bounded by `LLM_POOL_COOLDOWN_WAIT_BOUNDS`) until the soonest sibling recovers and re-routes.
 * All-hard (auth / quota) pools, aborted calls, and recoveries past the wait budget still fail fast.
 *
 * Purely behavioral: every assertion observes which profile the pool actually hit via the injected `fetch` seam.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { LLM_POOL_COOLDOWN_WAIT_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderFailureError,
  providerPool,
  type ProviderOptions,
} from '../src/server/runtime/llm/provider.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

let nextPort = 19_400
/** Unique ids per test: the AIMD governor and circuit state are keyed by profile id process-wide. */
function makeProfile(
  label: string,
  priority: number,
  overrides: Partial<ResolvedModelProfile> = {},
): ResolvedModelProfile {
  const port = nextPort++
  return {
    id: `cooldown-${label}-${port}`,
    name: `Cooldown ${label}`,
    endpoint: `http://127.0.0.1:${port}/v1`,
    model: 'cooldown-model',
    protocol: 'responses',
    key: `cooldown-key-${label}-${port}-123456`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...overrides,
  }
}

/** A persisted transient breaker cooldown expiring `ms` from now. */
const coolingFor = (ms: number): Partial<ResolvedModelProfile> => ({
  healthState: 'open',
  cooldownUntil: Date.now() + ms,
})

function okSse(text: string): string {
  const events: Record<string, unknown>[] = [
    { type: 'response.created', response: { id: 'resp_cd', status: 'in_progress' } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        type: 'message',
        id: 'msg_cd',
        role: 'assistant',
        content: [],
        status: 'in_progress',
      },
    },
    { type: 'response.output_text.delta', output_index: 0, delta: text },
    {
      type: 'response.completed',
      response: {
        id: 'resp_cd',
        status: 'completed',
        output: [
          {
            type: 'message',
            id: 'msg_cd',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text }],
          },
        ],
        usage: { input_tokens: 10, output_tokens: 2 },
      },
    },
  ]
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

/** `ok` = 200 stream; `stall` = no response until the attempt aborts; else an HTTP error status. */
type Reply = 'ok' | 'stall' | { status: number; retryAfter?: string }

/** Scripted upstream: `plan[profileId]` replies are consumed per request (falls back to `'ok'`). */
function harness(
  profiles: readonly ResolvedModelProfile[],
  plan: Record<string, Reply[]>,
  extra: Partial<ProviderOptions> = {},
) {
  const hits: string[] = []
  const byPort = new Map(profiles.map(p => [new URL(p.endpoint).port, p.id]))
  const fetchStub: typeof fetch = async (input, init) => {
    const url = new URL(
      typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
    )
    const id = byPort.get(url.port) ?? 'unknown'
    hits.push(id)
    const reply = plan[id]?.shift() ?? 'ok'
    if (reply === 'ok') {
      return new Response(okSse(`from-${id}`), {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      })
    }
    if (reply === 'stall') {
      return new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal
        if (signal?.aborted) return reject(signal.reason)
        signal?.addEventListener('abort', () => reject(signal.reason), { once: true })
      })
    }
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (reply.retryAfter !== undefined) headers['retry-after'] = reply.retryAfter
    return new Response(JSON.stringify({ error: { message: `scripted status ${reply.status}` } }), {
      status: reply.status,
      headers,
    })
  }
  const { models, model } = providerPool(
    profiles,
    'provider-core-pool-cooldown-failover',
    {
      timeouts: { kind: 'explicit', firstEventMs: 150, idleMs: 2_000, totalMs: 4_000 },
      maxTransportRetries: 0,
      transportRetryBaseMs: 1,
      ...extra,
    },
    { fetch: fetchStub },
  )
  const turn = async () => {
    const stream = models.stream(model, {
      systemPrompt: 'Cooldown failover behavioral test.',
      messages: [{ role: 'user', content: 'hello', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _ev of stream) {
      /* drain */
    }
    return stream.result()
  }
  return { hits, turn }
}

const servedText = (res: Awaited<ReturnType<ReturnType<typeof harness>['turn']>>): string =>
  res.content.map(part => (part.type === 'text' ? part.text : '')).join('')

describe('providerPool sibling-cooldown failover', () => {
  test('waits for the soonest cooling sibling instead of failing after the one routable profile 429s', async () => {
    const azure = makeProfile('azure', 400, coolingFor(120))
    const openscale = makeProfile('openscale', 350, coolingFor(80))
    const morph = makeProfile('morph', 300, coolingFor(80))
    const openrouter = makeProfile('openrouter', 200)
    const { hits, turn } = harness([azure, openscale, morph, openrouter], {
      [openrouter.id]: [{ status: 429, retryAfter: '1' }],
    })

    const started = Date.now()
    const res = await turn()
    const elapsedMs = Date.now() - started

    assert.equal(res.stopReason, 'stop')
    assert.equal(servedText(res), `from-${openscale.id}`)
    assert.deepEqual(hits, [openrouter.id, openscale.id], 'retries the soonest-recovered sibling')
    assert.ok(elapsedMs >= 50, `slept until the sibling cooldown expired (${elapsedMs}ms)`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'soonest-sibling-recovery',
      ms: elapsedMs,
      budgetMs: 2_000,
    })
  })

  test('walks every remaining healthy profile in priority order after stall_timeout and rate_limited', async () => {
    const p1 = makeProfile('p1', 400)
    const p2 = makeProfile('p2', 350)
    const p3 = makeProfile('p3', 300)
    const p4 = makeProfile('p4', 200)
    const { hits, turn } = harness([p4, p2, p1, p3], {
      [p1.id]: ['stall'],
      [p2.id]: [{ status: 429, retryAfter: '1' }],
      [p3.id]: [{ status: 503 }],
    })

    const res = await turn()

    assert.equal(res.stopReason, 'stop')
    assert.equal(servedText(res), `from-${p4.id}`)
    assert.deepEqual(hits, [p1.id, p2.id, p3.id, p4.id])
  })

  test('auth / quota failures on every pool profile fail fast (no non-hard sibling to wait for)', async () => {
    const a = makeProfile('auth-a', 350)
    const q = makeProfile('quota', 300)
    const b = makeProfile('auth-b', 200)
    const { hits, turn } = harness([a, q, b], {
      [a.id]: [{ status: 401 }],
      [q.id]: [{ status: 402 }],
      [b.id]: [{ status: 401 }],
    })

    const started = Date.now()
    await assert.rejects(turn(), (err: unknown) => {
      assert.ok(err instanceof ProviderFailureError)
      assert.equal(err.hard, true)
      return true
    })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'hard-round-no-wait',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    assert.deepEqual(hits, [a.id, q.id, b.id])
  })

  test('an aborted signal ends the sibling cooldown wait immediately', async () => {
    const s1 = makeProfile('abort-s1', 400, coolingFor(20_000))
    const s2 = makeProfile('abort-s2', 350, coolingFor(20_000))
    const live = makeProfile('abort-live', 200)
    const controller = new AbortController()
    const { hits, turn } = harness(
      [s1, s2, live],
      { [live.id]: [{ status: 429, retryAfter: '1' }] },
      { signal: controller.signal },
    )
    setTimeout(() => controller.abort(new Error('run cancelled')), 50).unref()

    const started = Date.now()
    await assert.rejects(turn())
    checkPerfBudget({
      file: import.meta.filename,
      name: 'cancelled-cooldown',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    assert.deepEqual(hits, [live.id])
  })

  test('a sibling recovery past the wait budget fails closed with the typed transient failure', async () => {
    const beyondMs = LLM_POOL_COOLDOWN_WAIT_BOUNDS.maxTotalWaitMs + 60_000
    const far = makeProfile('far', 400, coolingFor(beyondMs))
    const live = makeProfile('far-live', 200)
    const { hits, turn } = harness([far, live], { [live.id]: [{ status: 429, retryAfter: '1' }] })

    const started = Date.now()
    await assert.rejects(turn(), (err: unknown) => {
      assert.ok(err instanceof ProviderFailureError)
      assert.equal(err.kind, 'rate_limited')
      return true
    })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'far-sibling-rate-limited',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    assert.deepEqual(hits, [live.id])
  })
})
