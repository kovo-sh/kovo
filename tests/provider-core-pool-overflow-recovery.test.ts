/**
 * A smaller backup that overflows never ends a `providerPool` call while a larger profile may still serve it: the larger
 * one's transient failure is retried, its cooldown is waited for, and its failure is what an exhausted call reports.
 * Every assertion observes which profile the pool hit via the injected `fetch` seam.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderFailureError,
  providerPool,
  type ProviderOptions,
} from '../src/server/runtime/llm/provider.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

let nextPort = 19_600
/** Unique ids per test: the AIMD governor and circuit state are keyed by profile id process-wide. */
function makeProfile(
  label: string,
  priority: number,
  overrides: Partial<ResolvedModelProfile> = {},
): ResolvedModelProfile {
  const port = nextPort++
  return {
    id: `overflow-${label}-${port}`,
    name: `Overflow ${label}`,
    endpoint: `http://127.0.0.1:${port}/v1`,
    model: 'overflow-model',
    protocol: 'responses',
    key: `overflow-key-${label}-${port}-123456`,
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

/** `ok` = 200 stream; `overflow` = the prompt is too long; else an HTTP error status. */
type Reply = 'ok' | 'overflow' | { status: number; retryAfter?: string }

/** Scripted upstream: `plan[profileId]` replies are consumed per request (falls back to `'ok'`). */
function harness(
  profiles: readonly ResolvedModelProfile[],
  plan: Record<string, Reply[]>,
  extra: Partial<ProviderOptions> = {},
  /** How long an overflow takes to come back. */
  overflowDelayMs = 0,
) {
  const hits: string[] = []
  const byPort = new Map(profiles.map(p => [new URL(p.endpoint).port, p.id]))
  const fetchStub: typeof fetch = async input => {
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
    if (reply === 'overflow') {
      await new Promise(resolve => setTimeout(resolve, overflowDelayMs))
      const error = { message: 'prompt is too long', code: 'context_length_exceeded' }
      return new Response(JSON.stringify({ error }), {
        status: 400,
        headers: { 'content-type': 'application/json' },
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
    'provider-core-pool-overflow-recovery',
    {
      timeouts: { kind: 'explicit', firstEventMs: 150, idleMs: 2_000, totalMs: 4_000 },
      maxTransportRetries: 1,
      transportRetryBaseMs: 1,
      ...extra,
    },
    { fetch: fetchStub },
  )
  const turn = async () => {
    const stream = models.stream(model, {
      systemPrompt: 'Overflow failover behavioral test.',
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

const LARGE = { contextWindow: 1_000_000 }
const SMALL = { contextWindow: 200_000 }
const failsAs = (kind: string) => (error: unknown) => {
  assert.ok(error instanceof ProviderFailureError)
  assert.equal(error.kind, kind)
  return true
}
/** An overflow that ends the call stays an error result with its typed failure attached. */
const assertOverflowResult = (res: Awaited<ReturnType<ReturnType<typeof harness>['turn']>>) => {
  assert.equal(res.stopReason, 'error')
  failsAs('context_overflow')(Reflect.get(res, 'providerFailure'))
}

describe('providerPool recovery after a smaller backup overflows', () => {
  test('a 503 on the larger profile is retried once the smaller one overflowed', async () => {
    const large = makeProfile('retry-large', 400, LARGE)
    const small = makeProfile('retry-small', 200, SMALL)
    const { hits, turn } = harness([large, small], {
      [large.id]: [{ status: 503 }],
      [small.id]: ['overflow'],
    })
    assert.equal(servedText(await turn()), `from-${large.id}`)
    assert.deepEqual(hits, [large.id, small.id, large.id])
  })

  test('a larger profile followed only by too-small ones gets the last candidate retry', async () => {
    const small = makeProfile('tail-small', 400, SMALL)
    const large = makeProfile('tail-large', 300, LARGE)
    const tiny = makeProfile('tail-tiny', 200, { contextWindow: 128_000 })
    const { hits, turn } = harness([small, large, tiny], {
      [small.id]: ['overflow'],
      [large.id]: [{ status: 503 }],
    })
    assert.equal(servedText(await turn()), `from-${large.id}`)
    assert.deepEqual(hits, [small.id, large.id, large.id])
  })

  test('the cooldown of an untried larger profile is waited for, never that of a smaller one', async () => {
    const large = makeProfile('wait-large', 400, { ...LARGE, ...coolingFor(150) })
    const tiny = makeProfile('wait-tiny', 300, { contextWindow: 128_000, ...coolingFor(60) })
    const small = makeProfile('wait-small', 200, SMALL)
    const { hits, turn } = harness([large, tiny, small], { [small.id]: ['overflow'] })
    assert.equal(servedText(await turn()), `from-${large.id}`)
    assert.deepEqual(hits, [small.id, large.id])
  })

  test('a larger profile whose cooldown ran out while the smaller one overflowed is dialed', async () => {
    const large = makeProfile('late-large', 400, { ...LARGE, ...coolingFor(40) })
    const small = makeProfile('late-small', 200, SMALL)
    const { hits, turn } = harness([large, small], { [small.id]: ['overflow'] }, {}, 80)
    assert.equal(servedText(await turn()), `from-${large.id}`)
    assert.deepEqual(hits, [small.id, large.id])
  })

  test('with retries spent, the larger profile failure is reported, not the overflow', async () => {
    const large = makeProfile('spent-large', 400, LARGE)
    const small = makeProfile('spent-small', 200, SMALL)
    const { hits, turn } = harness([large, small], {
      [large.id]: [{ status: 503 }, { status: 503 }],
      [small.id]: ['overflow'],
    })
    await assert.rejects(turn(), failsAs('server'))
    assert.deepEqual(hits, [large.id, small.id, large.id])
  })

  test('an overflow no other profile can hold still ends the call at once', async () => {
    const large = makeProfile('end-large', 400, LARGE)
    const small = makeProfile('end-small', 200, { ...SMALL, ...coolingFor(20_000) })
    const { hits, turn } = harness([large, small], { [large.id]: ['overflow'] })
    assertOverflowResult(await turn())
    assert.deepEqual(hits, [large.id])
  })

  test('a larger profile that refused the prompt too is not retried: the overflow is reported', async () => {
    const small = makeProfile('both-small', 400, SMALL)
    const large = makeProfile('both-large', 200, LARGE)
    const { hits, turn } = harness([small, large], {
      [small.id]: [{ status: 503 }],
      [large.id]: ['overflow'],
    })
    assertOverflowResult(await turn())
    assert.deepEqual(hits, [small.id, large.id])
  })
})
