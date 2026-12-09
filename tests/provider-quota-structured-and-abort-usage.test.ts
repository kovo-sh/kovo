/**
 * FO-1: an HTTP 429 is reclassified as quota (402, hard-open) from structured `error.code`/`error.type`/`code`/`type`
 * fields first; free-form `message` prose only matters when the body has no structured field.
 * $-1: an attempt stalled/aborted before any streamed chunk still records its prompt spend exactly once as an
 * `abort_delta_estimate` usage event, while a non-abort network failure records none (stub `options.fetch`, no network).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { isQuotaBody, isQuotaResponseBody } from '../src/server/runtime/llm/provider-core-errors.ts'
import {
  classifyProviderFailure,
  provider,
  type UsageEvent,
} from '../src/server/runtime/llm/provider.ts'

const endpoint = 'https://llm.example.test/v1'
const profile = {
  endpoint,
  model: 'fixture-model',
  protocol: 'responses' as const,
  key: 'inert-provider-fixture-key-fo1',
  inputCostPerMtok: 1,
  cachedInputCostPerMtok: 0.1,
  outputCostPerMtok: 2,
}

const rateLimitWithBillingProse = JSON.stringify({
  type: 'error',
  error: {
    type: 'rate_limit_error',
    message: 'Too many requests; see the billing page for tier limits.',
  },
})

test('isQuotaResponseBody decides from structured code/type and falls back to prose only without them', () => {
  assert.equal(
    isQuotaBody(rateLimitWithBillingProse),
    true,
    'legacy whole-body scan is fooled by message prose',
  )
  assert.equal(isQuotaResponseBody(rateLimitWithBillingProse), false)
  assert.equal(
    isQuotaResponseBody(
      JSON.stringify({ error: { code: 'rate_limit_exceeded', message: 'billing' } }),
    ),
    false,
  )
  assert.equal(
    isQuotaResponseBody(
      JSON.stringify({ error: { code: 'insufficient_quota', message: 'slow down' } }),
    ),
    true,
  )
  assert.equal(isQuotaResponseBody(JSON.stringify({ code: 'insufficient_credits' })), true)
  assert.equal(
    isQuotaResponseBody(JSON.stringify({ error: { code: 402, message: 'try again later' } })),
    true,
  )
  assert.equal(
    isQuotaResponseBody(JSON.stringify({ error: { code: 429, message: 'billing limit' } })),
    false,
  )
  assert.equal(
    isQuotaResponseBody('You have insufficient credits to continue.'),
    true,
    'plain-text fallback',
  )
  assert.equal(
    isQuotaResponseBody(JSON.stringify({ error: { message: 'insufficient_quota' } })),
    true,
    'JSON without code/type',
  )
  assert.equal(isQuotaResponseBody('Too many requests per minute, retry later.'), false)
})

test('classifyProviderFailure keeps a structured rate-limit 429 retryable and a structured quota 429 hard-open', () => {
  const limited = classifyProviderFailure('HTTP 429', {
    status: 429,
    body: rateLimitWithBillingProse,
  })
  assert.equal(limited?.kind, 'rate_limited')
  assert.equal(limited?.retryable, true)
  const quota = classifyProviderFailure('HTTP 429', {
    status: 429,
    body: JSON.stringify({ error: { type: 'insufficient_quota' } }),
  })
  assert.equal(quota?.kind, 'quota')
  assert.equal(quota?.status, 402)
})

async function runOnce(
  fetchImpl: typeof fetch,
  timeouts: { firstEventMs: number; totalMs: number },
) {
  const usages: UsageEvent[] = []
  const { models, model } = provider(
    profile,
    'worker-investigation',
    {
      timeouts: {
        kind: 'explicit',
        firstEventMs: timeouts.firstEventMs,
        idleMs: 1_000,
        totalMs: timeouts.totalMs,
      },
      maxTransportRetries: 0,
      onUsage: usage => usages.push(usage),
    },
    { fetch: fetchImpl },
  )
  const stream = models.stream(model, {
    systemPrompt: 'Defensive QA check.',
    messages: [{ role: 'user', content: 'Summarize the observation.', timestamp: Date.now() }],
    tools: [],
  })
  for await (const _ev of stream) {
    /* drain */
  }
  const result = await stream.result()
  return { usages, result }
}

const hangUntilAborted: typeof fetch = (_url, init) =>
  new Promise<Response>((_resolve, reject) => {
    const signal = init?.signal
    signal?.addEventListener('abort', () => reject(signal.reason), { once: true })
  })

function assertSingleAbortEstimate(usages: UsageEvent[]) {
  assert.equal(usages.length, 1, 'exactly one usage record per aborted attempt')
  const [usage] = usages
  assert.equal(usage!.costSource, 'abort_delta_estimate')
  assert.equal(usage!.costEstimated, true)
  assert.equal(usage!.outputTokens, 0)
  assert.ok(usage!.inputTokens > 0)
  assert.ok(usage!.costUsd > 0)
}

test('a 429 with a structured rate-limit body surfaces as a rate limit, not quota, through the provider path', async () => {
  const { result } = await runOnce(
    async () =>
      new Response(rateLimitWithBillingProse, {
        status: 429,
        headers: { 'content-type': 'application/json' },
      }),
    { firstEventMs: 1_000, totalMs: 1_500 },
  )
  assert.equal(result.stopReason, 'error')
  assert.match(result.errorMessage ?? '', /rate limit was reached/i)
  assert.doesNotMatch(result.errorMessage ?? '', /quota/i)
})

test('a first-event stall before any response records the prompt spend once as an abort estimate', async () => {
  const { usages, result } = await runOnce(hangUntilAborted, {
    firstEventMs: 80,
    totalMs: 1_500,
  })
  assert.equal(result.stopReason, 'error')
  assertSingleAbortEstimate(usages)
})

test('a total-timeout abort before any response records the prompt spend once as an abort estimate', async () => {
  const { usages, result } = await runOnce(hangUntilAborted, {
    firstEventMs: 1_000,
    totalMs: 80,
  })
  assert.equal(result.stopReason, 'error')
  assertSingleAbortEstimate(usages)
})

test('headers without any streamed chunk then a first-event stall records exactly one abort estimate', async () => {
  const silentStream: typeof fetch = async () =>
    new Response(
      new ReadableStream<Uint8Array>({
        start() {
          /* never enqueue */
        },
      }),
      {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      },
    )
  const { usages, result } = await runOnce(silentStream, {
    firstEventMs: 80,
    totalMs: 1_500,
  })
  assert.equal(result.stopReason, 'error')
  assertSingleAbortEstimate(usages)
})

test('a non-abort network failure before any response records no usage', async () => {
  const refused: typeof fetch = async () => {
    throw new TypeError('fetch failed', {
      cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
    })
  }
  const { usages, result } = await runOnce(refused, {
    firstEventMs: 1_000,
    totalMs: 1_500,
  })
  assert.equal(result.stopReason, 'error')
  assert.equal(usages.length, 0)
})
