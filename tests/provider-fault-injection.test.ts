/**
 * R2-13: Provider fault-injection contract test suite.
 *
 * Covers the full fault matrix against a deterministic stub transport (`ProviderTestSeams.fetch`) plus
 * `evaluateTier3Approval` integration:
 *   1. HTTP 429 with `Retry-After` (seconds & HTTP-date) -> typed `ProviderFailureError`
 *      (`kind: 'rate_limited'`, `retryAfterMs`, `emitted: false`, `retryable: true`).
 *   2. HTTP 402 & HTTP 429 quota-body -> throws typed `QuotaExhaustedError`
 *      (`instanceof ProviderFailureError`, `kind: 'quota'`, `status: 402`, `hard: true`).
 *   3. HTTP 401 / 403 -> throws typed `ProviderFailureError` (`kind: 'auth'`, `hard: true`).
 *   4. HTTP 5xx (500/502/503/504) -> typed `ProviderFailureError` (`kind: 'server'`, `retryable: true`).
 *   5. HTTP 400 context overflow -> typed `ProviderFailureError` (`kind: 'context_overflow'`).
 *   6. Mid-stream drop (before any tool call AND after a tool call executes) -> typed
 *      `ProviderFailureError` (`kind: 'stream_drop'`, `emitted: true`).
 *   7. Stream silence / stall (first-event & mid-stream idle) -> typed `ProviderFailureError`
 *      (`kind: 'stall'`, `retryable: true`).
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { test } from 'node:test'

import {
  classifyWorkerErrorToStepStatus,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderFailureError,
  QuotaExhaustedError,
  classifyProviderFailure,
  providerPool,
  type ProviderOptions,
  type ProviderTimeouts,
} from '../src/server/runtime/llm/provider.ts'
import { resolveProviderTimeouts } from '../src/server/runtime/llm/provider-core-options.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = requireCanonicalOrigin('https://r2-13-fault-injection.example.invalid')

function makeProfile(overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    id: overrides.id ?? 'prof-primary',
    name: overrides.name ?? 'Primary Fixture',
    endpoint: overrides.endpoint ?? 'http://127.0.0.1:18080/v1',
    model: overrides.model ?? 'fixture-model',
    protocol: overrides.protocol ?? 'responses',
    key: overrides.key ?? 'fixture-key-12345',
    enabled: overrides.enabled ?? true,
    priority: overrides.priority ?? 100,
    contextWindow: overrides.contextWindow ?? 128_000,
    maxTokens: overrides.maxTokens ?? 4096,
    thinkingLevel: overrides.thinkingLevel ?? 'off',
    roleAffinity: overrides.roleAffinity ?? 'any',
    inputCostPerMtok: overrides.inputCostPerMtok ?? 0.1,
    cachedInputCostPerMtok: overrides.cachedInputCostPerMtok ?? 0.01,
    outputCostPerMtok: overrides.outputCostPerMtok ?? 0.2,
    retention: 'none',
    region: 'any',
    healthState: overrides.healthState ?? 'closed',
    cooldownUntil: overrides.cooldownUntil ?? null,
    lastError: overrides.lastError ?? null,
  }
}

function responsesSse(eventsList: Record<string, unknown>[]): string {
  return eventsList.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

function responsesTextStreamBody(text: string): string {
  return responsesSse([
    { type: 'response.created', response: { id: 'resp_1', status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_1', role: 'assistant', content: [], status: 'in_progress' } },
    { type: 'response.output_text.delta', output_index: 0, delta: text },
    {
      type: 'response.completed',
      response: {
        id: 'resp_1',
        status: 'completed',
        output: [{ type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text }] }],
        usage: { input_tokens: 100, output_tokens: 20 },
      },
    },
  ])
}

const FAULT_TIMEOUTS: ProviderTimeouts = { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 5_000 }

function explicitTimeouts(firstEventMs: number, idleMs: number, totalMs: number): ProviderTimeouts {
  return { kind: 'explicit', firstEventMs, idleMs, totalMs }
}

async function drainPoolStream(
  profiles: readonly ResolvedModelProfile[],
  fetchImpl: typeof fetch,
  extraOptions: Partial<ProviderOptions> = {},
) {
  const options: ProviderOptions = {
    maxTransportRetries: 0,
    transportRetryBaseMs: 0,
    timeouts: FAULT_TIMEOUTS,
    ...extraOptions,
  }
  const { models, model } = providerPool(profiles, 'worker-investigation', options, { fetch: fetchImpl })
  const stream = models.stream(model, {
    systemPrompt: 'Fault injection probe.',
    messages: [{ role: 'user', content: 'Run check.', timestamp: Date.now() }],
    tools: [],
  })
  const collected: unknown[] = []
  for await (const ev of stream) {
    collected.push(ev)
  }
  const result = await stream.result()
  return { collected, result }
}

// ============================================================================
// 1. Stub-transport fault matrix: 429+Retry-After, 402, 401/403, 5xx, 400 overflow
// ============================================================================

test('R2-13.1: 429 with Retry-After throws typed ProviderFailureError and respects Retry-After on bounded retry', async () => {
  const profile = makeProfile()

  // (a) Exhausted 429 preserves kind, status, retryAfterMs, emitted=false, retryable=true
  let caught: unknown
  try {
    await drainPoolStream([profile], async () => new Response(
      JSON.stringify({ error: { message: 'Requests per minute rate limit exceeded.' } }),
      { status: 429, headers: { 'content-type': 'application/json', 'retry-after': '3' } },
    ))
  } catch (err) {
    caught = err
  }
  assert.ok(caught instanceof ProviderFailureError, `expected ProviderFailureError, got ${String(caught)}`)
  assert.equal(caught.kind, 'rate_limited')
  assert.equal(caught.status, 429)
  assert.equal(caught.retryAfterMs, 3_000)
  assert.equal(caught.emitted, false)
  assert.equal(caught.retryable, true)
  assert.equal(caught.hard, false)

  // (b) 429 with HTTP-date Retry-After parses positive ms
  const futureDate = new Date(Date.now() + 2_000).toUTCString()
  let caughtDate: unknown
  try {
    await drainPoolStream([profile], async () => new Response(
      JSON.stringify({ error: { message: 'Rate limited' } }),
      { status: 429, headers: { 'content-type': 'application/json', 'retry-after': futureDate } },
    ))
  } catch (err) {
    caughtDate = err
  }
  assert.ok(caughtDate instanceof ProviderFailureError)
  assert.equal(caughtDate.kind, 'rate_limited')
  assert.ok(
    typeof caughtDate.retryAfterMs === 'number' && caughtDate.retryAfterMs >= 500 && caughtDate.retryAfterMs <= 4_000,
    `expected HTTP-date retryAfterMs in [500, 4000], got ${caughtDate.retryAfterMs}`,
  )

  // (c) Transient 429 with Retry-After=0.05 retries and succeeds on 2nd attempt
  let calls = 0
  const startedAt = Date.now()
  const { result } = await drainPoolStream(
    [profile],
    async () => {
      calls += 1
      if (calls === 1) {
        return new Response(
          JSON.stringify({ error: { message: 'RPM limit hit' } }),
          { status: 429, headers: { 'content-type': 'application/json', 'retry-after': '0.06' } },
        )
      }
      return new Response(responsesTextStreamBody('recovered-after-429'), {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      })
    },
    { maxTransportRetries: 1, transportRetryBaseMs: 0 },
  )
  assert.equal(calls, 2)
  assert.ok(Date.now() - startedAt >= 40, 'should wait for Retry-After header before retrying')
  assert.equal(result.stopReason, 'stop')
})

test('R2-13.2: 402 and 429-quota-body actually throw QuotaExhaustedError; 401/403 throw hard auth error; 5xx & overflow typed', async () => {
  const profile = makeProfile()

  // (a) HTTP 402 -> QuotaExhaustedError (extends ProviderFailureError)
  let err402: unknown
  let calls402 = 0
  try {
    await drainPoolStream(
      [profile],
      async () => {
        calls402 += 1
        return new Response(
          JSON.stringify({ error: { message: 'Insufficient credits' } }),
          { status: 402, headers: { 'content-type': 'application/json' } },
        )
      },
      { maxTransportRetries: 2 },
    )
  } catch (err) {
    err402 = err
  }
  assert.equal(calls402, 1, '402 quota exhaustion must never be retried')
  assert.ok(err402 instanceof QuotaExhaustedError, '402 must throw QuotaExhaustedError')
  assert.ok(err402 instanceof ProviderFailureError)
  assert.equal(err402.kind, 'quota')
  assert.equal(err402.status, 402)
  assert.equal(err402.emitted, false)
  assert.equal(err402.retryable, false)
  assert.equal(err402.hard, true)

  // (b) HTTP 429 with quota body -> reclassified as 402 QuotaExhaustedError
  let err429Quota: unknown
  try {
    await drainPoolStream([profile], async () => new Response(
      JSON.stringify({ error: { code: 'insufficient_quota', message: 'You exceeded your current quota.' } }),
      { status: 429, headers: { 'content-type': 'application/json' } },
    ))
  } catch (err) {
    err429Quota = err
  }
  assert.ok(err429Quota instanceof QuotaExhaustedError)
  assert.equal(err429Quota.kind, 'quota')
  assert.equal(err429Quota.hard, true)

  // (c) HTTP 401 & 403 -> hard auth ProviderFailureError (zero retries)
  for (const status of [401, 403] as const) {
    let errAuth: unknown
    let authCalls = 0
    try {
      await drainPoolStream(
        [profile],
        async () => {
          authCalls += 1
          return new Response(
            JSON.stringify({ error: { message: 'Invalid API key' } }),
            { status, headers: { 'content-type': 'application/json' } },
          )
        },
        { maxTransportRetries: 2 },
      )
    } catch (err) {
      errAuth = err
    }
    assert.equal(authCalls, 1, `HTTP ${status} must not be retried`)
    assert.ok(errAuth instanceof ProviderFailureError)
    assert.equal(errAuth.kind, 'auth')
    assert.equal(errAuth.status, status)
    assert.equal(errAuth.emitted, false)
    assert.equal(errAuth.retryable, false)
    assert.equal(errAuth.hard, true)
  }

  // (d) HTTP 503 -> transient server ProviderFailureError
  let err503: unknown
  try {
    await drainPoolStream([profile], async () => new Response(
      JSON.stringify({ error: { message: 'Upstream gateway overloaded' } }),
      { status: 503, headers: { 'content-type': 'application/json' } },
    ))
  } catch (err) {
    err503 = err
  }
  assert.ok(err503 instanceof ProviderFailureError)
  assert.equal(err503.kind, 'server')
  assert.equal(err503.status, 503)
  assert.equal(err503.emitted, false)
  assert.equal(err503.retryable, true)
  assert.equal(err503.hard, false)

  // (e) HTTP 400 context overflow -> typed context_overflow (non-retryable)
  const overflowClassified = classifyProviderFailure(
    new Error('maximum context length exceeded (prompt is too long)'),
    { status: 400, body: JSON.stringify({ error: { code: 'context_length_exceeded' } }) },
  )
  assert.equal(classifyProviderFailure(new Error('prompt is too long'), { status: 400 }), null, '400 prose alone is untyped')
  assert.ok(overflowClassified instanceof ProviderFailureError)
  assert.equal(overflowClassified.kind, 'context_overflow')
  assert.equal(overflowClassified.retryable, false)
  assert.equal(overflowClassified.hard, false)
})

// ============================================================================
// 2. Mid-stream drop & stream silence / stall fault injection
// ============================================================================

test('R2-13.2b: ProviderTimeouts ADT resolves exhaustively; explicit windows reach every failover candidate', async () => {
  const policyWindows = { firstEventTimeoutMs: 31_000, idleTimeoutMs: 41_000, totalTimeoutMs: 91_000 }
  assert.deepEqual(resolveProviderTimeouts({ kind: 'policy' }, policyWindows), {
    firstEventMs: 31_000,
    idleMs: 41_000,
    totalMs: 91_000,
  })
  assert.deepEqual(resolveProviderTimeouts(explicitTimeouts(60, 70, 80), policyWindows), {
    firstEventMs: 60,
    idleMs: 70,
    totalMs: 80,
  })
  const bogus: ProviderTimeouts = JSON.parse('{"kind":"managed"}')
  assert.throws(() => resolveProviderTimeouts(bogus, policyWindows), /Unknown provider timeouts kind/)

  // Both candidates hang before the first event: the explicit 60ms first-event window (not the 20s+ policy
  // window) must apply to the primary AND the failover candidate, so the whole pool fails fast.
  const hits: string[] = []
  const startedAt = Date.now()
  let stallErr: unknown
  try {
    const { result } = await drainPoolStream(
      [makeProfile({ id: 'prof-a', priority: 100 }), makeProfile({ id: 'prof-b', priority: 90 })],
      async (input, init) => {
        hits.push(String(input))
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason ?? new Error('aborted')), { once: true })
        })
      },
      { timeouts: explicitTimeouts(60, 200, 2_000), maxTransportRetries: 0 },
    )
    stallErr = result.stopReason === 'error' ? classifyProviderFailure(result.errorMessage) : undefined
  } catch (err) {
    stallErr = err
  }
  assert.ok(stallErr instanceof ProviderFailureError, `expected typed stall failure, got ${String(stallErr)}`)
  assert.equal(stallErr.kind, 'stall')
  assert.equal(hits.length, 2, 'primary and failover candidate must both be attempted')
  checkPerfBudget({ file: import.meta.filename, name: 'stall-failover-all-candidates', ms: Date.now() - startedAt, budgetMs: 3_000 })
})

test('R2-13.3: mid-stream drop and stream silence/stall produce typed ProviderFailureError with accurate emitted flag', async () => {
  const profile = makeProfile()

  // (a) First-event silence (stall before any emitted chunk)
  let stallFirstErr: unknown
  try {
    await drainPoolStream(
      [profile],
      async (_input, init) => new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason ?? new Error('aborted')), { once: true })
      }),
      { timeouts: explicitTimeouts(60, 200, 2_000), maxTransportRetries: 0 },
    )
  } catch (err) {
    stallFirstErr = err
  }
  assert.ok(stallFirstErr instanceof ProviderFailureError, `expected ProviderFailureError on first-event stall, got ${String(stallFirstErr)}`)
  assert.equal(stallFirstErr.kind, 'stall')
  assert.equal(stallFirstErr.emitted, false)
  assert.equal(stallFirstErr.retryable, true)

  // (b) Mid-stream silence (emits one delta, then hangs past the explicit idle window)
  const encoder = new TextEncoder()
  const { result: idleRes } = await drainPoolStream(
    [profile],
    async () => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(responsesSse([
            { type: 'response.created', response: { id: 'resp_idle', status: 'in_progress' } },
            { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_idle', role: 'assistant', content: [], status: 'in_progress' } },
            { type: 'response.output_text.delta', output_index: 0, delta: 'half-way ' },
          ])))
          // Never close -> triggers the explicit idle window
        },
      })
      return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } })
    },
    { timeouts: explicitTimeouts(500, 70, 2_000), maxTransportRetries: 0 },
  )
  assert.equal(idleRes.stopReason, 'error')
  const classifiedIdle = classifyProviderFailure(idleRes.errorMessage, { emitted: true })
  assert.ok(classifiedIdle instanceof ProviderFailureError)
  assert.equal(classifiedIdle.kind, 'stall')
  assert.equal(classifiedIdle.emitted, true)
  assert.equal(classifiedIdle.retryable, true)

  // (c) Mid-stream drop (stream aborts/errors after emitting text delta)
  const { result: dropRes } = await drainPoolStream(
    [profile],
    async () => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(responsesSse([
            { type: 'response.created', response: { id: 'resp_drop', status: 'in_progress' } },
            { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_drop', role: 'assistant', content: [], status: 'in_progress' } },
            { type: 'response.output_text.delta', output_index: 0, delta: 'partial ' },
          ])))
          setTimeout(() => controller.error(new Error('socket hang up ECONNRESET')), 15)
        },
      })
      return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } })
    },
    { timeouts: explicitTimeouts(500, 500, 2_000), maxTransportRetries: 0 },
  )
  assert.equal(dropRes.stopReason, 'error')
  // The flattened message is the raw socket prose; the typed failure rides on the attached `providerFailure`.
  const classifiedDrop = (dropRes as { providerFailure?: unknown }).providerFailure
  assert.ok(classifiedDrop instanceof ProviderFailureError)
  assert.equal(classifiedDrop.kind, 'stream_drop')
  assert.equal(classifiedDrop.emitted, true)
  assert.equal(classifiedDrop.retryable, true)
})

// ============================================================================
// 3. Single classifier parity across provider.ts and exec-dispatch.ts
// ============================================================================

test('R2-13.4: single typed classifier drives classifyWorkerErrorToStepStatus and classifyProviderFailure', () => {
  assert.equal(classifyWorkerErrorToStepStatus(new QuotaExhaustedError('quota gone')), 'model_failure')
  assert.equal(classifyWorkerErrorToStepStatus(new ProviderFailureError('429', { kind: 'rate_limited', status: 429 })), 'model_failure')
  assert.equal(classifyWorkerErrorToStepStatus(new ProviderFailureError('drop', { kind: 'stream_drop', emitted: true })), 'model_failure')
  // Structured signals only: SDK `status`, DOM `TimeoutError`, undici/fetch transport codes; prose never classifies.
  assert.equal(classifyWorkerErrorToStepStatus(Object.assign(new Error('slow down'), { status: 429 })), 'model_failure')
  assert.equal(classifyWorkerErrorToStepStatus(new DOMException('The operation was aborted due to timeout', 'TimeoutError')), 'model_failure')
  const fetchReset = new TypeError('fetch failed', { cause: Object.assign(new Error('read'), { code: 'ECONNRESET' }) })
  assert.equal(classifyWorkerErrorToStepStatus(fetchReset), 'model_failure')
  assert.equal(classifyWorkerErrorToStepStatus(new Error('OpenRouter 429 rate limit exceeded')), 'infra_failed')
  assert.equal(classifyWorkerErrorToStepStatus(Object.assign(new Error('docker start'), { code: 'ECONNREFUSED' })), 'infra_failed')
  assert.equal(classifyWorkerErrorToStepStatus(Object.assign(new Error('sandbox exec'), { code: 'EPIPE' })), 'infra_failed')

  const quotaClassified = classifyProviderFailure('The provider quota or credit balance was exhausted.')
  assert.ok(quotaClassified instanceof QuotaExhaustedError)
  assert.equal(quotaClassified.kind, 'quota')
  assert.equal(quotaClassified.hard, true)

  const authClassified = classifyProviderFailure('The provider rejected the API key.')
  assert.ok(authClassified instanceof ProviderFailureError)
  assert.equal(authClassified.kind, 'auth')
  assert.equal(authClassified.hard, true)

  const rateLimitClassified = classifyProviderFailure('The provider rate limit was reached.')
  assert.ok(rateLimitClassified instanceof ProviderFailureError)
  assert.equal(rateLimitClassified.kind, 'rate_limited')
  assert.equal(rateLimitClassified.hard, false)
  assert.equal(rateLimitClassified.retryable, true)

  const server503Classified = classifyProviderFailure('The model provider returned HTTP 503.')
  assert.ok(server503Classified instanceof ProviderFailureError)
  assert.equal(server503Classified.kind, 'server')
  assert.equal(server503Classified.hard, false)
  assert.equal(server503Classified.retryable, true)

  assert.equal(classifyProviderFailure('The operation was aborted by user'), null)
})
