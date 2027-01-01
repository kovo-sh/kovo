/**
 * Transient 4xx statuses (408 Request Timeout, 409 Conflict, 425 Too Early) answered before any output are typed soft
 * failures: the pool hands the call to a healthy backup, and a status that repeats ends typed after bounded retries.
 *
 * Drives the real `providerPool` over 127.0.0.1 servers (egress gateway path).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test, type TestContext } from 'node:test'

import { isolatableOutageStatus } from '../src/server/engine/live-turn-exhaustion.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderFailureError,
  providerPool,
  type ProviderOptions,
} from '../src/server/runtime/llm/provider.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
after(() => env[Symbol.dispose]())

const TRANSIENT_STATUSES = [408, 409, 425] as const

const okSse = [
  { id: 'c', choices: [{ index: 0, delta: { role: 'assistant', content: 'served' } }] },
  { id: 'c', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
]
  .map(frame => `data: ${JSON.stringify(frame)}\n\n`)
  .concat('data: [DONE]\n\n')
  .join('')

/** A loopback model server that always answers `status`; `hits()` counts the requests it received. */
async function upstream(t: TestContext, name: string, status: number, priority: number) {
  let hits = 0
  const server = createServer((req, res) => {
    hits += 1
    req.resume().on('end', () => {
      const type = status === 200 ? 'text/event-stream' : 'application/json'
      res.writeHead(status, { 'content-type': type })
      res.end(status === 200 ? okSse : JSON.stringify({ error: { message: 'scripted' } }))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  const profile: ResolvedModelProfile = {
    id: `transient-${name}-${port}`,
    name,
    endpoint: `http://127.0.0.1:${port}/v1`,
    model: 'loopback-model',
    protocol: 'chat-completions',
    key: `loopback-key-${name}-${port}`,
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
  }
  return { profile, hits: () => hits }
}

async function call(
  profiles: readonly ResolvedModelProfile[],
  options: Partial<ProviderOptions> = {},
) {
  const failures: Array<{ id: string; hard: boolean; status: number | null | undefined }> = []
  const { models, model } = providerPool(profiles, 'transient-status-failover', {
    timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 4_000 },
    transportRetryBaseMs: 1,
    onProfileFailure: (id, _message, hard, meta) =>
      failures.push({ id, hard, status: meta?.status }),
    ...options,
  })
  const run = async () => {
    const stream = models.stream(model, {
      systemPrompt: 'Loopback check.',
      messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _event of stream) {
      /* drain */
    }
    const result = await stream.result()
    if (result.stopReason === 'error') throw new Error(result.errorMessage)
    return result
  }
  const outcome = await run().then(
    result => ({ result, error: null }),
    (error: unknown) => ({ result: null, error }),
  )
  return { ...outcome, failures }
}

describe('transient 4xx before any output', () => {
  for (const status of TRANSIENT_STATUSES) {
    test(`HTTP ${status} on the primary is served by the healthy backup`, async t => {
      const primary = await upstream(t, 'primary', status, 200)
      const backup = await upstream(t, 'backup', 200, 100)
      const { result, error, failures } = await call([primary.profile, backup.profile])
      assert.equal(error, null)
      assert.equal(result?.stopReason, 'stop')
      assert.deepEqual([primary.hits(), backup.hits()], [1, 1])
      assert.deepEqual(failures, [{ id: primary.profile.id, hard: false, status }])
    })

    test(`HTTP ${status} that repeats ends as a typed failure after the bounded retries`, async t => {
      const only = await upstream(t, 'only', status, 100)
      const { error } = await call([only.profile], { maxTransportRetries: 2 })
      assert.ok(error instanceof ProviderFailureError, String(error))
      assert.deepEqual([error.kind, error.status, error.hard], ['server', status, false])
      assert.equal(only.hits(), 3, 'the first request plus two retries')
      // The engine waits such an exhausted pool out instead of failing the whole run on it.
      assert.equal(isolatableOutageStatus(error), status)
    })
  }

  test('control: a request-level 400 or 422 is neither retried nor failed over', async t => {
    for (const status of [400, 422]) {
      const primary = await upstream(t, 'primary', status, 200)
      const backup = await upstream(t, 'backup', 200, 100)
      const { error, failures } = await call([primary.profile, backup.profile])
      assert.ok(error instanceof Error)
      assert.deepEqual([primary.hits(), backup.hits()], [1, 0], `HTTP ${status}`)
      assert.deepEqual(failures, [])
    }
  })
})

test('an abort during the retry backoff reports that 429 to the pool once', async t => {
  const only = await upstream(t, 'only', 429, 100)
  const caller = new AbortController()
  const reason = new Error('operator stopped the run')
  const reported: Array<number | null | undefined> = []
  const { error } = await call([only.profile], {
    signal: caller.signal,
    maxTransportRetries: 2,
    transportRetryBaseMs: 60_000,
    onProfileFailure: (_id, _message, _hard, meta) => {
      reported.push(meta?.status)
      // The pool sleeps its backoff right after this report.
      setImmediate(() => caller.abort(reason))
    },
  })
  assert.ok(error instanceof Error)
  assert.match(error.message, /operator stopped the run/)
  // The first 429 is a peak-load rejection: retried once, unreported. The second is reported, and its backoff aborted.
  assert.deepEqual([only.hits(), reported], [2, [429]])
})

test('the outage classifier follows the status policy', () => {
  const outage = (status: number) =>
    isolatableOutageStatus(new ProviderFailureError('scripted', { kind: 'server', status }))
  for (const status of [402, 403, 429, 500, 503, 599, ...TRANSIENT_STATUSES])
    assert.equal(outage(status), status)
  for (const status of [400, 401, 404, 422]) assert.equal(outage(status), null)
})
