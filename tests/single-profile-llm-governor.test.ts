/**
 * C26 W0 parity: the single-profile `provider()` path holds the profile's process-wide AIMD governor permit for the
 * whole logical call and reports provider back-pressure (HTTP 429, incl. in-fetch transient retries) exactly like
 * `providerPool`. In-process transport seam; well under 5s.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { llmConcurrencyGovernorFor } from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import type { ReleaseLlmPermit } from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import { defaultExplicitProviderTimeouts, provider } from '../src/server/runtime/llm/provider.ts'
import type { ProviderOptions } from '../src/server/runtime/llm/provider.ts'

const okSse = () =>
  [
    { choices: [{ index: 0, delta: { role: 'assistant', content: 'governed answer' } }] },
    { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
  ]
    .map(frame => 'data: ' + JSON.stringify(frame) + '\n\n')
    .join('') + 'data: [DONE]\n\n'

type Reply = 'ok' | 429

function singleProfile(profileId: string, script: Reply[], extra: Partial<ProviderOptions> = {}) {
  let requests = 0
  const fetchStub: typeof fetch = async () => {
    requests++
    const reply = script.shift() ?? 'ok'
    if (reply === 'ok')
      return new Response(okSse(), {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      })
    return new Response(JSON.stringify({ error: { message: 'scripted throttle' } }), {
      status: reply,
      headers: { 'content-type': 'application/json' },
    })
  }
  const settings = {
    id: profileId,
    endpoint: 'https://single-profile.provider.test/v1',
    model: 'synthetic',
    protocol: 'chat-completions' as const,
    key: 'inert-governor-fixture-key',
  }
  const opts: ProviderOptions = {
    timeouts: defaultExplicitProviderTimeouts,
    transportRetryBaseMs: 0,
    ...extra,
  }
  const { models, model } = provider(settings, 'single-profile-governor', opts, {
    fetch: fetchStub,
  })
  const stream = () =>
    models.stream(model, {
      systemPrompt: 'Governor parity fixture.',
      messages: [{ role: 'user', content: 'status', timestamp: Date.now() }],
      tools: [],
    })
  return { stream, requests: () => requests, governor: llmConcurrencyGovernorFor(profileId) }
}

test('single-profile provider holds one governor permit for the whole call and releases it on completion', async () => {
  const p = singleProfile('single-governor-clean', ['ok'])
  const s = p.stream()
  let sawPermitHeld = false
  for await (const _event of s) if (p.governor.snapshot().inFlight === 1) sawPermitHeld = true
  const res = await s.result()
  assert.equal(res.stopReason, 'stop')
  assert.ok(sawPermitHeld, 'the permit is held while events stream')
  const snap = p.governor.snapshot()
  assert.deepEqual(
    { granted: snap.permitsGranted, inFlight: snap.inFlight, decreases: snap.decreases },
    {
      granted: 1,
      inFlight: 0,
      decreases: 0,
    },
  )
})

test('single-profile provider: an in-fetch retried HTTP 429 shrinks the AIMD limit like providerPool', async () => {
  const p = singleProfile('single-governor-throttle', [429, 'ok'])
  const before = p.governor.snapshot().limit
  const s = p.stream()
  for await (const _event of s) {
    /* drain */
  }
  assert.equal((await s.result()).stopReason, 'stop')
  assert.equal(p.requests(), 2, 'the 429 is retried inside makeFetch')
  const snap = p.governor.snapshot()
  assert.equal(snap.decreases, 1)
  assert.ok(snap.limit < before, `limit ${snap.limit} must shrink below ${before}`)
  assert.equal(snap.inFlight, 0)
})

test('single-profile provider: abort while queued for a permit ends the call aborted without a request', async () => {
  const controller = new AbortController()
  const p = singleProfile('single-governor-queued', ['ok'], { signal: controller.signal })
  const held: ReleaseLlmPermit[] = []
  while (p.governor.snapshot().inFlight < p.governor.snapshot().limit)
    held.push(await p.governor.acquire())
  try {
    const s = p.stream()
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(p.governor.snapshot().queued, 1, 'the call waits for a free permit')
    controller.abort(new Error('caller deadline'))
    for await (const _event of s) {
      /* drain */
    }
    assert.equal((await s.result()).stopReason, 'aborted')
    assert.equal(p.requests(), 0)
    assert.equal(p.governor.snapshot().queued, 0)
  } finally {
    for (const release of held) release()
  }
  assert.equal(p.governor.snapshot().inFlight, 0)
})
