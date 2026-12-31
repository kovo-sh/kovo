/**
 * The pool tells its circuit when each attempt got its permit, on the circuit's own monotonic clock, so calls in flight
 * together count one blip once and a call sent before a trip never closes it. Real pool and router over a stubbed `fetch`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const MESSAGE = {
  ...{ type: 'message', id: 'msg', role: 'assistant', status: 'completed' },
  content: [{ type: 'output_text', text: 'served' }],
}
const SERVED = [
  { type: 'response.created', response: { id: 'resp', status: 'in_progress' } },
  {
    ...{ type: 'response.output_item.added', output_index: 0 },
    item: { ...MESSAGE, status: 'in_progress', content: [] },
  },
  { type: 'response.output_text.delta', output_index: 0, delta: 'served' },
  {
    type: 'response.completed',
    response: {
      ...{ id: 'resp', status: 'completed', output: [MESSAGE] },
      usage: { input_tokens: 10, output_tokens: 2 },
    },
  },
]
const served = () =>
  new Response(SERVED.map(e => `data: ${JSON.stringify(e)}\n\n`).join(''), {
    headers: { 'content-type': 'text/event-stream' },
  })
const failed = () => new Response('{"error":{"message":"upstream error"}}', { status: 500 })

let nextPort = 19_890

/** A one-profile pool whose replies the test releases by hand, on a hand-driven monotonic clock beside the real wall clock. */
function pool(serverErrorTripThreshold: number) {
  const port = nextPort++
  const profile: ResolvedModelProfile = {
    ...{ id: `started-at-${port}`, name: 'Started at', model: 'pool-model', enabled: true },
    ...{ endpoint: `http://127.0.0.1:${port}/v1`, key: `started-at-key-${port}-123456` },
    ...{ protocol: 'responses', priority: 100, contextWindow: 128_000, maxTokens: 4_096 },
    ...{ thinkingLevel: 'off', roleAffinity: 'any', retention: 'none', region: 'any' },
    ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    ...{ healthState: 'closed', cooldownUntil: null, lastError: null },
  }
  const clock = { t: 5_000 }
  const runtime = { ...liveHostRuntime, monotonicNow: () => clock.t }
  const circuitBreaker = new ProviderCircuitBreakerRouter({
    now: runtime.monotonicNow,
    serverErrorTripThreshold,
  })
  const starts: { ok: boolean; startedAtMs: number | undefined }[] = []
  const recordFailure = circuitBreaker.recordFailure.bind(circuitBreaker)
  circuitBreaker.recordFailure = (id, failure, session) => {
    starts.push({ ok: false, startedAtMs: failure.startedAtMs })
    return recordFailure(id, failure, session)
  }
  const recordSuccess = circuitBreaker.recordSuccess.bind(circuitBreaker)
  circuitBreaker.recordSuccess = (id, session, opts) => {
    starts.push({ ok: true, startedAtMs: opts?.startedAtMs })
    return recordSuccess(id, session, opts)
  }
  let onRequest: (reply: (res: Response) => void) => void = () => assert.fail('unexpected request')
  const { models, model } = providerPool(
    [profile],
    'started-at',
    {
      ...{ runtime, circuitBreaker, maxTransportRetries: 0 },
      timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 4_000 },
    },
    { fetch: () => new Promise<Response>(resolve => onRequest(resolve)) },
  )
  /** Sends one call at `atMs`; it resolves once the request is on the wire, to a function that answers it. */
  const send = async (atMs: number) => {
    clock.t = atMs
    const wire = Promise.withResolvers<(res: Response) => void>()
    onRequest = wire.resolve
    const settled = models
      .stream(model, {
        systemPrompt: 'Started at test.',
        messages: [{ role: 'user', content: 'hello', timestamp: 0 }],
        tools: [],
      })
      .result()
      .then(
        () => {},
        () => {},
      )
    const reply = await wire.promise
    return async (answeredAtMs: number, res: Response) => {
      clock.t = answeredAtMs
      reply(res)
      await settled
    }
  }
  return { send, starts, state: () => circuitBreaker.getProviderState(profile.id) }
}

test('failures of calls in flight together are one strike; a later failure is a second one', async () => {
  const { send, starts, state } = pool(2)
  const first = await send(5_000)
  const second = await send(5_100)
  await first(6_000, failed())
  await second(6_100, failed())
  assert.equal(state(), 'CLOSED', 'one blip never trips a two-strike circuit')

  const third = await send(6_200)
  await third(6_300, failed())
  assert.equal(state(), 'OPEN', 'an independent failure still trips it')
  assert.deepEqual(
    starts,
    [5_000, 5_100, 6_200].map(startedAtMs => ({ ok: false, startedAtMs })),
  )
})

test('a success sent before the trip leaves the circuit open; one sent after it closes the circuit', async () => {
  const { send, starts, state } = pool(1)
  const early = await send(5_000)
  const failing = await send(5_100)
  await failing(6_000, failed())
  assert.equal(state(), 'OPEN')
  await early(6_100, served())
  assert.equal(state(), 'OPEN', 'stale success')

  const late = await send(6_200)
  await late(6_300, served())
  assert.equal(state(), 'CLOSED')
  assert.deepEqual(starts, [
    { ok: false, startedAtMs: 5_100 },
    { ok: true, startedAtMs: 5_000 },
    { ok: true, startedAtMs: 6_200 },
  ])
})
