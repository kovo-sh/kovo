/**
 * Reasoning effort negotiation: an HTTP 400 that refuses only the effort VALUE and lists the supported ones keeps the
 * turn's reasoning at the nearest listed effort, learned once per `(endpoint, model)` pair; a refusal of the parameter
 * itself still strips it.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import {
  prepareOutboundPayload,
  withoutRejectedKnob,
} from '../src/server/runtime/llm/provider-wire-capabilities.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

type Target = Parameters<typeof prepareOutboundPayload>[0]
type Body = Record<string, unknown>

let seq = 0
const fresh = (protocol: Target['protocol'] = 'responses'): Target => ({
  endpoint: `https://effort-${seq++}.example.invalid/v1`,
  model: 'm',
  protocol,
})
const prepare = (target: Target, payload: Body) =>
  prepareOutboundPayload(target, { raw: JSON.stringify(payload), payload }, payload)
const errorBody = (message: string, param?: string) => JSON.stringify({ error: { message, param } })
const refusal = (effort: string, supported: string) =>
  errorBody(
    `Unsupported value: '${effort}' is not supported with this model. Supported values are: ${supported}.`,
  )
const body = (effort: string): Body => ({
  model: 'm',
  input: [{ role: 'user', content: 'ping' }],
  reasoning: { effort, summary: 'auto' },
  include: ['reasoning.encrypted_content'],
})
const effortIn = (payload: Readonly<Body>) =>
  (payload.reasoning as { effort?: string } | undefined)?.effort

/** The structured lines written while the test runs. */
function captureEvents(t: TestContext): () => Body[] {
  const warn = t.mock.method(console, 'warn', () => {})
  return () => warn.mock.calls.map(call => JSON.parse(String(call.arguments[0])) as Body)
}

test('a refused medium is negotiated to high, keeps every other option, and is remembered', t => {
  const events = captureEvents(t)
  const target = fresh()
  const retry = withoutRejectedKnob(
    target,
    prepare(target, body('medium')),
    400,
    refusal('medium', "'none', 'low', 'high', and 'max'"),
  )
  assert.deepEqual(JSON.parse(retry!.body), body('high'))
  assert.deepEqual(prepare(target, body('medium')).payload, body('high'))
  const listed = body('low')
  assert.equal(prepare(target, listed).payload, listed, 'a supported effort is sent untouched')
  assert.equal(effortIn(prepare(target, body('xhigh')).payload), 'high', 'unlisted: no second 400')
  assert.equal(effortIn(prepare(target, body('none')).payload), 'none', 'reasoning off stays off')
  assert.equal(effortIn(prepare({ ...target, model: 'other' }, body('medium')).payload), 'medium')
  assert.deepEqual(events(), [
    {
      event: 'reasoning_effort_negotiated',
      from: 'medium',
      to: 'high',
      model: 'm',
      protocol: 'responses',
    },
  ])
})

test('each refused effort takes its nearest supported replacement, never none', t => {
  captureEvents(t)
  for (const [requested, supported, expected] of [
    ['medium', "'none', 'low'", 'low'],
    ['medium', "'none', 'max'", 'max'],
    ['medium', 'none, low, high, and max', 'high'],
    ['high', "'low', 'medium', 'max'", 'medium'],
    ['high', "'low', 'max'", 'max'],
    ['high', "'none', 'low'", 'low'],
    ['low', "'minimal', 'medium', 'high'", 'minimal'],
    ['low', "'medium', 'high'", 'medium'],
    ['max', "'low', 'medium', 'high'", 'high'],
    ['xhigh', "'low', 'medium'", 'medium'],
    ['none', "'low', 'high'", 'low'],
  ] as const) {
    const label = `${requested} -> ${expected} of ${supported}`
    const target = fresh()
    const error = refusal(requested, supported)
    const retry = withoutRejectedKnob(target, prepare(target, body(requested)), 400, error)
    assert.equal(effortIn(retry!.payload), expected, label)
    assert.equal(effortIn(prepare(target, body(requested)).payload), expected, `cached: ${label}`)
  }
})

test('chat-completions: reasoning_effort is negotiated in its own shape', t => {
  captureEvents(t)
  const target = fresh('chat-completions')
  const chat = { model: 'm', messages: [], reasoning_effort: 'medium' }
  const error = errorBody(
    "Unsupported value: 'reasoning_effort' does not support 'medium' with this model. Supported values are: 'low' and 'high'.",
    'reasoning_effort',
  )
  const retry = withoutRejectedKnob(target, prepare(target, chat), 400, error)
  assert.deepEqual(JSON.parse(retry!.body), { ...chat, reasoning_effort: 'high' })
  assert.deepEqual(prepare(target, chat).payload, { ...chat, reasoning_effort: 'high' })
})

test('a refused parameter, or a refusal that offers no other effort, strips and is remembered', t => {
  const events = captureEvents(t)
  const without = 'refused_without_alternatives'
  const cases = [
    [errorBody("Unsupported parameter: 'reasoning' is not supported with this model."), without],
    [
      errorBody("Unsupported parameter: 'reasoning.effort'. Supported values are: 'low', 'high'."),
      without,
    ],
    [errorBody("Unsupported value: 'medium'"), without],
    [
      errorBody("Unsupported value: 'auto'. Supported values are: 'low'.", 'reasoning.summary'),
      without,
    ],
    [refusal('medium', "'none'"), 'no_supported_effort_left'],
    [refusal('medium', "'none' and 'medium'"), 'no_supported_effort_left'],
  ] as const
  for (const [error] of cases) {
    const target = fresh()
    const retry = withoutRejectedKnob(target, prepare(target, body('medium')), 400, error)
    const stripped = { model: 'm', input: body('medium').input }
    assert.deepEqual(retry?.payload, stripped, error)
    assert.deepEqual(prepare(target, body('high')).payload, stripped, `remembered: ${error}`)
  }
  assert.deepEqual(
    events().map(({ event, from, reason }) => ({ event, from, reason })),
    cases.map(([, reason]) => ({ event: 'reasoning_stripped', from: 'medium', reason })),
  )
})

test('refused negotiated efforts: one more listed value, then a strip, then no re-send', t => {
  const events = captureEvents(t)
  const target = fresh()
  const supported = "'none', 'minimal', 'low', 'high', and 'max'"
  let wire = prepare(target, body('medium'))
  const sent: (string | undefined)[] = [effortIn(wire.payload)]
  for (;;) {
    const effort = effortIn(wire.payload) ?? 'medium'
    const next = withoutRejectedKnob(target, wire, 400, refusal(effort, supported))
    if (next === null) break
    wire = next
    sent.push(effortIn(wire.payload))
  }
  assert.deepEqual(sent, ['medium', 'high', 'low', undefined])
  assert.equal(effortIn(prepare(target, body('medium')).payload), undefined)
  assert.deepEqual(
    events().map(({ event, from, to, reason }) => [event, from, to ?? reason]),
    [
      ['reasoning_effort_negotiated', 'medium', 'high'],
      ['reasoning_effort_negotiated', 'high', 'low'],
      ['reasoning_stripped', 'low', 'negotiated_efforts_refused'],
    ],
  )
})

test('a terse refusal of the negotiated effort still uses the list the pair gave before', t => {
  captureEvents(t)
  const target = fresh()
  const first = prepare(target, body('medium'))
  const high = withoutRejectedKnob(target, first, 400, refusal('medium', "'low', 'high'"))
  const low = withoutRejectedKnob(target, high!, 400, errorBody("Unsupported value: 'high'"))
  assert.equal(effortIn(low!.payload), 'low')
  assert.equal(effortIn(prepare(target, body('medium')).payload), 'low')
})

const served = () =>
  new Response(
    [
      { type: 'response.created', response: { id: 'r', status: 'in_progress' } },
      {
        type: 'response.output_item.added',
        output_index: 0,
        item: { type: 'message', id: 'm', role: 'assistant', content: [] },
      },
      { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'ok' },
      { type: 'response.completed', response: { id: 'r', status: 'completed', output: [] } },
    ]
      .map(event => `data: ${JSON.stringify(event)}\n\n`)
      .join(''),
    { status: 200, headers: { 'content-type': 'text/event-stream' } },
  )

/** Runs `turns` pool turns at `medium` against a provider that takes only `accepted`; returns every body it received. */
async function runTurns(accepted: readonly string[], turns: number): Promise<Body[]> {
  const profile: ResolvedModelProfile = {
    id: 'prof-effort',
    name: 'Effort Fixture',
    endpoint: `http://127.0.0.1:${18_700 + seq++}/v1`,
    model: 'effort-fixture',
    protocol: 'responses',
    key: 'fixture-key-effort-1',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 4096,
    thinkingLevel: 'medium',
    roleAffinity: 'any',
    inputCostPerMtok: 0.1,
    cachedInputCostPerMtok: 0.01,
    outputCostPerMtok: 0.2,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
  const bodies: Body[] = []
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const sent = JSON.parse(String(init?.body)) as Body
    bodies.push(sent)
    const effort = effortIn(sent)
    if (effort === undefined || accepted.includes(effort)) return served()
    return new Response(refusal(effort, "'none', 'low', 'high', and 'max'"), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })
  }) as typeof fetch
  for (let turn = 0; turn < turns; turn++) {
    const { models, model } = providerPool(
      [profile],
      'worker-investigation',
      {
        maxTransportRetries: 0,
        transportRetryBaseMs: 0,
        timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 5_000 },
      },
      { fetch: fetchImpl },
    )
    const stream = models.stream(model, {
      systemPrompt: 'probe',
      messages: [{ role: 'user', content: 'ping', timestamp: 0 }],
      tools: [],
    })
    for await (const _event of stream) {
      /* drain */
    }
    const result = await stream.result()
    assert.equal(result.stopReason, 'stop', result.errorMessage ?? '')
  }
  return bodies
}

test('transport: the first turn pays one 400, later turns send the negotiated effort at once', async t => {
  captureEvents(t)
  const bodies = await runTurns(['low', 'high', 'max'], 2)
  assert.deepEqual(bodies.map(effortIn), ['medium', 'high', 'high'])
  assert.deepEqual(bodies[1]!.input, bodies[0]!.input, 'the prompt is re-sent unchanged')
  assert.deepEqual(bodies[1]!.include, bodies[0]!.include)
})

test('transport: a provider that refuses its own listed efforts is served without reasoning', async t => {
  captureEvents(t)
  const bodies = await runTurns([], 2)
  assert.deepEqual(bodies.map(effortIn), ['medium', 'high', 'low', undefined, undefined])
})
