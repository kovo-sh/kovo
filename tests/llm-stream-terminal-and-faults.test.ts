/**
 * A finished model turn is served exactly once, and a stream Kovo itself refuses is never re-sent.
 *
 * Drives `sanitizeProviderStream` directly, and the real `provider()` / `providerPool()` over a 127.0.0.1 SSE server
 * (egress gateway path) for the attempt counts and the recorded telemetry outcome.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, test, type TestContext } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  classifyProviderFailure,
  provider,
  providerPool,
  type ProviderOptions,
} from '../src/server/runtime/llm/provider.ts'
import { sanitizeProviderStream } from '../src/server/runtime/llm/provider-stream.ts'
import {
  decodeSseDeltas,
  type StreamFault,
} from '../src/server/runtime/llm/provider-stream-inbound.ts'
import { SseUsageAccumulator } from '../src/server/runtime/llm/provider-stream-usage.ts'
import { disposeRunTokenTelemetry } from '../src/server/runtime/llm/token-telemetry.ts'
import { measuredRunTelemetry } from './helpers/run-telemetry.ts'
import { withEnv } from './helpers/with-env.ts'

const key = 'inert-terminal-fixture-key-0001'
type Wire = Record<string, unknown> | '[DONE]'
const frame = (f: Wire): string => `data: ${f === '[DONE]' ? f : JSON.stringify(f)}\n\n`
const sse = (frames: readonly Wire[]): string => frames.map(frame).join('')

const answer = 'The answer.'
const messageItem = {
  type: 'message',
  id: 'msg_1',
  role: 'assistant',
  status: 'completed',
  content: [{ type: 'output_text', text: answer, annotations: [] }],
}
const completedTurn: readonly Wire[] = [
  {
    type: 'response.output_item.added',
    output_index: 0,
    item: { ...messageItem, status: 'in_progress', content: [] },
  },
  {
    type: 'response.content_part.added',
    output_index: 0,
    content_index: 0,
    part: { type: 'output_text', text: '', annotations: [] },
  },
  { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: answer },
  { type: 'response.output_item.done', output_index: 0, item: messageItem },
  {
    type: 'response.completed',
    response: {
      id: 'resp_1',
      status: 'completed',
      output: [messageItem],
      usage: { input_tokens: 10, output_tokens: 3 },
    },
  },
]
const lateFrame = { type: 'response.output_text.delta', output_index: 0, delta: 'late' }

const runIds: string[] = []
afterEach(() => {
  for (const id of runIds.splice(0)) disposeRunTokenTelemetry(id)
})

/** Serves every request with `respond`; `calls()` is the number of model requests that reached the wire. */
async function loopback(t: TestContext, respond: (res: ServerResponse) => void) {
  let calls = 0
  const server = createServer((req, res) => {
    calls += 1
    req.resume()
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      respond(res)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const { port } = server.address() as AddressInfo
  return { endpoint: `http://127.0.0.1:${port}/v1`, calls: () => calls }
}

const profile = (id: string, endpoint: string, priority = 100): ResolvedModelProfile => ({
  id,
  name: id,
  endpoint,
  model: 'terminal-model',
  protocol: 'responses',
  key,
  priority,
  enabled: true,
  contextWindow: 131_072,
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
})

async function drive(
  open: (options: ProviderOptions) => Pick<ReturnType<typeof provider>, 'models' | 'model'>,
  runId: string,
  extra: Partial<ProviderOptions> = {},
  onEvent: (type: string) => void = () => {},
) {
  runIds.push(runId)
  return withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' }, async () => {
    const { models, model } = open({
      runId,
      timeouts: { kind: 'explicit', firstEventMs: 1_000, idleMs: 1_000, totalMs: 3_000 },
      maxTransportRetries: 2,
      transportRetryBaseMs: 1,
      ...extra,
    })
    const stream = models.stream(model, {
      systemPrompt: 'loopback',
      messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }],
      tools: [],
    })
    for await (const event of stream) onEvent(event.type)
    return stream.result()
  })
}

const textOf = (content: readonly unknown[]): string =>
  content.map(part => (part as { text?: string }).text ?? '').join('')

function bodyOf(text: string, onCancel: () => void = () => {}): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start: controller => controller.enqueue(new TextEncoder().encode(text)),
    cancel: onCancel,
  })
}

describe('terminal frame closes the stream', () => {
  for (const [name, protocol, turn] of [
    ['Responses `response.completed`', 'responses', sse([{ type: 'response.completed' }])],
    [
      'Messages `message_stop`',
      'messages',
      'event: message_stop\n' + frame({ type: 'message_stop' }),
    ],
    ['Chat Completions `[DONE]`', 'chat-completions', sse(['[DONE]'])],
  ] as const) {
    test(`${name}: trailing frames are dropped and the open upstream is released`, async () => {
      const released = Promise.withResolvers<void>()
      const wire = turn + frame(lateFrame) + 'data: not json\n\n'
      const upstream = bodyOf(wire, released.resolve)
      const seen: unknown[] = []
      const out = await new Response(
        sanitizeProviderStream(upstream, key, protocol, { onFrame: data => seen.push(data) }),
      ).text()
      assert.equal(out, turn)
      assert.equal(seen.length, 1, 'observers never see a frame after the turn ended')
      await released.promise
    })
  }

  test('a turn with no terminal frame is still released at end of body', async () => {
    const wire = sse([lateFrame])
    const body = new Response(wire).body!
    assert.equal(await new Response(sanitizeProviderStream(body, key, 'responses')).text(), wire)
  })

  test('a secret split across frames and a tool-argument cookie are redacted in the released turn', async () => {
    const args = JSON.stringify({
      cookie: 'inert-cookie',
      headers: { Cookie: 'probe=1' },
      note: key,
    })
    const cut = args.indexOf(key) + 8
    const delta = (text: string) => ({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      delta: text,
    })
    const turn = [delta(args.slice(0, cut)), delta(args.slice(cut)), { type: 'response.completed' }]
    const out = await new Response(
      sanitizeProviderStream(bodyOf(sse(turn)), key, 'responses'),
    ).text()
    const joined = [...out.matchAll(/^data: (.*)$/gm)]
      .map(m => (JSON.parse(m[1] ?? '') as { delta?: string }).delta ?? '')
      .join('')
    assert.deepEqual(JSON.parse(joined), {
      cookie: '[redacted]',
      headers: { Cookie: 'probe=1' },
      note: '[redacted]',
    })
  })

  for (const [name, after] of [
    ['an extra frame', (res: ServerResponse) => res.end(frame(lateFrame))],
    ['a socket reset', (res: ServerResponse) => setImmediate(() => res.destroy())],
  ] as const) {
    test(`${name} after completion serves the paid turn in one attempt, with no failover`, async t => {
      const primary = await loopback(t, res => {
        res.write(sse(completedTurn), () => after(res))
      })
      const backup = await loopback(t, res => res.end(sse(completedTurn)))
      const pool = [profile('a', primary.endpoint, 200), profile('b', backup.endpoint)]
      const result = await drive(options => providerPool(pool, 'terminal', options), `run-${name}`)
      assert.equal(result.stopReason, 'stop')
      assert.equal(textOf(result.content), answer)
      assert.deepEqual([primary.calls(), backup.calls()], [1, 0])
    })
  }
})

describe('local stream faults are typed and never retried', () => {
  const faults: readonly [StreamFault['kind'], 'responses' | 'messages', string][] = [
    ['invalid_frame', 'responses', 'data: {"type":\n\n'],
    ['event_mismatch', 'messages', 'event: message_start\n' + frame({ type: 'message_stop' })],
    ['response_limit', 'responses', ': ' + 'x'.repeat(2_048) + '\n\n'],
  ]
  for (const [code, protocol, wire] of faults) {
    test(`${code} is named, and rejects as no failure of the provider`, async () => {
      const told: StreamFault[] = []
      const out = sanitizeProviderStream(bodyOf(wire), key, protocol, {
        responseLimit: 1_024,
        onFault: fault => told.push(fault),
      })
      await assert.rejects(new Response(out).text(), error => {
        assert.ok(error instanceof Error)
        assert.deepEqual(told, [{ kind: code, message: error.message }])
        assert.equal(classifyProviderFailure(error), null, 'never a transient provider failure')
        return true
      })
    })
  }

  for (const [code, wire] of [
    ['invalid_frame', 'data: {"type":\n\n'],
    ['response_limit', ': ' + 'x'.repeat(2_048) + '\n\n'],
  ] as const) {
    test(`${code} over the wire costs one attempt and records no retryable failure`, async t => {
      const server = await loopback(t, res => res.end(wire))
      let lastFailure: ReturnType<typeof provider>['lastFailure'] | undefined
      const result = await drive(
        options => {
          const built = provider(profile('a', server.endpoint), 'fault', options)
          lastFailure = built.lastFailure
          return built
        },
        `run-fault-${code}`,
        { responseLimit: 1_024 },
      )
      assert.equal(result.stopReason, 'error')
      assert.equal(server.calls(), 1)
      assert.equal(lastFailure?.(), null)
    })
  }

  for (const [name, cacheRead, outcome] of [
    ['a count no number can be read from', { toString: 0 }, ['error', /frame.*TypeError/]],
    ['a plain count', 4, ['stop', /^$/]],
  ] as const) {
    test(`usage with ${name}: Kovo's own reading error is never a dropped connection`, async t => {
      const done = {
        type: 'response.completed',
        response: {
          id: 'resp_1',
          status: 'completed',
          output: [messageItem],
          usage: { input_tokens: 10, output_tokens: 3, cache_read_input_tokens: cacheRead },
        },
      }
      const server = await loopback(t, res => res.end(sse([...completedTurn.slice(0, -1), done])))
      let lastFailure: ReturnType<typeof provider>['lastFailure'] | undefined
      const result = await drive(options => {
        const built = provider(profile('a', server.endpoint), 'usage', options)
        lastFailure = built.lastFailure
        return built
      }, `run-usage-${name}`)
      assert.equal(lastFailure?.(), null)
      assert.equal(result.stopReason, outcome[0])
      assert.match(result.errorMessage ?? '', outcome[1])
      assert.equal(server.calls(), 1)
    })
  }

  test('a frame observer that throws rejects the stream with its cause', async () => {
    const bug = new Error('observer bug')
    const told: StreamFault['kind'][] = []
    const out = sanitizeProviderStream(bodyOf(sse(completedTurn)), key, 'responses', {
      onFault: ({ kind }) => told.push(kind),
      onFrame: () => {
        throw bug
      },
    })
    await assert.rejects(new Response(out).text(), error => {
      assert.ok(error instanceof Error)
      assert.deepEqual([told, error.cause], [['frame_observer_failed'], bug])
      assert.equal(classifyProviderFailure(error), null)
      return true
    })
  })

  test('a body cut off inside a frame stays a retryable dropped connection', async t => {
    const server = await loopback(t, res => res.end('data: {"type":"response.output_te'))
    let lastFailure: ReturnType<typeof provider>['lastFailure'] | undefined
    const result = await drive(options => {
      const built = provider(profile('a', server.endpoint), 'cut', options)
      lastFailure = built.lastFailure
      return built
    }, 'run-cut-frame')
    assert.equal(result.stopReason, 'error')
    assert.deepEqual([lastFailure?.()?.kind, lastFailure?.()?.retryable], ['stream_drop', true])
    assert.equal(lastFailure?.()?.errorCauseCode, 'invalid_frame')
  })
})

describe('a dropped tool call is an error, a truncated reply is truncated', () => {
  const call = {
    type: 'function_call',
    id: 'fc_1',
    call_id: 'call_1',
    name: 'probe',
    arguments: '',
  }
  const partial: readonly Wire[] = [
    { type: 'response.output_item.added', output_index: 0, item: call },
    {
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      item_id: 'fc_1',
      delta: '{"q":"a',
    },
  ]
  const open = (endpoint: string) => (options: ProviderOptions) =>
    provider(profile('a', endpoint), 'tool-drop', options)

  test('a connection reset mid tool call records no truncated tool call', async t => {
    const server = await loopback(t, res => {
      res.write(sse(partial), () => setTimeout(() => res.destroy(), 20))
    })
    const result = await drive(open(server.endpoint), 'run-tool-drop')
    assert.equal(result.stopReason, 'error')
    assert.equal(measuredRunTelemetry('run-tool-drop').truncatedToolCalls, 0)
  })

  test('a completed reply cut by the output limit still records the truncated tool call', async t => {
    const incomplete = {
      type: 'response.incomplete',
      response: {
        id: 'resp_1',
        status: 'incomplete',
        incomplete_details: { reason: 'max_output_tokens' },
        output: [],
        usage: { input_tokens: 10, output_tokens: 3 },
      },
    }
    const server = await loopback(t, res => res.end(sse([...partial, incomplete])))
    await drive(open(server.endpoint), 'run-tool-truncated')
    assert.equal(measuredRunTelemetry('run-tool-truncated').truncatedToolCalls, 1)
  })
})

test('one delta walk: mirrored reasoning is redacted twice but billed once', () => {
  const data = {
    choices: [
      { index: 0, delta: { reasoning_content: 'think', reasoning: 'think', content: 'ok' } },
    ],
  }
  assert.deepEqual(
    decodeSseDeltas(data).map(d => [d.part.field, d.channel, d.mirrored]),
    [
      ['content', 'text', false],
      ['reasoning_content', 'reasoning', false],
      ['reasoning', 'reasoning', true],
    ],
  )
  const usage = new SseUsageAccumulator()
  usage.feedData(data)
  assert.equal(usage.streamedDeltaCharsSnapshot(), 'think'.length + 'ok'.length)
})

describe('an accepted HTTP 200 fails over until the model produces output', () => {
  const created: Wire = { type: 'response.created', response: { id: 'r', status: 'in_progress' } }
  const overloaded: Wire = { type: 'error', error: { code: 'server_error', message: 'overloaded' } }
  // Only an error frame earns the primary its one re-send; a stall or reset moves to the backup at once.
  const faults: readonly [string, (res: ServerResponse) => void, number][] = [
    ['an in-stream error frame', res => res.end(sse([created, overloaded])), 2],
    ['a keepalive then a stall', res => res.write(': PROCESSING\n\n' + sse([created])), 1],
    [
      'a keepalive then a reset',
      res => res.write(': PROCESSING\n\n', () => setTimeout(() => res.destroy(), 20)),
      1,
    ],
  ]
  for (const [name, fault, attempts] of faults) {
    test(`${name} is served by the backup after ${attempts} primary attempt(s), with one start event`, async t => {
      const primary = await loopback(t, fault)
      const backup = await loopback(t, res => res.end(sse(completedTurn)))
      const pool = [profile('a', primary.endpoint, 200), profile('b', backup.endpoint)]
      const types: string[] = []
      const result = await drive(
        options => providerPool(pool, 'pre-token', options),
        `run-pre-token-${name}`,
        { timeouts: { kind: 'explicit', firstEventMs: 200, idleMs: 200, totalMs: 3_000 } },
        type => types.push(type),
      )
      assert.equal(textOf(result.content), answer)
      assert.deepEqual([primary.calls(), backup.calls()], [attempts, 1])
      assert.equal(types.filter(type => type === 'start').length, 1)
      assert.ok(!types.includes('error'))
    })
  }

  test('a drop after model output is surfaced, never re-sent to the backup', async t => {
    const partial: Wire = { type: 'response.output_text.delta', output_index: 0, delta: 'half' }
    const primary = await loopback(t, res => {
      res.write(sse([created, partial]), () => setTimeout(() => res.destroy(), 20))
    })
    const backup = await loopback(t, res => res.end(sse(completedTurn)))
    const pool = [profile('a', primary.endpoint, 200), profile('b', backup.endpoint)]
    const result = await drive(
      options => providerPool(pool, 'post-token', options),
      'run-post-token',
    )
    assert.equal(result.stopReason, 'error')
    assert.deepEqual([primary.calls(), backup.calls()], [1, 0])
  })

  test('a lone profile is not re-sent a prompt whose stream it already accepted', async t => {
    const server = await loopback(t, res => res.end(sse([created, overloaded])))
    const result = await drive(
      options => provider(profile('a', server.endpoint), 'solo', options),
      'run-solo-accepted',
    )
    assert.equal(result.stopReason, 'error')
    assert.equal(server.calls(), 1)
  })

  test('overlapping calls on one pool each surface their own failure', async () => {
    let calls = 0
    const refuse: typeof fetch = async () => {
      const status = ++calls === 1 ? 401 : 503
      return new Response('{}', { status, headers: { 'content-type': 'application/json' } })
    }
    const options: ProviderOptions = {
      timeouts: { kind: 'explicit', firstEventMs: 1_000, idleMs: 1_000, totalMs: 3_000 },
      maxTransportRetries: 0,
    }
    const lone = [profile('overlap', 'https://overlap.provider.test/v1')]
    const { models, model } = providerPool(lone, 'overlap', options, { fetch: refuse })
    const call = () => models.stream(model, { messages: [], tools: [] }).result()
    const settled = await Promise.allSettled([call(), call()])
    const statuses = settled.map(s => (s.status === 'rejected' ? s.reason.status : null))
    assert.deepEqual(statuses.sort(), [401, 503])
  })
})
