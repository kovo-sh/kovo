/**
 * Chaos gate for the pool's safe window on every wire protocol: an HTTP 200 that never produces model output fails over
 * to the backup, one that did is never re-sent, and a cut-off tool call is told apart from a truncated reply.
 *
 * Drives the real `providerPool([A, B])` over 127.0.0.1 SSE servers (egress gateway path).
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, test, type TestContext } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  providerPool,
  TOOL_CALL_ARGS_ERROR_PREFIX,
  type ProviderOptions,
} from '../src/server/runtime/llm/provider.ts'
import { sseFrameProgress } from '../src/server/runtime/llm/provider-stream-inbound.ts'
import { disposeRunTokenTelemetry } from '../src/server/runtime/llm/token-telemetry.ts'
import { withEnv } from './helpers/with-env.ts'

type Protocol = ResolvedModelProfile['protocol']
type Wire = Record<string, unknown> | '[DONE]'
type Respond = (res: ServerResponse) => void
type Telemetry = Parameters<NonNullable<ProviderOptions['onTelemetry']>>[0]

/** One tool call of a scripted reply: its raw argument text exactly as streamed. */
interface ScriptedCall {
  readonly id: string
  readonly args: string
}

const answer = 'Served by the backup.'
const eventName = (frame: Wire): string =>
  frame !== '[DONE]' && typeof frame.type === 'string' ? `event: ${frame.type}\n` : ''
const sse = (frames: readonly Wire[]): string =>
  frames.map(f => `${eventName(f)}data: ${f === '[DONE]' ? f : JSON.stringify(f)}\n\n`).join('')

/** How each protocol spells the same turn. */
interface Dialect {
  /** Frames a provider sends on acceptance, before the model produced anything. */
  readonly opening: readonly Wire[]
  readonly overloaded: Wire
  readonly text: (text: string) => readonly Wire[]
  readonly call: (call: ScriptedCall, index: number) => readonly Wire[]
  readonly end: (reason: 'finished' | 'token_limit', calls: number) => readonly Wire[]
}

const responsesCall = ({ id, args }: ScriptedCall) => ({
  type: 'function_call',
  id: `fc_${id}`,
  call_id: id,
  name: 'probe',
  arguments: args,
})
const chatChunk = (delta: Record<string, unknown>, finish: string | null = null): Wire => ({
  id: 'chat_1',
  choices: [{ index: 0, delta, finish_reason: finish }],
})
const dialects: Readonly<Record<Protocol, Dialect>> = {
  responses: {
    opening: [{ type: 'response.created', response: { id: 'r', status: 'in_progress' } }],
    overloaded: { type: 'error', error: { type: 'overloaded_error', message: 'busy' } },
    text: text => {
      const item = { type: 'message', id: 'msg_1', role: 'assistant' }
      const part = { type: 'output_text', text: '', annotations: [] }
      return [
        { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
        { type: 'response.content_part.added', output_index: 0, content_index: 0, part },
        { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: text },
        {
          type: 'response.output_item.done',
          output_index: 0,
          item: { ...item, content: [{ ...part, text }] },
        },
      ]
    },
    call: (call, index) => [
      {
        type: 'response.output_item.added',
        output_index: index,
        item: responsesCall({ ...call, args: '' }),
      },
      {
        type: 'response.function_call_arguments.delta',
        output_index: index,
        item_id: `fc_${call.id}`,
        delta: call.args,
      },
      { type: 'response.output_item.done', output_index: index, item: responsesCall(call) },
    ],
    end: reason => [
      reason === 'finished'
        ? { type: 'response.completed', response: { id: 'r', status: 'completed', output: [] } }
        : {
            type: 'response.incomplete',
            response: {
              id: 'r',
              status: 'incomplete',
              incomplete_details: { reason: 'max_output_tokens' },
              output: [],
            },
          },
    ],
  },
  'chat-completions': {
    opening: [chatChunk({ role: 'assistant', content: '' })],
    overloaded: { error: { type: 'overloaded_error', message: 'busy' } },
    text: text => [chatChunk({ content: text })],
    call: ({ id, args }, index) => [
      chatChunk({
        tool_calls: [{ index, id, type: 'function', function: { name: 'probe', arguments: '' } }],
      }),
      chatChunk({ tool_calls: [{ index, function: { arguments: args } }] }),
    ],
    end: (reason, calls) => [
      chatChunk({}, reason === 'token_limit' ? 'length' : calls > 0 ? 'tool_calls' : 'stop'),
      '[DONE]',
    ],
  },
  messages: {
    opening: [
      {
        type: 'message_start',
        message: { id: 'm', role: 'assistant', content: [], usage: { input_tokens: 5 } },
      },
    ],
    overloaded: { type: 'error', error: { type: 'overloaded_error', message: 'busy' } },
    text: text => [
      { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
      { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text } },
      { type: 'content_block_stop', index: 0 },
    ],
    call: ({ id, args }, index) => [
      {
        type: 'content_block_start',
        index,
        content_block: { type: 'tool_use', id, name: 'probe', input: {} },
      },
      {
        type: 'content_block_delta',
        index,
        delta: { type: 'input_json_delta', partial_json: args },
      },
      { type: 'content_block_stop', index },
    ],
    end: (reason, calls) => [
      {
        type: 'message_delta',
        delta: {
          stop_reason:
            reason === 'token_limit' ? 'max_tokens' : calls > 0 ? 'tool_use' : 'end_turn',
        },
        usage: { output_tokens: 3 },
      },
      { type: 'message_stop' },
    ],
  },
}
const protocols: readonly Protocol[] = ['responses', 'chat-completions', 'messages']

const textTurn = (d: Dialect): string =>
  sse([...d.opening, ...d.text(answer), ...d.end('finished', 0)])
const callTurn = (
  d: Dialect,
  calls: readonly ScriptedCall[],
  reason: 'finished' | 'token_limit',
): string => sse([...d.opening, ...calls.flatMap(d.call), ...d.end(reason, calls.length)])

/** Writes `wire`, then resets the TCP connection (`ECONNRESET` on the client). */
const thenReset =
  (wire: string): Respond =>
  res => {
    res.write(wire, () => setTimeout(() => res.socket?.resetAndDestroy(), 20))
  }

const runIds: string[] = []
afterEach(() => {
  for (const id of runIds.splice(0)) disposeRunTokenTelemetry(id)
})

/** Serves every request with an accepted event stream; `calls()` counts the requests that reached the wire. */
async function upstream(t: TestContext, respond: Respond) {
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

/** One turn on `providerPool([A, B])`, where B always serves `answer`. */
async function runPool(t: TestContext, protocol: Protocol, primary: Respond) {
  const a = await upstream(t, primary)
  const b = await upstream(t, res => res.end(textTurn(dialects[protocol])))
  const runId = `start-failover-${new URL(a.endpoint).port}`
  runIds.push(runId)
  const profile = (id: string, endpoint: string, priority: number): ResolvedModelProfile => ({
    id: `${runId}-${id}`,
    name: id,
    endpoint,
    model: 'chaos-model',
    protocol,
    key: 'inert-start-failover-fixture-key',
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
  const telemetry: Telemetry[] = []
  const events: string[] = []
  const result = await withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' }, async () => {
    const pool = [profile('a', a.endpoint, 200), profile('b', b.endpoint, 100)]
    const { models, model } = providerPool(pool, 'start-failover', {
      runId,
      timeouts: { kind: 'explicit', firstEventMs: 200, idleMs: 200, totalMs: 3_000 },
      maxTransportRetries: 2,
      transportRetryBaseMs: 1,
      onTelemetry: event => telemetry.push(event),
    })
    const stream = models.stream(model, {
      systemPrompt: 'loopback',
      messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }],
      tools: [],
    })
    for await (const event of stream) events.push(event.type)
    return stream.result()
  })
  return { result, events, telemetry, hits: [a.calls(), b.calls()] }
}

const textOf = (content: readonly unknown[]): string =>
  content.map(part => (part as { text?: string }).text ?? '').join('')
/** Per tool call: the stamped argument error, or `null` for a call that may run. */
const argumentErrors = (content: readonly unknown[]): (string | null)[] =>
  content
    .map(part => part as { type?: string; argumentsError?: string })
    .filter(part => part.type === 'toolCall')
    .map(part => part.argumentsError ?? null)

for (const protocol of protocols) {
  const dialect = dialects[protocol]
  const opening = ': PROCESSING\n\n' + sse(dialect.opening)

  describe(`${protocol}: an accepted HTTP 200 stays in the safe window until output arrives`, () => {
    // Only an error frame earns the primary its one re-send; a stall or reset moves to the backup at once.
    const faults: readonly [string, Respond, number][] = [
      ['a keepalive then a stall', res => res.write(opening), 1],
      ['an in-stream overloaded_error', res => res.end(opening + sse([dialect.overloaded])), 2],
      ['a keepalive then a connection reset', thenReset(opening), 1],
    ]
    for (const [name, fault, primaryHits] of faults) {
      test(`${name} is served by the backup with one start event`, async t => {
        const { result, events, hits } = await runPool(t, protocol, fault)
        assert.equal(result.stopReason, 'stop')
        assert.equal(textOf(result.content), answer)
        assert.deepEqual(hits, [primaryHits, 1])
        assert.equal(events.filter(type => type === 'start').length, 1)
        assert.ok(!events.includes('error'))
      })
    }

    test('a healthy primary serves alone', async t => {
      const { result, hits } = await runPool(t, protocol, res => res.end(textTurn(dialect)))
      assert.equal(textOf(result.content), answer)
      assert.deepEqual(hits, [1, 0])
    })
  })

  describe(`${protocol}: a dropped tool call is not a truncated one`, () => {
    test('a reset mid tool call is an error with no truncated call, and is never re-sent', async t => {
      const partial = dialect.call({ id: 'call_1', args: '{"q":"a' }, 0).slice(0, 2)
      const wire = sse([...dialect.opening, ...partial])
      const { result, telemetry, hits } = await runPool(t, protocol, thenReset(wire))
      assert.equal(result.stopReason, 'error')
      assert.deepEqual(hits, [1, 0])
      assert.deepEqual(
        telemetry.map(e => [e.outcome, e.truncatedToolCalls ?? 0]),
        [['error', 0]],
      )
    })

    for (const [name, args] of [
      ['partial JSON', '{"q":"a'],
      ['no argument bytes', ''],
    ] as const) {
      test(`a call cut off by the token limit with ${name} carries an argument error`, async t => {
        // The first call legitimately has no arguments: only the call the limit cut off is an error.
        const calls = [
          { id: 'call_1', args: '' },
          { id: 'call_2', args },
        ]
        const wire = callTurn(dialect, calls, 'token_limit')
        const { result, telemetry, hits } = await runPool(t, protocol, res => res.end(wire))
        const [complete, cut] = argumentErrors(result.content)
        assert.equal(complete, null)
        assert.ok(cut?.startsWith(`${TOOL_CALL_ARGS_ERROR_PREFIX} (truncated_json, `), String(cut))
        assert.deepEqual(hits, [1, 0])
        assert.deepEqual(
          telemetry.map(e => [e.outcome, e.truncatedToolCalls]),
          [['truncated', 1]],
        )
      })
    }

    test('malformed JSON in a finished reply carries an argument error', async t => {
      const wire = callTurn(dialect, [{ id: 'call_1', args: '{"q":1,}' }], 'finished')
      const { result } = await runPool(t, protocol, res => res.end(wire))
      const [error] = argumentErrors(result.content)
      assert.ok(
        error?.startsWith(`${TOOL_CALL_ARGS_ERROR_PREFIX} (malformed_json, `),
        String(error),
      )
    })

    test('a finished call without arguments, or with valid ones, carries none', async t => {
      const calls = [
        { id: 'call_1', args: '{"q":1}' },
        { id: 'call_2', args: '' },
      ]
      const wire = callTurn(dialect, calls, 'finished')
      const { result } = await runPool(t, protocol, res => res.end(wire))
      assert.deepEqual(argumentErrors(result.content), [null, null])
    })
  })

  test(`${protocol}: only output or an error ends the first-token wait`, () => {
    const progress = (frames: readonly Wire[]) => frames.map(sseFrameProgress)
    assert.ok(progress(dialect.opening).every(p => p === 'idle'))
    assert.ok(progress(dialect.text(answer)).includes('output'))
    assert.ok(progress(dialect.end('finished', 0)).every(p => p === 'output'))
    assert.deepEqual(progress([dialect.overloaded]), ['error'])
  })
}
