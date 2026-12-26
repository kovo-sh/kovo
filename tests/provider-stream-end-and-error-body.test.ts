/**
 * Provider transport facts that used to collapse into a healthy or empty value: a clean EOF before the turn finished,
 * an in-stream request-schema rejection, an error body that could not be read, and parallel tool calls sharing one
 * wire index. Each has a clean twin.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { failureFromFrame } from '../src/server/runtime/llm/provider-core-errors.ts'
import {
  readProviderErrorBody,
  unreadableErrorBodyFailure,
} from '../src/server/runtime/llm/provider-error-body.ts'
import { classifyStreamEnd, isDoneSentinel } from '../src/server/runtime/llm/provider-stream-end.ts'
import type { ProviderStreamTelemetry } from '../src/server/runtime/llm/provider-stream.ts'
import {
  provider,
  SseToolCallArgTracker,
  TOOL_CALL_ARGS_ERROR_PREFIX,
} from '../src/server/runtime/llm/provider.ts'

type Protocol = 'chat-completions' | 'responses' | 'messages'
type Frame = Record<string, unknown> | '[DONE]'

const sse = (frames: readonly Frame[]): string =>
  frames
    .map(f => {
      if (f === '[DONE]') return 'data: [DONE]\n\n'
      const event = typeof f.type === 'string' ? `event: ${f.type}\n` : ''
      return `${event}data: ${JSON.stringify(f)}\n\n`
    })
    .join('')
const streamed = (frames: readonly Frame[]): Response =>
  new Response(sse(frames), { headers: { 'content-type': 'text/event-stream' } })

/** A non-2xx reply whose body errors with `cause` after its first bytes. */
const cutErrorReply = (status: number, cause: Error, headers: Record<string, string> = {}) =>
  new Response(
    new ReadableStream<Uint8Array>({
      start: c => c.enqueue(new TextEncoder().encode('{"error":{"code":"context_len')),
      pull: c => c.error(cause),
    }),
    { status, headers: { 'content-type': 'application/json', ...headers } },
  )
const socketReset = () =>
  new TypeError('terminated', {
    cause: Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' }),
  })

async function run(protocol: Protocol, reply: () => Response) {
  let completedTurns = 0
  const streamTelemetry: ProviderStreamTelemetry = {
    recordStallAbort: () => {},
    recordCompletedTurn: () => {
      completedTurns += 1
      return false
    },
    snapshot: () => ({ stallAborts: 0, slowTurns: 0 }),
  }
  const { models, model, lastFailure } = provider(
    {
      endpoint: 'https://llm.example.test/v1',
      model: 'stream-end-model',
      protocol,
      key: 'inert-stream-end-fixture-key',
    },
    'provider-stream-end',
    {
      timeouts: { kind: 'explicit', firstEventMs: 1_000, idleMs: 2_000, totalMs: 4_000 },
      maxTransportRetries: 0,
      streamTelemetry,
    },
    { fetch: async () => reply() },
  )
  const stream = models.stream(model, {
    systemPrompt: 'Stream end check.',
    messages: [{ role: 'user', content: 'hello', timestamp: 0 }],
    tools: [],
  })
  for await (const _ev of stream) {
    /* drain */
  }
  return { res: await stream.result(), failure: lastFailure(), completedTurns }
}

const chat = (delta: Record<string, unknown>, finish: string | null = null): Frame => ({
  id: 'c1',
  object: 'chat.completion.chunk',
  choices: [{ index: 0, delta, finish_reason: finish }],
})
const item = { type: 'message', id: 'msg_1', role: 'assistant', status: 'completed' }
const responsesHead: readonly Frame[] = [
  { type: 'response.created', response: { id: 'r1', status: 'in_progress' } },
  { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
  { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'half' },
]
const messagesHead: readonly Frame[] = [
  {
    type: 'message_start',
    message: { id: 'm1', role: 'assistant', content: [], usage: { input_tokens: 1 } },
  },
  { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
  { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'half' } },
  { type: 'content_block_stop', index: 0 },
]

describe('stream end', () => {
  test('classifyStreamEnd keeps every arm apart', () => {
    const none = { signals: null, sawDone: false, sawErrorFrame: false }
    const signals = { finish: 'stop', refused: false, empty: false } as const
    assert.deepEqual(classifyStreamEnd(none), { kind: 'eof_without_finish' })
    assert.deepEqual(classifyStreamEnd({ ...none, sawDone: true }), { kind: 'done_sentinel' })
    assert.deepEqual(classifyStreamEnd({ ...none, signals }), { kind: 'finished', signals })
    assert.deepEqual(classifyStreamEnd({ signals, sawDone: true, sawErrorFrame: true }), {
      kind: 'error_frame',
    })
    assert.deepEqual(
      (['[DONE]', { type: 'message_stop' }, { type: 'message_delta' }] as const).map(
        isDoneSentinel,
      ),
      [true, true, false],
    )
  })

  const cut: readonly [Protocol, readonly Frame[]][] = [
    ['chat-completions', [chat({ content: 'half' })]],
    ['responses', responsesHead],
    ['messages', messagesHead],
  ]
  for (const [protocol, frames] of cut) {
    test(`${protocol}: a clean EOF before the finish frame is a retryable stream_drop`, async () => {
      const { res, failure, completedTurns } = await run(protocol, () => streamed(frames))
      assert.equal(res.stopReason, 'error')
      assert.deepEqual(
        [failure?.kind, failure?.retryable, failure?.emitted],
        ['stream_drop', true, true],
      )
      assert.equal(completedTurns, 0)
    })
  }

  const text = { type: 'output_text', text: 'half', annotations: [] }
  const finished: readonly [Protocol, readonly Frame[]][] = [
    ['chat-completions', [chat({ content: 'ok' }), chat({}, 'stop')]],
    [
      'responses',
      [
        ...responsesHead,
        {
          type: 'response.completed',
          response: { id: 'r1', status: 'completed', output: [{ ...item, content: [text] }] },
        },
      ],
    ],
    [
      'messages',
      [
        ...messagesHead,
        { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } },
        { type: 'message_stop' },
      ],
    ],
  ]
  for (const [protocol, frames] of finished) {
    test(`clean twin ${protocol}: a finished stream records no failure`, async () => {
      const { res, failure, completedTurns } = await run(protocol, () => streamed(frames))
      assert.notEqual(res.stopReason, 'error')
      assert.equal(failure, null)
      assert.equal(completedTurns, 1)
    })
  }

  test('a [DONE] without finish_reason is not typed as a dropped stream', async () => {
    const frames = [chat({ content: 'ok' }), '[DONE]'] as const
    const { failure, completedTurns } = await run('chat-completions', () => streamed(frames))
    assert.equal(failure, null)
    assert.equal(completedTurns, 1)
  })
})

describe('streamed error frames', () => {
  const ctx = { emitted: false }
  const typed = (error: Record<string, unknown>) => {
    const { kind, retryable, hard } = failureFromFrame({ type: 'error', error }, ctx)
    return [kind, retryable, hard]
  }

  test('a schema wire code is a non-retryable request_rejected', () => {
    const rejected = ['request_rejected', false, false]
    assert.deepEqual(typed({ type: 'invalid_request_error', message: 'bad' }), rejected)
    assert.deepEqual(typed({ code: 'invalid_value', message: 'bad' }), rejected)
    assert.deepEqual(typed({ type: 'invalid_request_error', code: 400 }), rejected)
  })

  test('clean twins: a more specific code wins, and an unknown code stays a retryable drop', () => {
    const type = 'invalid_request_error'
    assert.equal(typed({ type, code: 'context_length_exceeded' })[0], 'context_overflow')
    assert.equal(typed({ type, code: 'rate_limit_exceeded' })[0], 'rate_limited')
    assert.deepEqual(typed({ code: 'upstream_hiccup', message: 'x' }), ['stream_drop', true, false])
  })

  test('over the transport, the rejection reaches the caller typed', async () => {
    const error = { type: 'invalid_request_error', message: 'Unknown field.' }
    const { res, failure } = await run('responses', () => streamed([{ type: 'error', error }]))
    assert.equal(res.stopReason, 'error')
    assert.deepEqual([failure?.kind, failure?.retryable], ['request_rejected', false])
  })
})

describe('provider error body', () => {
  test('a reset body is unreadable, an empty one is read', async () => {
    const cause = socketReset()
    const cut = await readProviderErrorBody(cutErrorReply(400, cause))
    assert.deepEqual(cut, { kind: 'unreadable', cause })
    const empty = await readProviderErrorBody(new Response('', { status: 400 }))
    assert.deepEqual(empty, { kind: 'read', text: '' })
  })

  test('only a status its body decides is retyped', () => {
    const ctx = { emitted: false, retryAfterMs: 7_000 }
    const limited = unreadableErrorBodyFailure(429, socketReset(), ctx)
    assert.deepEqual([limited?.status, limited?.retryAfterMs], [429, 7_000])
    assert.equal(unreadableErrorBodyFailure(401, socketReset(), ctx), null)
    assert.equal(unreadableErrorBodyFailure(503, socketReset(), ctx), null)
  })

  for (const cause of [socketReset(), new Error('socket hang up')]) {
    test(`an HTTP 400 cut off by "${cause.message}" is a retryable stream_drop`, async () => {
      const { failure } = await run('responses', () => cutErrorReply(400, cause))
      const { kind, retryable, status } = failure ?? {}
      assert.deepEqual([kind, retryable, status], ['stream_drop', true, undefined])
    })
  }

  test('an HTTP 429 cut off keeps its status and Retry-After', async () => {
    const reply = () => cutErrorReply(429, socketReset(), { 'retry-after': '3' })
    const { failure } = await run('responses', reply)
    const { retryable, status, retryAfterMs } = failure ?? {}
    assert.deepEqual([retryable, status, retryAfterMs], [true, 429, 3_000])
  })

  test('clean twins: a readable 400 is typed by its body', async () => {
    const reply = (code: string) => () =>
      Response.json({ error: { code, message: 'x' } }, { status: 400 })
    const overflow = await run('responses', reply('context_length_exceeded'))
    assert.equal(overflow.failure?.kind, 'context_overflow')
    const schema = await run('responses', reply('invalid_value'))
    assert.equal(schema.failure, null)
  })
})

describe('tool-call slots', () => {
  const part = (index: number, id: string | undefined, args: string) => ({
    index,
    ...(id ? { id } : {}),
    function: { ...(id ? { name: 'probe' } : {}), arguments: args },
  })
  const feedChat = (parts: readonly ReturnType<typeof part>[]) => {
    const tracker = new SseToolCallArgTracker()
    for (const p of parts) tracker.feedData({ choices: [{ index: 0, delta: { tool_calls: [p] } }] })
    return tracker
  }

  test('parallel calls sharing index 0 keep their own arguments', () => {
    const tracker = feedChat([
      part(0, 'call_a', '{"q":'),
      part(0, undefined, '1}'),
      part(0, 'call_b', '{"q":'),
      part(0, undefined, '2}'),
    ])
    assert.deepEqual(tracker.allDiagnostics(), [])
  })

  test('only the malformed one of two calls sharing an index is reported', () => {
    const tracker = feedChat([part(0, 'call_a', '{"q":1}'), part(0, 'call_b', '{"q":')])
    assert.deepEqual(
      tracker.allDiagnostics().map(d => d.callId),
      ['call_b'],
    )
  })

  test('clean twin: one call that repeats its id per chunk stays one call', () => {
    const tracker = feedChat([part(0, 'call_a', '{"q":'), part(0, 'call_a', '1}')])
    assert.deepEqual(tracker.allDiagnostics(), [])
  })

  test('response.completed output correlates by id, not by array position', () => {
    const tracker = new SseToolCallArgTracker()
    const call = (n: number, args: string) => ({
      type: 'function_call',
      id: `fc_${n}`,
      call_id: `call_${n}`,
      name: 'probe',
      arguments: args,
    })
    // Wire indexes 1 and 2 (a reasoning item held 0), listed in the final output at positions 0 and 1.
    for (const n of [1, 2]) {
      tracker.feedData({ type: 'response.output_item.added', output_index: n, item: call(n, '') })
      tracker.feedData({
        type: 'response.function_call_arguments.delta',
        output_index: n,
        item_id: `fc_${n}`,
        delta: n === 1 ? '{"q":' : '{"q":2}',
      })
    }
    tracker.feedData({
      type: 'response.completed',
      response: { status: 'completed', output: [call(1, '{"q":'), call(2, '{"q":2}')] },
    })
    assert.deepEqual(
      tracker.allDiagnostics().map(d => [d.callId, d.outputIndex]),
      [['call_1', 1]],
    )
  })

  test('calls pi-ai itself merged on a shared index still carry an arguments error', async () => {
    const calls = [part(0, 'call_a', '{"q":1}'), part(0, 'call_b', '{"q":2}')]
    const frames = [...calls.map(c => chat({ tool_calls: [c] })), chat({}, 'tool_calls')]
    const { res } = await run('chat-completions', () => streamed(frames))
    const errors = res.content.flatMap(p => (p.type === 'toolCall' ? [p.argumentsError] : []))
    assert.equal(errors.length, 1)
    assert.ok(errors[0]?.startsWith(TOOL_CALL_ARGS_ERROR_PREFIX))
  })
})
