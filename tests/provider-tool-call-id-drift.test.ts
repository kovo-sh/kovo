/**
 * A gateway that mints a new tool-call id for every chunk of one call (stable `index`) still streams one valid call.
 * Runs the production provider and the real pi-ai over synthetic SSE; each case has a malformed twin.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  provider,
  SseToolCallArgTracker,
  TOOL_CALL_ARGS_ERROR_PREFIX,
} from '../src/server/runtime/llm/provider.ts'

type Frame = Record<string, unknown>

const part = (index: number, id: string, args: string) => ({
  index,
  id,
  type: 'function',
  function: { name: 'probe', arguments: args },
})
const chat = (delta: Frame, finish: string | null = null): Frame => ({
  id: 'c1',
  object: 'chat.completion.chunk',
  choices: [{ index: 0, delta, finish_reason: finish }],
})

async function toolCalls(frames: readonly Frame[]) {
  const body = frames
    .map(f => {
      const event = typeof f.type === 'string' ? `event: ${f.type}\n` : ''
      return `${event}data: ${JSON.stringify(f)}\n\n`
    })
    .join('')
  const { models, model } = provider(
    {
      endpoint: 'https://llm.example.test/v1',
      model: 'id-drift-model',
      protocol: 'chat-completions',
      key: 'inert-id-drift-fixture-key',
    },
    'provider-tool-call-id-drift',
    {
      timeouts: { kind: 'explicit', firstEventMs: 1_000, idleMs: 2_000, totalMs: 4_000 },
      maxTransportRetries: 0,
    },
    {
      fetch: async () => new Response(body, { headers: { 'content-type': 'text/event-stream' } }),
    },
  )
  const stream = models.stream(model, {
    systemPrompt: 'Id drift check.',
    messages: [{ role: 'user', content: 'hello', timestamp: 0 }],
    tools: [],
  })
  for await (const _ev of stream) {
    /* drain */
  }
  const { content } = await stream.result()
  return content.flatMap(p => (p.type === 'toolCall' ? [p] : []))
}

const chatCalls = (parts: readonly ReturnType<typeof part>[]) =>
  toolCalls([
    ...parts.map(p => chat({ tool_calls: [p] })),
    chat({}, 'tool_calls'),
  ])

describe('chat-completions: the call id drifts at a stable index', () => {
  test('one valid call carries no arguments error', async () => {
    const calls = await chatCalls([
      part(0, 'call_a', '{"q"'),
      part(0, 'call_b', ':1'),
      part(0, 'call_c', '}'),
      part(0, 'call_d', ''),
    ])
    assert.deepEqual(
      calls.map(c => [c.id, c.arguments, c.argumentsError]),
      [['call_a', { q: 1 }, undefined]],
    )
  })

  test('two drifting calls interleaved at their own indexes stay apart', async () => {
    const calls = await chatCalls([
      part(0, 'a1', '{"q":'),
      part(1, 'b1', '{"q":'),
      part(0, 'a2', '1}'),
      part(1, 'b2', '2}'),
    ])
    assert.deepEqual(
      calls.map(c => [c.id, c.arguments, c.argumentsError]),
      [
        ['a1', { q: 1 }, undefined],
        ['b1', { q: 2 }, undefined],
      ],
    )
  })

  test('malformed twin: a drifting call that never completes is still reported', async () => {
    const calls = await chatCalls([part(0, 'call_a', '{"q":'), part(0, 'call_b', '[1')])
    assert.equal(calls.length, 1)
    assert.ok(calls[0]?.argumentsError?.startsWith(TOOL_CALL_ARGS_ERROR_PREFIX))
  })

  test('the diagnostic names the first id, the one pi-ai emits the call under', () => {
    const tracker = new SseToolCallArgTracker()
    for (const p of [part(0, 'call_a', '{"q":'), part(0, 'call_b', '[1')])
      tracker.feedData(chat({ tool_calls: [p] }))
    assert.deepEqual(
      tracker.allDiagnostics().map(d => [d.callId, d.rawBytes]),
      [['call_a', 7]],
    )
  })
})

describe('responses: the item id drifts at a stable output_index', () => {
  const item = (id: string, callId: string, args: string) => ({
    type: 'function_call',
    id,
    call_id: callId,
    name: 'probe',
    arguments: args,
  })
  const added = (id: string, callId: string): Frame => ({
    type: 'response.output_item.added',
    output_index: 0,
    item: item(id, callId, ''),
  })
  const delta = (itemId: string, text: string): Frame => ({
    type: 'response.function_call_arguments.delta',
    output_index: 0,
    item_id: itemId,
    delta: text,
  })

  test('deltas under drifting item ids extend one call', () => {
    const tracker = new SseToolCallArgTracker()
    for (const f of [added('fc_1', 'call_a'), delta('fc_2', '{"q":'), delta('fc_3', '1}')])
      tracker.feedData(f)
    assert.deepEqual(tracker.allDiagnostics(), [])
  })

  test('twin: a new output item at a reused index opens its own call', () => {
    const tracker = new SseToolCallArgTracker()
    for (const f of [
      added('fc_1', 'call_a'),
      added('fc_2', 'call_b'),
      delta('fc_1', '{"q":1}'),
      delta('fc_2', '{"q":'),
    ])
      tracker.feedData(f)
    assert.deepEqual(
      tracker.allDiagnostics().map(d => d.callId),
      ['call_b'],
    )
  })
})
