/**
 * Outbound wire capabilities (`prepareOutboundPayload` and its re-sends): however many refused knobs a body carries, the
 * send path serializes it once and never re-parses it, and the cached prompt prefix keeps its bytes on every re-send.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'

import {
  prepareOutboundPayload,
  withInterleavedToolReplay,
  withoutRejectedKnob,
} from '../src/server/runtime/llm/provider-wire-capabilities.ts'

const call = (id: string) => ({ type: 'function_call', call_id: id, name: 'n', arguments: '{}' })
const output = (id: string) => ({ type: 'function_call_output', call_id: id, output: id })
const PROMPT = [
  { role: 'developer', content: 'system rules' },
  { role: 'user', content: 'reasoning about tool_choice' },
]
const TOOLS = [{ type: 'function', name: 'n', parameters: { type: 'object', properties: {} } }]
const REASONING_400 = JSON.stringify({ error: { message: 'no', param: 'reasoning.effort' } })
const TOOL_CHOICE_400 = JSON.stringify({
  error: { message: 'Thinking mode does not support this tool_choice' },
})

const payload = {
  model: 'm',
  instructions: 'rules',
  input: [...PROMPT, call('a'), call('b'), output('a'), output('b')],
  tools: TOOLS,
  tool_choice: 'required',
  reasoning: { effort: 'medium' },
  include: ['reasoning.encrypted_content'],
}
const source = { raw: JSON.stringify(payload), payload }

/** Calls of `JSON.parse` / `JSON.stringify` made by `run`. */
function jsonPasses(t: TestContext, run: () => void): { parse: number; stringify: number } {
  const parse = t.mock.method(JSON, 'parse')
  const stringify = t.mock.method(JSON, 'stringify')
  try {
    run()
    return { parse: parse.mock.callCount(), stringify: stringify.mock.callCount() }
  } finally {
    parse.mock.restore()
    stringify.mock.restore()
  }
}

test('a pair that refused every knob gets one serialization and no re-parse per request', t => {
  const target = {
    endpoint: 'https://wire-a.example.invalid/v1',
    model: 'm',
    protocol: 'responses' as const,
  }
  const first = prepareOutboundPayload(target, source, payload)
  assert.equal(first.groupedReplay, 'unproven')
  const noReasoning = withoutRejectedKnob(target, first, 400, REASONING_400)
  assert.ok(noReasoning)
  const noForcedChoice = withoutRejectedKnob(target, noReasoning, 400, TOOL_CHOICE_400)
  assert.ok(noForcedChoice)
  const interleaved = withInterleavedToolReplay(target, noForcedChoice)
  assert.deepEqual(JSON.parse(interleaved.body), {
    model: 'm',
    instructions: 'rules',
    input: [...PROMPT, call('a'), output('a'), call('b'), output('b')],
    tools: TOOLS,
    parallel_tool_calls: true,
  })
  // Self-bounding: the same refusals name nothing the adapted body still carries.
  assert.equal(withoutRejectedKnob(target, interleaved, 400, REASONING_400), null)
  assert.equal(withoutRejectedKnob(target, interleaved, 404, TOOL_CHOICE_400), null)

  // The prompt prefix keeps its bytes across every re-send.
  const prefix = (body: string) => {
    const sent = JSON.parse(body) as typeof payload
    return JSON.stringify([sent.instructions, sent.tools, sent.input.slice(0, PROMPT.length)])
  }
  const bodies = [source.raw, first.body, noReasoning.body, noForcedChoice.body, interleaved.body]
  assert.equal(new Set(bodies.map(prefix)).size, 1)

  // Learned: the next request goes out fully adapted, in one pass.
  let next: ReturnType<typeof prepareOutboundPayload> | undefined
  const passes = jsonPasses(t, () => {
    next = prepareOutboundPayload(target, source, payload)
  })
  assert.deepEqual(passes, { parse: 0, stringify: 1 })
  assert.deepEqual(next, interleaved)
})

test('refusals are scoped to the (endpoint, model) pair, and an unchanged body is never re-serialized', t => {
  const target = {
    endpoint: 'https://wire-b.example.invalid/v1',
    model: 'm',
    protocol: 'chat-completions' as const,
  }
  const plain = { model: 'm', messages: PROMPT, tool_choice: 'required', reasoning_effort: 'low' }
  const own = { raw: JSON.stringify(plain), payload: plain }
  const sent = prepareOutboundPayload(target, own, plain)
  assert.equal(sent.body, own.raw)
  const retry = withoutRejectedKnob(target, sent, 404, TOOL_CHOICE_400)
  assert.deepEqual(retry?.payload, { model: 'm', messages: PROMPT, reasoning_effort: 'low' })
  const sibling = { ...target, model: 'other' }
  const passes = jsonPasses(t, () => {
    assert.equal(prepareOutboundPayload(sibling, own, plain).body, own.raw)
  })
  assert.deepEqual(passes, { parse: 0, stringify: 0 })
})
