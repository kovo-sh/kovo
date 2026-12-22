/**
 * Lossless assistant-turn codec: ordered served parts, the tool-argument ADT across history hops, wire replay of
 * malformed arguments, thinking-only turn replay, orphan tool results, and the turn-0 KV prefix guard.
 *
 * Fixtures are benign QA traffic; no probe strings.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeServedParts,
  encodeHistoryArguments,
  historyToolArguments,
  projectParts,
  replayToolArguments,
  toolArgumentsText,
} from '../src/server/engine/assistant-parts-codec.ts'
import {
  createKvPrefixGuard,
  decodeAssistantTurn,
} from '../src/server/engine/live-turn-kv-prefix.ts'
import type { ContextMessage, TurnWireOrigin } from '../src/server/engine/engine-contracts.ts'
import { toV9PiMessages } from '../src/server/engine/live-turn-call-ids.ts'
import { extractActionsFromContent } from '../src/server/engine/live-turn-output.ts'
import { readAssistantOutput } from '../src/server/engine/live-transcript-writer.ts'

const WIRE: TurnWireOrigin = {
  api: 'openai-responses',
  provider: 'p',
  model: 'm',
  baseUrl: 'http://a/v1',
}
const TARGET = { api: 'openai-responses', provider: 'p', id: 'm', baseUrl: 'http://a/v1' }
const OTHER = { api: 'anthropic-messages', provider: 'q', id: 'n', baseUrl: 'http://b/v1' }

const groupedTurn = (body: Record<string, unknown>): ContextMessage => ({
  role: 'assistant',
  content: JSON.stringify(body),
})

test('decodeServedParts keeps served order and types malformed arguments', () => {
  const parts = decodeServedParts([
    { type: 'thinking', thinking: 'plan', thinkingSignature: 'sig' },
    { type: 'text', text: 'first' },
    { type: 'toolCall', id: 'c1', name: 'bash', arguments: { command: 'ls' } },
    { type: 'text', text: '   ' },
    {
      type: 'toolCall',
      id: 'c2',
      name: 'bash',
      arguments: {},
      argumentsError: 'bad json: {"command"',
    },
  ])
  assert.deepEqual(
    parts.map(p => p.kind),
    ['thinking', 'text', 'tool_call', 'tool_call'],
  )
  const { text, reasoning, calls } = projectParts(parts)
  assert.equal(text, 'first')
  assert.deepEqual(reasoning, [{ thinking: 'plan', signature: 'sig', redacted: false }])
  assert.deepEqual(calls[0]!.args, { kind: 'object', value: { command: 'ls' } })
  assert.deepEqual(calls[1]!.args, { kind: 'malformed', error: 'bad json: {"command"' })
})

test('extractActionsFromContent keeps prose and argumentsError unclipped', () => {
  const longText = 'x'.repeat(50_000)
  const longError = `bad json: ${'y'.repeat(2_000)}`
  let truncated = 0
  const actions = extractActionsFromContent(
    [
      { type: 'text', text: longText },
      { type: 'toolCall', id: 'c1', name: 'bash', arguments: {}, argumentsError: longError },
    ],
    WIRE,
    () => (truncated += 1),
  )
  assert.equal(truncated, 0)
  assert.equal((actions[0] as { argumentsError?: string }).argumentsError, longError)
  assert.equal(readAssistantOutput(actions)?.text, longText)
})

test('malformed arguments round-trip the worker and grouped history without a fabricated object', () => {
  const served = { kind: 'malformed', error: 'bad json: {"a"' } as const
  const workerText = toolArgumentsText(served)
  assert.throws(() => JSON.parse(workerText))
  const history = historyToolArguments(workerText)
  assert.deepEqual(history, served)
  assert.deepEqual(historyToolArguments('{"command":"ls"}'), {
    kind: 'object',
    value: { command: 'ls' },
  })
  assert.deepEqual(historyToolArguments('[1]'), { kind: 'malformed', error: '[1]' })
  const msg = groupedTurn({
    text: '',
    toolCalls: [{ id: 'c1', tool: 'bash', ...encodeHistoryArguments(history) }],
  })
  const turn = decodeAssistantTurn(msg)!
  assert.deepEqual(turn.calls[0]!.args, served)
  assert.ok(!msg.content.includes('malformedArguments'))
  assert.deepEqual(replayToolArguments(served), { arguments: {}, coerced: true })
  assert.deepEqual(replayToolArguments({ kind: 'object', value: { a: 1 } }), {
    arguments: { a: 1 },
    coerced: false,
  })
})

test('toV9PiMessages coerces malformed arguments to {} and counts it, never double-wrapping', () => {
  const messages: ContextMessage[] = [
    { role: 'system', content: 'sys' },
    { role: 'user', content: 'go' },
    groupedTurn({
      text: 'try',
      toolCalls: [{ id: 'c1', tool: 'bash', argumentsError: 'bad json: {' }],
    }),
    { role: 'tool', name: 'c1', content: 'TOOL_ARGS_MALFORMED' },
    groupedTurn({
      text: '',
      toolCalls: [{ id: 'c2', tool: 'bash', arguments: { command: 'ls' } }],
    }),
    { role: 'tool', name: 'c2', content: 'ok' },
  ]
  const out = toV9PiMessages(messages, TARGET, () => WIRE)
  assert.equal(out.argsWireCoerced, 1)
  assert.equal(out.partsPreserved, 1)
  const first = out.piMessages[1]!
  assert.equal(first.role, 'assistant')
  const call =
    first.role === 'assistant' ? first.content.find(p => p.type === 'toolCall') : undefined
  assert.deepEqual(call && call.type === 'toolCall' ? call.arguments : null, {})
  const result = out.piMessages[2]!
  assert.equal(result.role === 'toolResult' ? result.toolName : null, 'bash')
})

test('toV9PiMessages replays a thinking-only turn even when its reasoning cannot cross wires', () => {
  const reasoning = {
    wire: WIRE,
    blocks: [{ thinking: 'mull', signature: 'sig', redacted: false }],
  }
  const messages: ContextMessage[] = [
    { role: 'system', content: 'sys' },
    { role: 'user', content: 'go' },
    groupedTurn({ text: '', toolCalls: [], reasoning }),
    { role: 'user', content: 'continue' },
  ]
  const same = toV9PiMessages(messages, TARGET, () => undefined)
  assert.deepEqual(
    same.piMessages.map(m => m.role),
    ['user', 'assistant', 'user'],
  )
  assert.equal(same.partsPreserved, 1)
  const cross = toV9PiMessages(messages, OTHER, () => undefined)
  assert.deepEqual(
    cross.piMessages.map(m => m.role),
    ['user', 'assistant', 'user'],
  )
  assert.equal(cross.partsPreserved, 0)
})

test('toV9PiMessages fails closed on a tool result with no preceding call (no guessed tool name)', () => {
  const messages: ContextMessage[] = [
    { role: 'system', content: 'sys' },
    { role: 'user', content: 'go' },
    { role: 'tool', name: 'orphan', content: 'r' },
  ]
  assert.throws(
    () => toV9PiMessages(messages, TARGET, () => undefined),
    /no preceding assistant tool call/,
  )
})

test('KvPrefixGuard continues a 0-based branch at turn 1 (no re-freeze, drift absorbed)', () => {
  const guard = createKvPrefixGuard()
  const sys: ContextMessage = { role: 'system', content: 'rules' }
  const dossier: ContextMessage = { role: 'user', content: 'dossier v1' }
  const a: ContextMessage = { role: 'assistant', content: 'turn zero' }
  guard.apply('k', 0, [sys, dossier])
  const next = guard.apply('k', 1, [sys, { role: 'user', content: 'dossier v2' }, a])
  assert.deepEqual(next.driftedIndexes, [1])
  assert.equal(next.messages[1]!.content, 'dossier v1')
  assert.equal(next.conversationPrefixMessages, 2)
  const t = guard.telemetry()
  assert.equal(t.kvPrefixMutations, 0)
  assert.equal(t.branches, 1)
  assert.equal(t.conversationPrefixInvalidations, 0)
  // A turn-0 request always opens a fresh branch state.
  guard.apply('k', 0, [sys, { role: 'user', content: 'dossier v3' }])
  assert.equal(guard.telemetry().kvPrefixMutations, 0)
})
