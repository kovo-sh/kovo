/**
 * Bug-hunt locks for the Synth-LLM property harness:
 *
 *   BH6-08: `duplicate_call_id` twins never downgrade `argFault` and every twin output is inspected (I8); retries and
 *           branch compactions still check the pinned KV prefix head (I6); `seq` is per session and ping-free.
 *   BH6-09: minimal repros above `MAX_REPRO_BYTES` fail closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import {
  buildMinimalRepro,
  MAX_REPRO_BYTES,
  reproBytes,
  SynthReproTooLargeError,
} from '../scripts/lib/synth-llm/shrink.ts'
import type { ChoiceTraceEntry, SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { CONNECTION_PING_TOOL, PrefixMonitor } from '../scripts/lib/synth-llm/world-tracker.ts'

const TOOLS = [
  {
    type: 'function',
    name: 'http_send',
    parameters: { type: 'object', properties: { url: { type: 'string' } } },
  },
]

async function post(
  url: string,
  sessionKey: string,
  input: unknown[],
  extra: Record<string, unknown> = {},
): Promise<Response> {
  return fetch(`${url}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session-id': sessionKey },
    body: JSON.stringify({
      model: 'kovo-synth',
      instructions: 'Verify.',
      tools: TOOLS,
      input,
      ...extra,
    }),
  })
}

const USER = { role: 'user', content: 'Go.' }
const twinCall = {
  type: 'function_call',
  call_id: 'call_twin',
  name: 'http_send',
  arguments: '{"url":"/x"}',
}

async function duplicateCallIdTelemetry(outputs: readonly string[]) {
  let turn = 0
  const policy: SynthPolicy = {
    id: 'scripted',
    plan: () =>
      ++turn === 1
        ? {
            kind: 'tool_calls',
            label: 'dup',
            calls: [{ name: 'http_send', callId: 'call_twin', arguments: { url: '/x' } }],
            faults: { arg: 'duplicate_call_id' },
          }
        : { kind: 'text', text: 'done', label: 'done' },
  } as SynthPolicy
  const server = await createSynthLlmServer()
  try {
    server.registerSession('dup', { policy, seed: 1 })
    const base = server.baseUrlFor('dup')
    assert.equal((await post(base, 'k', [USER])).status, 200)
    const replies = outputs.map(output => ({
      type: 'function_call_output',
      call_id: 'call_twin',
      output,
    }))
    assert.equal((await post(base, 'k', [USER, twinCall, twinCall, ...replies])).status, 200)
    return server.getTelemetry('dup')
  } finally {
    await server.close()
  }
}

test('BH6-08: duplicate_call_id twins OR-merge argFault and every twin output is inspected (I8 never swallowed)', async () => {
  const firstBad = await duplicateCallIdTelemetry([
    'boom',
    '{"ok":false,"errorCode":"TOOL_ARGS_MALFORMED"}',
  ])
  assert.equal(
    firstBad.argFaultResultsObserved,
    2,
    'the twin sharing the faulted id keeps argFault=true',
  )
  assert.equal(firstBad.unstructuredFaultResults, 1)
  const secondBad = await duplicateCallIdTelemetry([
    '{"ok":false,"errorCode":"TOOL_ARGS_MALFORMED"}',
    'boom',
  ])
  assert.equal(
    secondBad.unstructuredFaultResults,
    1,
    'the second output with the shared id is inspected too',
  )
})

test('BH6-08: seq is per session (pings excluded) and wire.chunks draws at the turn attempt', async () => {
  const policy: SynthPolicy = {
    id: 'scripted',
    plan: () => ({ kind: 'text', text: 'ok', label: 'text' }),
  } as SynthPolicy
  const server = await createSynthLlmServer()
  try {
    server.registerSession('a', { policy, seed: 1 })
    server.registerSession('b', { policy, seed: 1 })
    const ping = [
      {
        type: 'function',
        name: CONNECTION_PING_TOOL,
        parameters: { type: 'object', properties: {} },
      },
    ]
    await (await post(server.baseUrlFor('b'), 'k', [USER])).json()
    await (await post(server.baseUrlFor('b'), 'k', [USER])).json()
    await (await post(server.baseUrlFor('a'), 'k', [USER], { tools: ping })).json()
    const a = (await (await post(server.baseUrlFor('a'), 'k', [USER])).json()) as { id: string }
    assert.equal(a.id, 'resp_1', 'session a is unaffected by session b traffic and by its own ping')
    for (let i = 0; i < 2; i += 1)
      await (await post(server.baseUrlFor('a'), 'retry', [USER], { stream: true })).text()
    const chunkAttempts = server
      .getTape('a')
      .trace()
      .filter(e => e.sessionKey === 'retry' && e.site === 'wire.chunks')
    assert.deepEqual(
      chunkAttempts.map(e => e.attempt),
      [0, 1],
    )
  } finally {
    await server.close()
  }
})

function view(conversationTurn: number, head: string, items: readonly string[]): SynthRequestView {
  return {
    sessionKey: 's',
    conversationTurn,
    prefixHeadHash: head,
    itemHashes: items,
  } as unknown as SynthRequestView
}

test('BH6-08: PrefixMonitor checks the pinned head + first item on retries and branch compactions (I6)', () => {
  const m = new PrefixMonitor()
  assert.equal(m.observe(view(2, 'h', ['sys', 'u1', 'a1'])), false)
  assert.equal(
    m.observe(view(2, 'h', ['sys', 'u1', 'a1'])),
    false,
    'a byte-identical retry is stable',
  )
  assert.equal(
    m.observe(view(2, 'h2', ['sys', 'u1', 'a1'])),
    true,
    'retry rewrote the system/tool head',
  )
  assert.equal(
    m.observe(view(1, 'h2', ['sys', 'summary'])),
    false,
    'a compaction may rewrite history after items[0]',
  )
  assert.equal(
    m.observe(view(1, 'h2', ['sys2', 'summary'])),
    true,
    'a compaction rewrote the first item',
  )
  assert.equal(m.observe(view(2, 'h2', ['sys2', 'summary', 'a2'])), false)
  assert.equal(
    m.observe(view(0, 'h3', ['wave2-brief', 'u1'])),
    false,
    'a turn-0 request opens a fresh conversation',
  )
  assert.equal(m.observe(view(1, 'h3', ['wave2-brief', 'u1', 'a1'])), false)
})

test('BH6-09: minimal repros above MAX_REPRO_BYTES fail closed', () => {
  const entry = (i: number): ChoiceTraceEntry =>
    ({
      sessionKey: 'session',
      turn: i,
      attempt: 0,
      site: `arg.value.${i}`,
      choice: 1,
      forced: false,
    }) as ChoiceTraceEntry
  const input = { seed: '1', policy: 'chaos', signature: 'I8:unstructured_fault_result' } as const
  const small = buildMinimalRepro(input as never, [entry(1)], 3)
  assert.ok(reproBytes(small) <= MAX_REPRO_BYTES)
  const many = Array.from({ length: 80 }, (_, i) => entry(i))
  assert.throws(() => buildMinimalRepro(input as never, many, 3), SynthReproTooLargeError)
})
