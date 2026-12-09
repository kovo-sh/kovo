/**
 * Production provider transport opts tool-bearing OpenAI-compatible requests into `parallel_tool_calls: true`
 * (the same shared `withParallelToolCalls` policy the hosted runtime wire builders use), and leaves tool-less
 * requests and the Anthropic `messages` protocol untouched.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  PARALLEL_TOOL_CALLS_FIELD,
  acceptsParallelToolCallsField,
  withParallelToolCalls,
} from '../src/server/runtime/llm/parallel-tool-calls.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

let portSeq = 18700
function makeProfile(protocol: 'responses' | 'chat-completions'): ResolvedModelProfile {
  return {
    id: `prof-ptc-${protocol}`,
    name: 'Parallel Tool Calls Fixture',
    endpoint: `http://127.0.0.1:${portSeq++}/v1`,
    model: 'ptc-fixture',
    protocol,
    key: 'fixture-key-ptc-1',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 4096,
    thinkingLevel: 'medium',
    roleAffinity: 'any',
    inputCostPerMtok: 0.1,
    cachedInputCostPerMtok: 0.01,
    outputCostPerMtok: 0.2,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

function sse(events: Record<string, unknown>[]): string {
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

function okResponse(protocol: 'responses' | 'chat-completions'): Response {
  const headers = { 'content-type': 'text/event-stream' }
  if (protocol === 'chat-completions') {
    const chunk = (delta: Record<string, unknown>, finish: string | null) => ({
      id: 'c1',
      object: 'chat.completion.chunk',
      choices: [{ index: 0, delta, finish_reason: finish }],
    })
    const usage = { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 }
    return new Response(
      sse([chunk({ role: 'assistant', content: 'ok' }, null), { ...chunk({}, 'stop'), usage }]) +
        'data: [DONE]\n\n',
      {
        status: 200,
        headers,
      },
    )
  }
  const msg = {
    type: 'message',
    id: 'msg_1',
    role: 'assistant',
    status: 'completed',
    content: [{ type: 'output_text', text: 'ok' }],
  }
  return new Response(
    sse([
      { type: 'response.created', response: { id: 'resp_1', status: 'in_progress' } },
      {
        type: 'response.output_item.added',
        output_index: 0,
        item: { ...msg, content: [], status: 'in_progress' },
      },
      { type: 'response.output_text.delta', output_index: 0, delta: 'ok' },
      {
        type: 'response.completed',
        response: {
          id: 'resp_1',
          status: 'completed',
          output: [msg],
          usage: { input_tokens: 10, output_tokens: 2 },
        },
      },
    ]),
    { status: 200, headers },
  )
}

const TOOL = {
  name: 'kovo_probe',
  description: 'Probe',
  parameters: { type: 'object', properties: {} } as never,
}

async function captureOutboundBody(protocol: 'responses' | 'chat-completions', withTools: boolean) {
  const bodies: Record<string, unknown>[] = []
  const fetchImpl = (async (_u: string | URL | Request, init?: RequestInit) => {
    bodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>)
    return okResponse(protocol)
  }) as typeof fetch
  const { models, model } = providerPool(
    [makeProfile(protocol)],
    'worker-investigation',
    {
      maxTransportRetries: 0,
      transportRetryBaseMs: 0,
      timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 5_000 },
    },
    { fetch: fetchImpl },
  )
  const stream = models.stream(model, {
    systemPrompt: 'Parallel tool calls probe.',
    messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
    tools: withTools ? [TOOL] : [],
  })
  for await (const _ev of stream) {
    /* drain */
  }
  const result = await stream.result()
  assert.equal(
    result.stopReason,
    'stop',
    `expected success, got ${result.stopReason}: ${result.errorMessage ?? ''}`,
  )
  assert.equal(bodies.length, 1)
  return bodies[0]!
}

for (const protocol of ['chat-completions', 'responses'] as const) {
  test(`${protocol}: tool-bearing production request egresses parallel_tool_calls: true`, async () => {
    const body = await captureOutboundBody(protocol, true)
    assert.ok(Array.isArray(body.tools) && body.tools.length === 1, 'tools reach the wire')
    assert.equal(body[PARALLEL_TOOL_CALLS_FIELD], true)
  })

  test(`${protocol}: tool-less production request carries no parallel_tool_calls`, async () => {
    const body = await captureOutboundBody(protocol, false)
    assert.equal(Object.hasOwn(body, PARALLEL_TOOL_CALLS_FIELD), false)
  })
}

test('withParallelToolCalls: protocol scope, empty tools, explicit value, identity when unchanged', () => {
  const tooled = { model: 'm', messages: [], tools: [{ type: 'function' }] }
  assert.deepEqual(withParallelToolCalls('chat-completions', tooled), {
    ...tooled,
    parallel_tool_calls: true,
  })
  assert.deepEqual(withParallelToolCalls('responses', tooled), {
    ...tooled,
    parallel_tool_calls: true,
  })
  assert.equal(
    Object.hasOwn(tooled, PARALLEL_TOOL_CALLS_FIELD),
    false,
    'input object is not mutated',
  )
  // Anthropic `messages`: parallel tool use is the default; no `parallel_tool_calls` field exists.
  assert.equal(acceptsParallelToolCallsField('messages'), false)
  assert.equal(withParallelToolCalls('messages', tooled), tooled)
  const emptyTools = { model: 'm', tools: [] }
  assert.equal(withParallelToolCalls('chat-completions', emptyTools), emptyTools)
  const explicit = { model: 'm', tools: [{}], parallel_tool_calls: false }
  assert.equal(withParallelToolCalls('responses', explicit), explicit)
})
