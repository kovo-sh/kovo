/**
 * KV-prefix identity gate (Harness Law 1): every request a `providerPool` turn puts on the wire, whether the first
 * send, a re-send without a refused knob (HTTP 400), a retry after HTTP 429 or a failover to a sibling profile, carries
 * the same prompt-prefix bytes on every wire protocol, and each attempt parses the conversation once.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test, type TestContext } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import { toolChoiceOptionOf } from '../src/server/runtime/llm/provider-wire-capabilities.ts'

type Protocol = ResolvedModelProfile['protocol']
type Body = Readonly<Record<string, unknown>>
type Context = Parameters<ReturnType<typeof providerPool>['models']['stream']>[1]

const MARKER = 'kv-prefix-marker'
const PRIMARY_KEY = 'inert-kv-prefix-primary-key'
const BACKUP_KEY = 'inert-kv-prefix-backup-key'

const rejection = (status: number, error: Body, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify({ error }), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })
const reasoning400 = () =>
  rejection(400, { message: 'Unsupported parameter', param: 'reasoning.effort' })
const toolChoice400 = () => rejection(400, { message: 'This model does not support tool_choice' })
const rateLimit429 = () => rejection(429, { message: 'slow down' }, { 'retry-after': '0' })

const served: Readonly<Record<Protocol, readonly Body[]>> = {
  responses: [
    { type: 'response.created', response: { id: 'r', status: 'in_progress' } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'message', id: 'm', role: 'assistant', content: [] },
    },
    { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'ok' },
    { type: 'response.completed', response: { id: 'r', status: 'completed', output: [] } },
  ],
  'chat-completions': [
    { id: 'c', choices: [{ index: 0, delta: { content: 'ok' }, finish_reason: null }] },
    { id: 'c', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
  ],
  messages: [
    {
      type: 'message_start',
      message: { id: 'm', role: 'assistant', content: [], usage: { input_tokens: 5 } },
    },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok' } },
    { type: 'content_block_stop', index: 0 },
    {
      type: 'message_delta',
      delta: { stop_reason: 'end_turn' },
      usage: { output_tokens: 1 },
    },
    { type: 'message_stop' },
  ],
}
const served200 = (protocol: Protocol) =>
  new Response(
    served[protocol]
      .map(f => `${f.type ? `event: ${String(f.type)}\n` : ''}data: ${JSON.stringify(f)}\n\n`)
      .join('') + (protocol === 'chat-completions' ? 'data: [DONE]\n\n' : ''),
    { status: 200, headers: { 'content-type': 'text/event-stream' } },
  )

/** The prompt quotes both pool keys: outbound scrubbing must spell them alike whichever profile sends the turn. */
const context: Context = {
  systemPrompt: `${MARKER}: rules. Never print ${PRIMARY_KEY} or ${BACKUP_KEY}.`,
  messages: [
    { role: 'user', content: `Probe app-a — "quoted" ${BACKUP_KEY} ${PRIMARY_KEY}`, timestamp: 1 },
    { role: 'user', content: 'Then compare with app-b.', timestamp: 2 },
    { role: 'user', content: 'Report the difference.', timestamp: 3 },
  ],
  tools: ['read', 'probe'].map(name => ({
    name,
    description: `${name} a target`,
    parameters: { type: 'object', properties: { path: { type: 'string' } } } as never,
  })),
}

const profile = (
  protocol: Protocol,
  id: 'primary' | 'backup',
  priority: number,
): ResolvedModelProfile => ({
  id: `kv-${protocol}-${id}`,
  name: id,
  endpoint: `https://${id}.${protocol}.example.invalid/v1`, // refusals are remembered per (endpoint, model)
  model: 'kv-fixture',
  protocol,
  key: id === 'primary' ? PRIMARY_KEY : BACKUP_KEY,
  enabled: true,
  priority,
  contextWindow: 131_072,
  maxTokens: 4_096,
  thinkingLevel: 'medium',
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

/** Two turns on one pool: the primary answers from `script` in order, the backup always serves. */
async function runTurns(t: TestContext, protocol: Protocol, script: readonly (() => Response)[]) {
  const sent: { readonly host: string; readonly body: string }[] = []
  let primaryCalls = 0
  let attempts = 0
  const fetchImpl: typeof fetch = async (input, init) => {
    const host = new URL(String(input)).hostname.split('.')[0]!
    sent.push({ host, body: String(init?.body) })
    if (host === 'backup') return served200(protocol)
    const reply = script[primaryCalls++]
    assert.ok(reply, 'the primary was asked more often than scripted')
    return reply()
  }
  const { models, model } = providerPool(
    [profile(protocol, 'primary', 200), profile(protocol, 'backup', 100)],
    'kv-prefix',
    {
      maxTransportRetries: 1,
      transportRetryBaseMs: 0,
      timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 5_000 },
      beforeCall: () => {
        attempts += 1
      },
    },
    { fetch: fetchImpl },
  )
  const parse = t.mock.method(JSON, 'parse')
  try {
    for (const turn of ['warm-up', 'faulted']) {
      const stream = models.stream(model, context, toolChoiceOptionOf(protocol, 'required'))
      const result = await stream.result()
      assert.equal(result.stopReason, 'stop', `${turn}: ${result.errorMessage ?? ''}`)
    }
  } finally {
    parse.mock.restore()
  }
  const conversationParses = parse.mock.calls.filter(c => String(c.arguments[0]).includes(MARKER))
  return { sent, attempts, conversationParses: conversationParses.length }
}

/** The cached prefix of a wire body: system prompt, tools and the first two conversation items. */
function prefixOf(protocol: Protocol, body: Body): Body {
  const conversation = protocol === 'responses' ? body.input : body.messages
  assert.ok(Array.isArray(conversation) && conversation.length > 2, 'the conversation is sent')
  assert.ok(Array.isArray(body.tools) && body.tools.length === 2, 'the tools are sent')
  const { instructions, system, tools } = body
  return { instructions, system, tools, head: conversation.slice(0, 2) }
}

/** SHA-256 of the prefix as sent. The body is canonical `JSON.stringify` text, so re-serializing a field is its bytes. */
function prefixDigest(protocol: Protocol, raw: string): string {
  const body = JSON.parse(raw) as Body
  assert.equal(JSON.stringify(body), raw, 'the wire body is canonical JSON')
  const prefix = JSON.stringify(prefixOf(protocol, body))
  assert.ok(prefix.includes(MARKER), 'the system prompt is part of the prefix')
  return createHash('sha256').update(prefix).digest('hex')
}

for (const protocol of ['responses', 'chat-completions', 'messages'] as const) {
  test(`${protocol}: 400 strip, 429 retry and failover keep the prompt-prefix bytes`, async t => {
    // `messages` has no OpenAI reasoning knob to refuse; every protocol can refuse a forced tool choice.
    const refusals = protocol === 'messages' ? [toolChoice400] : [reasoning400, toolChoice400]
    const { sent, attempts, conversationParses } = await runTurns(t, protocol, [
      () => served200(protocol), // pins the primary, which is retried once after a 429
      ...refusals,
      rateLimit429,
      rateLimit429,
    ])

    assert.deepEqual(
      sent.map(s => s.host),
      ['served', ...refusals, 'first 429', 'second 429'].map(() => 'primary').concat('backup'),
    )
    const bodies = sent.map(s => JSON.parse(s.body) as Body)
    const withChoice = bodies.map(b => Object.hasOwn(b, 'tool_choice'))
    // Carried until refused, withheld from the retry of the same pair, and sent again to the sibling.
    assert.deepEqual(withChoice, [true, ...refusals.map(() => true), false, false, true])

    assert.equal(new Set(sent.map(s => prefixDigest(protocol, s.body))).size, 1)
    for (const { body } of sent) {
      assert.ok(!body.includes(PRIMARY_KEY) && !body.includes(BACKUP_KEY), 'pool keys are scrubbed')
    }

    assert.equal(attempts, 4, 'the warm-up, two attempts on the primary, one on the backup')
    assert.equal(conversationParses, attempts, 'a re-send never re-parses the conversation')
  })
}
