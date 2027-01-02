/**
 * Which model serves which role: `roleAffinity` picks the pool and its order, a broken profile hands over to the next one,
 * and the thinking level of the chosen profile reaches it. The providers are real HTTP servers on loopback.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { DEFAULT_PROVIDER, providerSettings } from '../src/domain.ts'
import { agentTurn } from '../src/server/runtime/agent/agent-session.ts'
import {
  listModelProfiles,
  privateModelProfiles,
  recordProfileFailure,
  resolveProfilePoolForRole,
  saveModelProfile,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  defaultExplicitProviderTimeouts,
  orderProfiles,
  providerPool,
} from '../src/server/runtime/llm/provider.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { unlimitedSpend } from './helpers/unlimited-spend.ts'
import { withEnv } from './helpers/with-env.ts'
import { answerOf } from './helpers/served-turn.ts'

// The one switch that lets a provider call go to loopback.
const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
after(() => env[Symbol.dispose]())

interface SentBody {
  model?: string
  reasoning?: { effort?: string }
  thinking?: unknown
  output_config?: { effort?: string }
}

type SseEvent = { readonly type: string; readonly [field: string]: unknown }

const sse = (events: readonly SseEvent[]): string =>
  events.map(event => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`).join('')

function responsesAnswer(text: string): string {
  const id = `resp_${randomUUID()}`
  const content = [{ type: 'output_text', text }]
  const item = { id: 'msg_1', type: 'message', role: 'assistant', status: 'completed', content }
  const usage = { input_tokens: 180, output_tokens: 70, total_tokens: 250 }
  const at = { output_index: 0, item_id: 'msg_1', content_index: 0 }
  return sse([
    { type: 'response.created', response: { id, status: 'in_progress', output: [] } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { ...item, status: 'in_progress', content: [] },
    },
    { type: 'response.output_text.delta', ...at, delta: text },
    { type: 'response.output_text.done', ...at, text },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: { id, status: 'completed', output: [item], usage } },
  ])
}

function messagesAnswer(text: string, model: string): string {
  const usage = { input_tokens: 10, output_tokens: 5 }
  const message = { id: 'm1', type: 'message', role: 'assistant', content: [], model, usage }
  return sse([
    { type: 'message_start', message },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text } },
    { type: 'content_block_stop', index: 0 },
    {
      type: 'message_delta',
      delta: { stop_reason: 'end_turn', stop_sequence: null },
      usage: { output_tokens: 5 },
    },
    { type: 'message_stop' },
  ])
}

/** A provider on loopback that answers both protocols, notes every request body, and can be told to fail. */
async function provider(t: TestContext, answer: string) {
  const seen: SentBody[] = []
  const state = { failing: false }
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as SentBody
    seen.push(body)
    if (state.failing) {
      res.writeHead(500, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: { message: 'boom' } }))
      return
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream' })
    const messages = req.url?.includes('/messages')
    res.end(messages ? messagesAnswer(answer, body.model ?? '') : responsesAnswer(answer))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  })
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  return { url: `http://127.0.0.1:${address.port}`, seen, state }
}

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-role-routing-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function openStore(t: TestContext) {
  const dir = scratch(t)
  const storage = openPrimedStore(join(dir, 'data'), { autoRecover: false })
  t.after(() => storage.close())
  return { dir, storage }
}

function profile(over: Partial<ResolvedModelProfile>): ResolvedModelProfile {
  return {
    id: 'p',
    name: 'Profile',
    endpoint: 'http://127.0.0.1:1',
    model: 'm',
    protocol: 'responses',
    key: 'test-key-12345',
    priority: 100,
    enabled: true,
    contextWindow: 128_000,
    maxTokens: 16_384,
    thinkingLevel: 'medium',
    roleAffinity: 'any',
    inputCostPerMtok: 0.15,
    cachedInputCostPerMtok: 0.003,
    outputCostPerMtok: 0.6,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...over,
  }
}

const turn = (
  t: TestContext,
  directory: string,
  job: Pick<
    Parameters<typeof agentTurn>[0],
    'sessionId' | 'profiles' | 'roleAffinity' | 'thinkingLevel'
  >,
) =>
  answerOf(
    agentTurn({
      ...job,
      runId: 'run-role-routing',
      spend: unlimitedSpend(),
      secrets: [],
      directory,
      requestId: randomUUID(),
      scenario: 'coordinator',
      prompt: 'Say ok.',
      signal: t.signal,
      maxTurns: 1,
    }),
  )

const SKIP_CHECK = { skipConnectionCheck: true }

test('a profile saved without a role serves any role, and a lone profile serves every role', async t => {
  const parsed = providerSettings.parse({
    endpoint: 'https://api.example/v1',
    model: 'default-model',
    protocol: 'responses',
    key: 'sk-test-key-12345',
  })
  assert.equal(parsed.roleAffinity, 'any')
  assert.equal(DEFAULT_PROVIDER.roleAffinity, 'any')

  const { storage } = openStore(t)
  const { id } = await saveModelProfile(
    {
      name: 'Reasoning only',
      endpoint: 'http://127.0.0.1:9001/v1',
      model: 'reason-1',
      protocol: 'messages',
      key: 'reason-key-12345',
      priority: 200,
      roleAffinity: 'reasoning',
    },
    storage,
    SKIP_CHECK,
  )
  assert.equal(listModelProfiles(storage)[0]?.roleAffinity, 'reasoning')
  for (const role of ['fast', 'tactical', 'reasoning'] as const)
    assert.deepEqual(
      resolveProfilePoolForRole(role, storage).map(p => p.id),
      [id],
      role,
    )
})

test('the role beats priority, a failing profile hands over inside its pool, and an open pool borrows a healthy one', async t => {
  const { dir, storage } = openStore(t)
  const reasoning = await provider(t, 'ok-reasoning')
  const any = await provider(t, 'ok-any')
  const fast = await provider(t, 'ok-fast')
  const save = async (
    name: string,
    endpoint: string,
    protocol: 'messages' | 'responses',
    priority: number,
    roleAffinity: 'reasoning' | 'any' | 'fast',
  ) => {
    const input = { name, endpoint, model: name, protocol, priority, roleAffinity }
    return (await saveModelProfile({ ...input, key: `${name}-key-12345` }, storage, SKIP_CHECK)).id
  }
  const reasoningId = await save('reason-1', reasoning.url, 'messages', 200, 'reasoning')
  const anyId = await save('any-1', any.url, 'responses', 150, 'any')
  const fastId = await save('fast-1', fast.url, 'responses', 50, 'fast')

  const pool = resolveProfilePoolForRole('fast', storage)
  assert.deepEqual(
    pool.map(p => p.id),
    [fastId, anyId],
    'the fast pool leads with the fast profile and leaves the reasoning one out',
  )
  const all = privateModelProfiles(storage)
  assert.deepEqual(
    orderProfiles(all).map(p => p.id),
    [reasoningId, anyId, fastId],
  )
  assert.deepEqual(
    orderProfiles(all, 'fast').map(p => p.id),
    [fastId, anyId, reasoningId],
  )

  const { models, model } = providerPool(all, 'compactor', {
    roleAffinity: 'fast',
    timeouts: defaultExplicitProviderTimeouts,
  })
  const ask = () =>
    models
      .stream(model, {
        systemPrompt: 'sys',
        messages: [{ role: 'user', content: 'hi', timestamp: 0 }],
        tools: [],
      })
      .result()
  await ask()
  assert.deepEqual([fast.seen.length, any.seen.length, reasoning.seen.length], [1, 0, 0])
  fast.state.failing = true
  await ask()
  assert.ok(fast.seen.length > 1, 'the fast profile is asked first again')
  assert.deepEqual([any.seen.length, reasoning.seen.length], [1, 0], 'any takes over')

  const answer = await turn(t, dir, {
    sessionId: 'route-reason',
    profiles: all,
    roleAffinity: 'reasoning',
    thinkingLevel: 'high',
  })
  assert.equal(answer, 'ok-reasoning')
  const [sent] = reasoning.seen
  assert.ok(sent?.thinking, 'a reasoning turn enables Anthropic thinking')
  assert.equal(sent.output_config?.effort ?? 'high', 'high')

  recordProfileFailure(fastId, '401 invalid', true, storage)
  recordProfileFailure(anyId, '402 quota', true, storage)
  assert.equal(
    resolveProfilePoolForRole('fast', storage)[0]?.id,
    reasoningId,
    'a healthy profile of another role comes before the open ones',
  )
})

test('the thinking level of the profile reaches a Responses provider for every role, and "off" sends none', async t => {
  const dir = scratch(t)
  const llm = await provider(t, 'ok')
  for (const roleAffinity of ['reasoning', 'tactical', 'fast'] as const) {
    for (const thinkingLevel of ['high', 'medium', 'low'] as const) {
      const profiles = [profile({ endpoint: llm.url, thinkingLevel, roleAffinity })]
      const sessionId = `effort-${roleAffinity}-${thinkingLevel}`
      await turn(t, dir, { sessionId, profiles, roleAffinity })
      assert.equal(llm.seen.at(-1)?.reasoning?.effort, thinkingLevel, sessionId)
    }
  }
  const off = profile({ endpoint: llm.url, thinkingLevel: 'off', roleAffinity: 'reasoning' })
  await turn(t, dir, { sessionId: 'effort-off', profiles: [off], roleAffinity: 'reasoning' })
  assert.equal(llm.seen.length, 10)
  assert.equal(llm.seen.at(-1)?.reasoning, undefined)
})

test('a healthy stand-in keeps its own model, window and thinking, not those of the open profile', async t => {
  const dir = scratch(t)
  const llm = await provider(t, 'ok')
  const open = profile({
    id: 'fast-open',
    endpoint: llm.url,
    model: 'fast-dead',
    priority: 300,
    contextWindow: 32_000,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'fast',
    healthState: 'open',
    cooldownUntil: Number.MAX_SAFE_INTEGER,
    lastError: '401 invalid',
  })
  const healthy = profile({
    id: 'reason-ok',
    endpoint: llm.url,
    model: 'reason-healthy',
    protocol: 'messages',
    contextWindow: 200_000,
    thinkingLevel: 'high',
    roleAffinity: 'reasoning',
  })
  const pool = resolveProfilePoolForRole('fast', [open, healthy])
  assert.equal(pool[0]?.id, 'reason-ok')
  const { model } = providerPool(pool, 'compactor', {
    roleAffinity: 'fast',
    timeouts: defaultExplicitProviderTimeouts,
  })
  assert.equal(model.id, 'reason-healthy')
  assert.equal(model.contextWindow, 200_000)

  await turn(t, dir, {
    sessionId: 'open-fallback',
    profiles: [open, healthy],
    roleAffinity: 'fast',
  })
  assert.equal(llm.seen[0]?.model, 'reason-healthy')
  assert.ok(llm.seen[0]?.thinking, 'thinking is not inherited as "off" from the open profile')
})
