/**
 * Patch-author prompts carry repository CODE (cited source, diffs, tool output). They get exact-value secret
 * redaction only: ordinary credential-shaped code survives byte-for-byte (so the author can quote a verbatim
 * `fixBefore`), registered secrets are still scrubbed, and long prompts are never tail-clipped.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test } from 'node:test'

import { makeFreshProviderCall } from '../src/server/remediation/patch-workflow-generate.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { listenDisposable } from './helpers/disposable.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

function profileFor(origin: string): ResolvedModelProfile {
  return {
    id: 'prof-patch-author-scrub',
    name: 'Patch Author Scrub Fixture',
    endpoint: `${origin}/v1`,
    model: 'patch-author-fixture',
    protocol: 'chat-completions',
    key: 'fixture-provider-key-0001',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 4096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0.1,
    cachedInputCostPerMtok: 0.01,
    outputCostPerMtok: 0.2,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

function chatCompletionStream(text: string): string {
  const chunk = (delta: Record<string, unknown>, finish: string | null) => ({
    id: 'c1',
    object: 'chat.completion.chunk',
    choices: [{ index: 0, delta, finish_reason: finish }],
  })
  const usage = { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 }
  return [chunk({ role: 'assistant', content: text }, null), { ...chunk({}, 'stop'), usage }]
    .map(ev => `data: ${JSON.stringify(ev)}\n\n`)
    .join('')
    .concat('data: [DONE]\n\n')
}

async function startProvider(
  t: Parameters<typeof listenDisposable>[0],
): Promise<{ origin: string; bodies: string[] }> {
  const bodies: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      bodies.push(Buffer.concat(chunks).toString('utf8'))
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(chatCompletionStream('{"giveUp":"fixture"}'))
    })
  })
  return { origin: listener.origin, bodies }
}

async function captureAuthorRequest(
  t: Parameters<typeof listenDisposable>[0],
  prompts: { systemPrompt: string; userPrompt: string },
  secrets: { value: string; placeholder: string }[],
): Promise<{ reply: string; body: { messages: { role: string; content: unknown }[] } }> {
  const { origin, bodies } = await startProvider(t)
  const call = makeFreshProviderCall([profileFor(origin)], 'patch-author', {
    spend: undefined,
    secrets,
  })
  const reply = await call(prompts)
  assert.equal(bodies.length, 1, 'exactly one provider request')
  return { reply, body: JSON.parse(bodies[0]!) as never }
}

function textOf(content: unknown): string {
  if (typeof content === 'string') return content
  assert.ok(Array.isArray(content))
  return content.map(part => String((part as { text?: unknown }).text ?? '')).join('')
}

test('patch-author prompt keeps credential-shaped code verbatim and scrubs only registered secrets', async t => {
  const liveSecret = 'live-registered-secret-7f3a9c'
  const code = [
    'const password = "changeme-fixture"',
    "headers['Authorization'] = 'Bearer abcdefgh12345678'",
    'const cfg = { "api_key": "not-a-registered-value", token: tokenFor(user) }',
    `const leaked = '${liveSecret}'`,
  ].join('\n')
  const userPrompt = JSON.stringify({ files: [{ file: 'src/app.ts', content: code }] })
  const { reply, body } = await captureAuthorRequest(
    t,
    { systemPrompt: 'Patch author system prompt.', userPrompt },
    [{ value: liveSecret, placeholder: '[secret:live]' }],
  )
  assert.equal(reply, '{"giveUp":"fixture"}')
  const user = body.messages.find(m => m.role === 'user')
  assert.ok(user, 'user message present')
  const sent = JSON.parse(textOf(user.content)) as { files: { content: string }[] }
  const expected = code.replace(liveSecret, '[secret:live]')
  assert.equal(sent.files[0]!.content, expected, 'only the registered secret changed')
  assert.ok(!textOf(user.content).includes(liveSecret))
})

test('oversized patch-author prompt fails closed (typed error, no tail clip, no egress)', async t => {
  const { origin, bodies } = await startProvider(t)
  const call = makeFreshProviderCall([profileFor(origin)], 'patch-author', {
    spend: undefined,
    secrets: [],
  })
  // Past the prose redactor's 4 MiB input bound: the exact-value path never clips, so the provider request ceiling
  // rejects the whole prompt before egress rather than shipping a silently truncated copy.
  const userPrompt = `${'x'.repeat(4 * 1024 * 1024 + 1024)}\nTAIL_MARKER_END_OF_PROMPT`
  await assert.rejects(
    call({ systemPrompt: 'Patch author system prompt.', userPrompt }),
    /Patch author provider call failed \(error\): .*size limit/,
  )
  assert.equal(bodies.length, 0, 'nothing reached the provider')
})

test('long patch-author prompt under the request ceiling arrives byte-for-byte', async t => {
  const userPrompt = `${'y'.repeat(256 * 1024)}\nTAIL_MARKER_END_OF_PROMPT`
  const { body } = await captureAuthorRequest(
    t,
    { systemPrompt: 'Patch author system prompt.', userPrompt },
    [],
  )
  const user = body.messages.find(m => m.role === 'user')
  assert.ok(user)
  assert.equal(textOf(user.content), userPrompt)
})
