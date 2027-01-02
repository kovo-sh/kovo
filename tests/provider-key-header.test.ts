/**
 * Which header carries the provider key, on a real model turn (over the fetch seam, no network) and on the
 * `GET <endpoint>/models` probes: an in-region OpenRouter host is authenticated exactly like `openrouter.ai`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { providerProtocols, type ProviderProtocol } from '../src/domain.ts'
import { catalogAuthHeaders } from '../src/server/runtime/llm/discover-context-window.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'

const KEY = 'sk-or-fixture-key-000001'
const BEARER = { authorization: `Bearer ${KEY}`, 'x-api-key': null }
const API_KEY = { authorization: null, 'x-api-key': KEY }

const OPENROUTER = ['https://openrouter.ai/api/v1', 'https://eu.openrouter.ai/api/v1']
const OTHERS = [
  'https://llm.example/v1',
  'https://openrouter.ai.example/api/v1',
  'https://notopenrouter.ai/api/v1',
  'https://eu.openrouter.ai:8443/api/v1',
]
const CASES = providerProtocols.flatMap(protocol => [
  ...OPENROUTER.map(endpoint => ({ endpoint, protocol, expected: BEARER })),
  ...OTHERS.map(endpoint => ({
    endpoint,
    protocol,
    expected: protocol === 'messages' ? API_KEY : BEARER,
  })),
])

const keyHeaders = (headers: Headers) => ({
  authorization: headers.get('authorization'),
  'x-api-key': headers.get('x-api-key'),
})

/** The key headers of the one model request a turn sends; the answer is a 401, so the turn itself fails. */
async function sentOnTurn(endpoint: string, protocol: ProviderProtocol) {
  const settings: ResolvedModelProfile = {
    id: 'prof-key-header',
    name: 'Key header',
    endpoint,
    model: 'vendor/model-x',
    protocol,
    key: KEY,
    priority: 100,
    enabled: true,
    contextWindow: 131_072,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 1,
    cachedInputCostPerMtok: 0.1,
    outputCostPerMtok: 2,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
  const sent: Headers[] = []
  const { models, model } = providerPool(
    [settings],
    'worker-investigation',
    {
      timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 8_000 },
      maxTransportRetries: 0,
    },
    {
      fetch: async (_url, init) => {
        if (init?.method === 'GET') return new Response(null, { status: 404 })
        sent.push(new Headers(init?.headers))
        return Response.json({ error: { message: 'no' } }, { status: 401 })
      },
    },
  )
  const turn = async () => {
    const stream = models.stream(model, {
      systemPrompt: 'loopback',
      messages: [{ role: 'user', content: 'hi', timestamp: 1 }],
      tools: [],
    })
    for await (const _event of stream) {
      /* drain */
    }
    await stream.result()
  }
  await assert.rejects(turn)
  assert.equal(sent.length, 1)
  return keyHeaders(sent[0]!)
}

test('a model turn sends the key as Bearer to every OpenRouter host, and as x-api-key to other messages hosts', async () => {
  for (const { endpoint, protocol, expected } of CASES)
    assert.deepEqual(await sentOnTurn(endpoint, protocol), expected, `${protocol} ${endpoint}`)
})

test('the model list request sends the same key header as a turn', () => {
  for (const { endpoint, protocol, expected } of CASES) {
    const headers = new Headers(catalogAuthHeaders({ endpoint, protocol, key: KEY }))
    assert.deepEqual(keyHeaders(headers), expected, `${protocol} ${endpoint}`)
    const version = expected === API_KEY ? '2023-06-01' : null
    assert.equal(headers.get('anthropic-version'), version, `${protocol} ${endpoint}`)
  }
})
