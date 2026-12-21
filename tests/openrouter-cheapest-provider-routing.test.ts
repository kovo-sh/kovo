import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { normalizeContext } from '@earendil-works/pi-ai'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import {
  noProviderTestSeams,
  type ProviderConfig,
  type ProviderCoreHost,
} from '../src/server/runtime/llm/provider-core-options.ts'
import {
  buildModelCompat,
  buildSingleStreamImpl,
} from '../src/server/runtime/llm/provider-core-stream.ts'

const OPENROUTER = 'https://openrouter.ai/api/v1'
const CHEAPEST = { sort: 'price', allow_fallbacks: true }

describe('OpenRouter cheapest-provider routing compat', () => {
  test('OpenRouter endpoint defaults to price sort with fallbacks and keeps session affinity', () => {
    for (const protocol of ['responses', 'chat-completions', 'messages'] as const) {
      const compat = buildModelCompat({
        endpoint: OPENROUTER,
        protocol,
        model: DEFAULT_PROVIDER.model,
      })
      assert.deepEqual(compat.openRouterRouting, CHEAPEST, protocol)
      assert.equal(compat.sendSessionAffinityHeaders, true, protocol)
      assert.equal(compat.sessionAffinityFormat, 'openrouter', protocol)
    }
  })

  test('non-OpenRouter endpoints omit openRouterRouting', () => {
    for (const endpoint of [
      'https://example-resource.openai.azure.com/openai/v1',
      'https://api.anthropic.com/v1',
      'http://127.0.0.1:8000/v1',
    ]) {
      const compat = buildModelCompat({ endpoint, protocol: 'chat-completions', model: 'm' })
      assert.equal('openRouterRouting' in compat, false, endpoint)
      assert.equal(compat.sessionAffinityFormat, 'openai', endpoint)
    }
  })

  test('routing has one source: stray settings fields never override the default (no hollow option)', () => {
    // ProviderConfig carries no routing field; a stray key on settings must not reach the wire.
    const settings = {
      endpoint: OPENROUTER,
      protocol: 'responses' as const,
      model: DEFAULT_PROVIDER.model,
      openRouterRouting: { order: ['provider-a'], allow_fallbacks: false },
    }
    const compat = buildModelCompat(settings)
    assert.deepEqual(compat.openRouterRouting, CHEAPEST)
    assert.equal(compat.sessionAffinityFormat, 'openrouter')
  })

  test('default object is a fresh copy per call (no shared mutable state)', () => {
    const a = buildModelCompat({ endpoint: OPENROUTER, model: 'x' }).openRouterRouting
    const b = buildModelCompat({ endpoint: OPENROUTER, model: 'x' }).openRouterRouting
    assert.notEqual(a, b)
  })
})

async function captureWireBody(settings: ProviderConfig): Promise<Record<string, unknown>> {
  let captured: string | undefined
  const host: ProviderCoreHost = {
    makeFetch: () => async (_input, init) => {
      captured = String(init?.body)
      return new Response('{"error":{"message":"stop"}}', {
        status: 400,
        headers: { 'content-type': 'application/json' },
      })
    },
    classifyProviderFailure: () => null,
  }
  const { model, implementation } = buildSingleStreamImpl(
    host,
    settings,
    'test',
    { timeouts: { kind: 'policy' } },
    { count: 0, maxCalls: 1 },
    undefined,
    { testSeams: noProviderTestSeams },
  )
  const context = normalizeContext({ messages: [{ role: 'user', content: 'hi', timestamp: 0 }] })
  for await (const _event of implementation.stream(model, context, {})) {
    // drain until the stub's HTTP 400 ends the stream
  }
  assert.ok(captured, 'request body captured')
  return JSON.parse(captured) as Record<string, unknown>
}

describe('OpenRouter routing reaches the wire', () => {
  for (const protocol of ['responses', 'chat-completions'] as const) {
    test(`${protocol} body carries provider routing on OpenRouter`, async () => {
      const body = await captureWireBody({
        endpoint: OPENROUTER,
        protocol,
        model: DEFAULT_PROVIDER.model,
        key: 'sk-test',
      })
      assert.deepEqual(body.provider, CHEAPEST)
    })

    test(`${protocol} body omits provider off OpenRouter`, async () => {
      const body = await captureWireBody({
        endpoint: 'https://example-resource.openai.azure.com/openai/v1',
        protocol,
        model: 'gpt-x',
        key: 'sk-test',
      })
      assert.equal('provider' in body, false)
    })
  }
})
