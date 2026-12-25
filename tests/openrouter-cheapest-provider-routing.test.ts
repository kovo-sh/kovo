import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { normalizeContext } from '@earendil-works/pi-ai'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import {
  noProviderTestSeams,
  type ProviderConfig,
  type ProviderCoreHost,
} from '../src/server/runtime/llm/provider-core-options.ts'
import { buildSingleStreamImpl } from '../src/server/runtime/llm/provider-core-stream.ts'

const OPENROUTER = 'https://openrouter.ai/api/v1'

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

describe('OpenRouter provider choice stays with OpenRouter', () => {
  for (const protocol of ['responses', 'chat-completions'] as const) {
    test(`${protocol} body carries no provider routing on OpenRouter`, async () => {
      const body = await captureWireBody({
        endpoint: OPENROUTER,
        protocol,
        model: DEFAULT_PROVIDER.model,
        key: 'sk-test',
      })
      assert.equal('provider' in body, false)
    })
  }
})
