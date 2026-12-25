import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { normalizeContext } from '@earendil-works/pi-ai'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import type { ProviderConfig } from '../src/server/runtime/llm/provider-core-options.ts'
import { openProfileStream } from '../src/server/runtime/llm/provider-core-stream.ts'

const OPENROUTER = 'https://openrouter.ai/api/v1'

async function captureWireBody(settings: ProviderConfig): Promise<Record<string, unknown>> {
  let captured: string | undefined
  const refuse: typeof fetch = async (_input, init) => {
    captured = String(init?.body)
    return new Response('{"error":{"message":"stop"}}', {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })
  }
  const transcript = normalizeContext({ messages: [{ role: 'user', content: 'hi', timestamp: 0 }] })
  const { stream, release } = await openProfileStream(
    settings,
    'test',
    { timeouts: { kind: 'policy' } },
    { fetch: refuse },
    { method: 'stream', transcript, streamOptions: {} },
  )
  for await (const _event of stream) {
    // drain until the stub's HTTP 400 ends the stream
  }
  release()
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
