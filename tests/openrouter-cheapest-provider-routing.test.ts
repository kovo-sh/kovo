import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { normalizeContext } from '@earendil-works/pi-ai'
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import type { ProviderConfig } from '../src/server/runtime/llm/provider-core-options.ts'
import { openProfileStream } from '../src/server/runtime/llm/provider-core-stream.ts'
import { granted, unlimitedSpend } from './helpers/unlimited-spend.ts'
import { withEnv } from './helpers/with-env.ts'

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
  const opened = await openProfileStream(
    settings,
    'test',
    { timeouts: { kind: 'policy' } },
    { fetch: refuse },
    { method: 'stream', transcript, streamOptions: {} },
  )
  const { stream, release } = granted(opened)
  for await (const _event of stream) {
    // drain until the stub's HTTP 400 ends the stream
  }
  release()
  assert.ok(captured, 'request body captured')
  return JSON.parse(captured) as Record<string, unknown>
}

describe('OpenRouter provider choice stays with OpenRouter', () => {
  for (const protocol of ['responses', 'chat-completions'] as const) {
    test(`${protocol} body names no host on OpenRouter, only that prompts are not stored`, async () => {
      const body = await captureWireBody({
        endpoint: OPENROUTER,
        protocol,
        model: DEFAULT_PROVIDER.model,
        key: 'sk-test',
      })
      assert.deepEqual(body.provider, { zdr: true, data_collection: 'deny' })
    })
  }
})

/** Every request a metered OpenRouter call puts on the wire, and the text of its stream error. */
async function meteredCall(offline: '1' | undefined): Promise<{ sent: string[]; error: string }> {
  using _env = withEnv({ KOVO_OFFLINE: offline })
  const sent: string[] = []
  const refuse: typeof fetch = async (input, init) => {
    sent.push(`${init?.method} ${new URL(String(input)).pathname}`)
    return new Response('{"error":{"message":"stop"}}', {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })
  }
  const opened = await openProfileStream(
    { endpoint: OPENROUTER, protocol: 'responses', model: 'vendor/model', key: 'sk-test' },
    'test',
    { timeouts: { kind: 'policy' }, spend: unlimitedSpend() },
    { fetch: refuse },
    {
      method: 'stream',
      transcript: normalizeContext({ messages: [{ role: 'user', content: 'hi', timestamp: 0 }] }),
      streamOptions: {},
    },
  )
  const { stream, release } = granted(opened)
  let error = ''
  for await (const event of stream) {
    if (event.type === 'error') error = event.error.errorMessage ?? ''
  }
  release()
  return { sent, error }
}

describe('a metered OpenRouter call and offline mode', () => {
  test('offline, neither the price lookup nor the turn leaves the process', async () => {
    const { sent, error } = await meteredCall('1')
    assert.deepEqual(sent, [])
    assert.notEqual(error, '')
  })

  test('online, the listed prices are looked up before the turn is sent', async () => {
    const { sent } = await meteredCall(undefined)
    assert.deepEqual(sent, ['GET /api/v1/models/vendor/model/endpoints', 'POST /api/v1/responses'])
  })
})
