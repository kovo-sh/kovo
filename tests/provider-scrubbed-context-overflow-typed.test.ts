/**
 * A context-window overflow HTTP 400 stays a typed `context_overflow` failure even when outbound secret scrubbing
 * mutated the request (locallyMutated). The local-mutation 400 diagnostic must not erase the overflow wire code.
 * Clean twin: the same overflow body on an unscrubbed request classifies as `context_overflow`.
 * Each case runs through the `fetch` seam and over a real 127.0.0.1 HTTP server (egress gateway path).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { defaultExplicitProviderTimeouts, provider } from '../src/server/runtime/llm/provider.ts'

const OPENAI_CONTEXT_OVERFLOW_BODY = JSON.stringify({
  error: {
    message:
      "This model's maximum context length is 128000 tokens. However, your messages resulted in 131072 tokens.",
    type: 'invalid_request_error',
    param: 'messages',
    code: 'context_length_exceeded',
  },
})

type Transport = 'seam' | 'loopback'

async function runOverflowTurn(userContent: string, secret: string, transport: Transport = 'seam') {
  if (transport === 'seam')
    return runOverflowTurnAt('https://overflow-400.provider.test/v1', userContent, secret, true)
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end(OPENAI_CONTEXT_OVERFLOW_BODY)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  try {
    const { port } = server.address() as AddressInfo
    return await runOverflowTurnAt(`http://127.0.0.1:${port}/v1`, userContent, secret, false)
  } finally {
    if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

async function runOverflowTurnAt(
  endpoint: string,
  userContent: string,
  secret: string,
  viaSeam: boolean,
) {
  const handle = provider(
    {
      endpoint,
      model: 'gpt-overflow',
      protocol: 'responses',
      key: 'sk-overflow-key-123456',
    },
    'worker-investigation',
    {
      secrets: [{ value: secret, placeholder: '[persona:ovf:secret]' }],
      timeouts: defaultExplicitProviderTimeouts,
    },
    viaSeam
      ? {
          fetch: async () =>
            new Response(OPENAI_CONTEXT_OVERFLOW_BODY, {
              status: 400,
              headers: { 'content-type': 'application/json' },
            }),
        }
      : {},
  )
  const s = handle.models.stream(handle.model, {
    systemPrompt: 'Test.',
    messages: [{ role: 'user', content: userContent, timestamp: Date.now() }],
    tools: [],
  })
  for await (const _ev of s) {
    /* drain */
  }
  const res = await s.result()
  return { res, lastFailure: handle.lastFailure() }
}

test('scrubbed request + provider context_length_exceeded 400 keeps typed context_overflow', async () => {
  const secret = 'sess_overflow_secret_9876543210'
  const { res, lastFailure } = await runOverflowTurn(`token=${secret}`, secret)
  assert.equal(res.stopReason, 'error')
  assert.equal(
    lastFailure?.kind,
    'context_overflow',
    'overflow 400 after local scrub must stay typed',
  )
  assert.ok(
    !/Local provider request mutation/i.test(res.errorMessage ?? ''),
    `overflow mislabelled as local mutation: ${res.errorMessage}`,
  )
})

test('clean twin: unscrubbed request + context_length_exceeded 400 is typed context_overflow', async () => {
  const { res, lastFailure } = await runOverflowTurn('hello', 'sess_overflow_secret_9876543210')
  assert.equal(res.stopReason, 'error')
  assert.equal(lastFailure?.kind, 'context_overflow')
})

test('loopback 127.0.0.1: scrubbed request + context_length_exceeded 400 keeps typed context_overflow', async () => {
  const secret = 'sess_overflow_secret_9876543210'
  const { res, lastFailure } = await runOverflowTurn(`token=${secret}`, secret, 'loopback')
  assert.equal(res.stopReason, 'error')
  assert.equal(lastFailure?.kind, 'context_overflow')
  assert.ok(
    !/Local provider request mutation/i.test(res.errorMessage ?? ''),
    String(res.errorMessage),
  )
})

test('loopback 127.0.0.1 clean twin: unscrubbed context_length_exceeded 400 is typed context_overflow', async () => {
  const { res, lastFailure } = await runOverflowTurn(
    'hello',
    'sess_overflow_secret_9876543210',
    'loopback',
  )
  assert.equal(res.stopReason, 'error')
  assert.equal(lastFailure?.kind, 'context_overflow')
})
