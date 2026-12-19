/**
 * Producer/consumer parity for streamed provider error frames.
 *
 * `isSubstantiveStreamFrame` (stream-substance.ts) already treats a Chat Completions chunk carrying a top-level
 * `error` object (no `type` field, the OpenRouter / vLLM in-stream error shape) as a terminal error frame. The
 * `makeFetch` `onFrame` error branch must type that same frame through `structuredFrameFailure` exactly as it does
 * the Responses-protocol `type: 'error'` twin: the attempt records a typed `rate_limited` (429) failure, and
 * `streamTelemetry.recordCompletedTurn` must NOT count the failed attempt as a healthy completed turn.
 *
 * Purely behavioral: single-profile `provider()` with its `lastFailure()` probe, driven through the stubbed `fetch`
 * seam and over a real 127.0.0.1 SSE server (egress gateway path).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'

import { provider } from '../src/server/runtime/llm/provider.ts'
import type { ProviderStreamTelemetry } from '../src/server/runtime/llm/provider-stream.ts'
import { isSubstantiveStreamFrame } from '../src/server/runtime/llm/stream-substance.ts'

type Protocol = 'chat-completions' | 'responses'

const sse = (frames: Array<Record<string, unknown> | '[DONE]'>): string =>
  frames.map(f => `data: ${f === '[DONE]' ? f : JSON.stringify(f)}\n\n`).join('')

/** Chat Completions in-stream error chunk: top-level `error`, no `type` field. */
const chatErrorFrame = { error: { code: 'rate_limit_exceeded', message: 'Upstream error' } }
/** Responses-protocol twin carrying the same structured code. */
const responsesErrorFrame = {
  type: 'error',
  error: { code: 'rate_limit_exceeded', message: 'Upstream error' },
}

async function runErrorStreamOverLoopback(protocol: Protocol, body: string) {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(body)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  try {
    const { port } = server.address() as AddressInfo
    return await runErrorStream(protocol, body, `http://127.0.0.1:${port}/v1`)
  } finally {
    if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

/** `loopbackEndpoint` set: real HTTP over 127.0.0.1; unset: the stubbed `fetch` seam serves `body`. */
async function runErrorStream(protocol: Protocol, body: string, loopbackEndpoint?: string) {
  let completedTurns = 0
  const streamTelemetry: ProviderStreamTelemetry = {
    recordStallAbort: () => {},
    recordCompletedTurn: () => {
      completedTurns += 1
      return false
    },
    snapshot: () => ({ stallAborts: 0, slowTurns: 0 }),
  }
  const { models, model, lastFailure } = provider(
    {
      endpoint: loopbackEndpoint ?? 'https://llm.example.test/v1',
      model: 'errframe-model',
      protocol,
      key: `inert-errframe-fixture-key-${protocol}`,
    },
    'provider-chat-completions-error-frame',
    {
      timeouts: { kind: 'explicit', firstEventMs: 1_000, idleMs: 2_000, totalMs: 4_000 },
      maxTransportRetries: 0,
      streamTelemetry,
    },
    loopbackEndpoint
      ? {}
      : {
          fetch: async () =>
            new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } }),
        },
  )
  const stream = models.stream(model, {
    systemPrompt: 'Error frame parity check.',
    messages: [{ role: 'user', content: 'hello', timestamp: Date.now() }],
    tools: [],
  })
  for await (const _ev of stream) {
    /* drain */
  }
  const res = await stream.result()
  return { res, failure: lastFailure(), completedTurns }
}

describe('streamed provider error frame parity (chat-completions vs responses)', () => {
  test('decoder treats the chat-completions top-level error chunk as a terminal frame', () => {
    assert.equal(isSubstantiveStreamFrame(chatErrorFrame), true)
    assert.equal(isSubstantiveStreamFrame(responsesErrorFrame), true)
  })

  test('clean twin: responses `type: error` rate_limit_exceeded frame records a typed rate_limited failure', async () => {
    const { res, failure, completedTurns } = await runErrorStream(
      'responses',
      sse([responsesErrorFrame]),
    )
    assert.equal(res.stopReason, 'error')
    assert.equal(failure?.kind, 'rate_limited')
    assert.equal(failure?.status, 429)
    assert.equal(completedTurns, 0, 'an error-frame attempt is not a healthy completed turn')
  })

  test('chat-completions top-level error chunk records a typed rate_limited failure, not a healthy turn', async () => {
    const { res, failure, completedTurns } = await runErrorStream(
      'chat-completions',
      sse([chatErrorFrame, '[DONE]']),
    )
    assert.equal(res.stopReason, 'error')
    assert.equal(
      failure?.kind,
      'rate_limited',
      `structured rate_limit_exceeded chunk must be typed (got ${failure ? failure.kind : 'no typed failure'})`,
    )
    assert.equal(failure?.status, 429)
    assert.equal(completedTurns, 0, 'an error-frame attempt is not a healthy completed turn')
  })

  test('loopback 127.0.0.1: chat-completions error chunk is typed rate_limited, not a healthy turn', async () => {
    const { res, failure, completedTurns } = await runErrorStreamOverLoopback(
      'chat-completions',
      sse([chatErrorFrame, '[DONE]']),
    )
    assert.equal(res.stopReason, 'error')
    assert.equal(failure?.kind, 'rate_limited')
    assert.equal(failure?.status, 429)
    assert.equal(completedTurns, 0)
  })

  test('loopback 127.0.0.1 clean twin: healthy chat-completions stream records no failure', async () => {
    const okChunk = { choices: [{ index: 0, delta: { content: 'ok' }, finish_reason: 'stop' }] }
    const { res, failure, completedTurns } = await runErrorStreamOverLoopback(
      'chat-completions',
      sse([okChunk, '[DONE]']),
    )
    assert.notEqual(res.stopReason, 'error')
    assert.equal(failure, null)
    assert.equal(completedTurns, 1)
  })
})
