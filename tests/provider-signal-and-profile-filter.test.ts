/**
 * C45-S01 Rung-1 loopback: production LLM signal telemetry + profile-filter parity.
 *
 * Drives the real `providerPool` (fetch seam, no network) and asserts the run's token telemetry counts HTTP 429
 * retries + backoff, classifies refusal / `content_filter` / empty / `length` finishes across protocols, keeps
 * `parallel_tool_calls: true` on tool-bearing turns, and that `selectProfilePool` fails closed on an explicit
 * filter that matches nothing.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, test } from 'node:test'
import { obj, str } from '@earendil-works/pi-schema'

import { LLM_COUNTERS, LLM_FINISH_COUNTERS } from '../src/server/core/ports/llm-telemetry.ts'
import { llmRunHooks } from '../src/server/orchestration/exec-exchange.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  defaultExplicitProviderTimeouts,
  provider,
  providerPool,
} from '../src/server/runtime/llm/provider.ts'
import {
  decodeSseDeltas,
  prepareDeltas,
  SseResponseSignalTracker,
  type DecodedSseFrame,
} from '../src/server/runtime/llm/provider-stream-inbound.ts'
import {
  disposeRunTokenTelemetry,
  type RunTokenTelemetrySummary,
} from '../src/server/runtime/llm/token-telemetry.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { measuredRunTelemetry, nonZeroRunLlmCounters } from './helpers/run-telemetry.ts'

const runIds: string[] = []
afterEach(() => {
  for (const id of runIds.splice(0)) disposeRunTokenTelemetry(id)
})

function profile(overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    id: 'prof-a',
    name: 'Pool A',
    endpoint: 'https://llm-a.invalid/v1',
    model: 'model-a',
    protocol: 'chat-completions',
    key: 'sk-c45-fixture-key-0001',
    priority: 100,
    enabled: true,
    contextWindow: 131_072,
    maxTokens: 4_096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...overrides,
  }
}

const sse = (frames: readonly Record<string, unknown>[], done = true): Response =>
  new Response(
    frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join('') + (done ? 'data: [DONE]\n\n' : ''),
    {
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
    },
  )

const usageFrame = {
  id: 'c',
  object: 'chat.completion.chunk',
  choices: [],
  usage: { prompt_tokens: 10, completion_tokens: 2 },
}
const chatChunk = (delta: Record<string, unknown>, finish: string | null) => ({
  id: 'c',
  object: 'chat.completion.chunk',
  choices: [{ index: 0, delta, finish_reason: finish }],
})

async function runTurn(runId: string, fetchStub: typeof fetch, withTools = false) {
  runIds.push(runId)
  const { models, model } = providerPool(
    [profile()],
    'worker-investigation',
    {
      runId,
      timeouts: defaultExplicitProviderTimeouts,
      maxTransportRetries: 1,
      transportRetryBaseMs: 20,
    },
    { fetch: fetchStub },
  )
  const stream = models.stream(model, {
    systemPrompt: 'loopback',
    messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }],
    tools: withTools
      ? [{ name: 'probe', description: 'probe', parameters: obj({ q: str() }) }]
      : [],
  })
  for await (const _event of stream) {
    /* drain */
  }
  return stream.result()
}

describe('C45-S01 provider signal telemetry', () => {
  test('a 429 retry counts http429 + backoff wait under the canonical counter keys', async () => {
    let calls = 0
    const result = await runTurn('run-c45-429', async () => {
      calls += 1
      if (calls === 1)
        return new Response(JSON.stringify({ error: { message: 'slow down' } }), {
          status: 429,
          headers: { 'content-type': 'application/json' },
        })
      return sse([chatChunk({ role: 'assistant', content: 'ok' }, 'stop'), usageFrame])
    })
    assert.equal(result.stopReason, 'stop')
    assert.equal(calls, 2)
    const summary = measuredRunTelemetry('run-c45-429')
    assert.equal(summary.http429, 1)
    assert.ok(
      summary.retryWaitMs > 0,
      `retryWaitMs must record the slept backoff, got ${summary.retryWaitMs}`,
    )
    assert.equal(summary.providerRetries, 1)
    const counters = nonZeroRunLlmCounters('run-c45-429')
    assert.equal(counters[LLM_COUNTERS.http429], 1)
    assert.equal(counters[LLM_COUNTERS.retryWaitMs], summary.retryWaitMs)
    assert.equal(counters[LLM_COUNTERS.retries], 1)
    assert.equal(counters[LLM_COUNTERS.refusals], undefined, 'zero counters stay absent')
  })

  test('chat refusal / content_filter / empty / length finishes are classified, not folded into text', async () => {
    const cases: [string, Record<string, unknown>[], (s: RunTokenTelemetrySummary) => void][] = [
      [
        'run-c45-refusal',
        [chatChunk({ role: 'assistant', refusal: 'I cannot help.' }, 'stop'), usageFrame],
        s => {
          assert.equal(s.refusals, 1)
          assert.equal(s.emptyResponses, 0, 'a refusal is never an empty response')
        },
      ],
      [
        'run-c45-filter',
        [chatChunk({ role: 'assistant', content: '' }, 'content_filter'), usageFrame],
        s => {
          assert.equal(s.contentFilterFinishes, 1)
          assert.equal(s.refusals, 1)
          assert.equal(s.emptyResponses, 0)
        },
      ],
      [
        'run-c45-empty',
        [chatChunk({ role: 'assistant', content: '' }, 'stop'), usageFrame],
        s => {
          assert.equal(s.emptyResponses, 1)
          assert.equal(s.refusals, 0)
        },
      ],
      [
        'run-c45-length',
        [chatChunk({ role: 'assistant', content: 'partial' }, 'length'), usageFrame],
        s => {
          assert.equal(s.lengthFinishes, 1)
          assert.equal(s.emptyResponses, 0)
        },
      ],
      [
        'run-c45-ok',
        [chatChunk({ role: 'assistant', content: 'fine' }, 'stop'), usageFrame],
        s => {
          assert.deepEqual(
            [s.refusals, s.emptyResponses, s.contentFilterFinishes, s.lengthFinishes, s.http429],
            [0, 0, 0, 0, 0],
          )
        },
      ],
    ]
    for (const [runId, frames, check] of cases) {
      await runTurn(runId, async () => sse(frames))
      check(measuredRunTelemetry(runId))
    }
    assert.deepEqual(nonZeroRunLlmCounters('run-c45-filter'), {
      [LLM_COUNTERS.calls]: 1,
      [LLM_COUNTERS.inputTokens]: 10,
      [LLM_COUNTERS.outputTokens]: 2,
      [LLM_COUNTERS.refusals]: 1,
      [LLM_FINISH_COUNTERS.content_filter]: 1,
    })
  })

  test('tool-bearing turns keep parallel_tool_calls: true and a tool-call finish is not empty', async () => {
    let sentBody: Record<string, unknown> = {}
    await runTurn(
      'run-c45-tools',
      async (_url, init) => {
        sentBody = JSON.parse(String(init?.body)) as Record<string, unknown>
        return sse([
          chatChunk(
            {
              role: 'assistant',
              tool_calls: [
                {
                  index: 0,
                  id: 'call_1',
                  type: 'function',
                  function: { name: 'probe', arguments: '{"q":"x"}' },
                },
              ],
            },
            'tool_calls',
          ),
          usageFrame,
        ])
      },
      true,
    )
    assert.equal(sentBody.parallel_tool_calls, true)
    const s = measuredRunTelemetry('run-c45-tools')
    assert.equal(s.emptyResponses, 0)
    assert.equal(s.refusals, 0)
  })

  test('the frame tracker classifies Responses and Messages wire finishes', () => {
    const feed = (frames: Record<string, unknown>[]) => {
      const t = new SseResponseSignalTracker()
      for (const f of frames) t.feedData(f)
      return t.snapshot()
    }
    assert.equal(
      feed([{ type: 'response.output_text.delta', delta: 'partial' }]),
      null,
      'no terminal frame -> no finish',
    )
    assert.deepEqual(
      feed([
        { type: 'response.refusal.delta', delta: 'no' },
        { type: 'response.completed', response: { status: 'completed', output: [] } },
      ]),
      { finish: 'stop', refused: true, empty: false },
    )
    assert.deepEqual(
      feed([
        {
          type: 'response.incomplete',
          response: { status: 'incomplete', incomplete_details: { reason: 'content_filter' } },
        },
      ]),
      { finish: 'content_filter', refused: true, empty: false },
    )
    assert.deepEqual(
      feed([
        { type: 'response.output_item.added', item: { type: 'function_call', arguments: '' } },
        { type: 'response.completed', response: { status: 'completed', output: [] } },
      ]),
      { finish: 'tool_calls', refused: false, empty: false },
    )
    assert.deepEqual(
      feed([
        {
          type: 'response.completed',
          response: {
            status: 'completed',
            output: [{ type: 'message', content: [{ type: 'output_text', text: '' }] }],
          },
        },
      ]),
      { finish: 'stop', refused: false, empty: true },
    )
    assert.deepEqual(
      feed([
        { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
        { type: 'message_delta', delta: { stop_reason: 'refusal' } },
      ]),
      { finish: 'content_filter', refused: true, empty: false },
    )
    assert.deepEqual(
      feed([
        { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'cut' } },
        { type: 'message_delta', delta: { stop_reason: 'max_tokens' } },
      ]),
      { finish: 'length', refused: false, empty: false },
    )
  })
})

describe('c60 inbound tool-call argument fragments', () => {
  // Reassembles every argument fragment exactly as the stream consumer would after scrubbing.
  const reassemble = (
    owners: Record<string, unknown>[],
    field: string,
    secrets: NamedSecret[] = [],
  ) => {
    const frames: DecodedSseFrame[] = owners.map(data => ({
      kind: 'event',
      lines: [],
      data,
      deltas: decodeSseDeltas(data),
      terminal: false,
    }))
    return { prepared: prepareDeltas(frames, 'provider-key', secrets), frames }
  }
  const malformed = ['{"url":"https://app-a.test/x","bo', 'dy":{"a":1}']
  const cases: [
    string,
    (text: string) => Record<string, unknown>,
    (f: Record<string, unknown>) => Record<string, unknown>,
    string,
  ][] = [
    [
      'chat-completions function.arguments',
      text => ({
        choices: [
          { index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: text } }] } },
        ],
      }),
      f => (f.choices as any)[0].delta.tool_calls[0].function,
      'arguments',
    ],
    [
      'Responses function_call_arguments.delta',
      text => ({ type: 'response.function_call_arguments.delta', output_index: 0, delta: text }),
      f => f,
      'delta',
    ],
    [
      'Messages input_json_delta',
      text => ({
        type: 'content_block_delta',
        index: 0,
        delta: { type: 'input_json_delta', partial_json: text },
      }),
      f => f.delta as Record<string, unknown>,
      'partial_json',
    ],
  ]
  for (const [label, frame, ownerOf, field] of cases) {
    test(`${label}: malformed / truncated JSON keeps its bytes instead of collapsing to {}`, () => {
      const owners = malformed.map(frame)
      const { prepared } = reassemble(owners, field)
      const joined = owners.map(o => prepared.get(ownerOf(o) as never)?.get(field) ?? '').join('')
      assert.equal(joined, malformed.join(''))
      assert.notEqual(joined, '{}')
    })
    test(`${label}: malformed JSON still scrubs exact registered secrets`, () => {
      const secret = 'sk-canary-0123456789abcdef'
      const parts = ['{"token":"' + secret.slice(0, 8), secret.slice(8) + '","x":']
      const owners = parts.map(frame)
      const { prepared } = reassemble(owners, field, [{ value: secret, placeholder: '[CANARY]' }])
      const joined = owners.map(o => prepared.get(ownerOf(o) as never)?.get(field) ?? '').join('')
      assert.ok(!joined.includes(secret), joined)
      assert.ok(joined.includes('[CANARY]'), joined)
      assert.ok(joined.startsWith('{"token":"'), joined)
      assert.notEqual(joined, '{}')
    })
  }
})

describe('typed provider failure facts (never prose, never a side channel)', () => {
  /** Stream one delta, then abort with `reason`; returns the run's telemetry. */
  async function abortedTurn(runId: string, reason: Error) {
    runIds.push(runId)
    const caller = new AbortController()
    const { models, model } = provider(
      profile(),
      'worker-investigation',
      { runId, signal: caller.signal, timeouts: defaultExplicitProviderTimeouts },
      {
        fetch: async () =>
          new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                const frame = chatChunk({ role: 'assistant', content: 'partial' }, null)
                controller.enqueue(new TextEncoder().encode(`data: ${JSON.stringify(frame)}\n\n`))
                setTimeout(() => caller.abort(reason), 20)
              },
            }),
            { status: 200, headers: { 'content-type': 'text/event-stream' } },
          ),
      },
    )
    const stream = models.stream(model, {
      systemPrompt: 'loopback',
      messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _event of stream) {
      /* drain */
    }
    await stream.result()
    return measuredRunTelemetry(runId)
  }

  test('a caller abort whose free text says "stalled" / "timed out" is an abort, not a provider stall', async () => {
    const summary = await abortedTurn(
      'run-caller-abort',
      new Error('stop_worker: worker stalled, sibling timed out'),
    )
    assert.equal(summary.stallPhases.deadline, 0)
  })

  test('a deadline `TimeoutError` still counts as a deadline stall', async () => {
    const summary = await abortedTurn(
      'run-deadline-abort',
      new DOMException('deadline', 'TimeoutError'),
    )
    assert.equal(summary.stallPhases.deadline, 1)
  })

  test('llmRunHooks persists the pool failure kind, status and Retry-After cooldown from the callback meta', async t => {
    const directory = mkdtempSync(join(tmpdir(), 'kovo-failure-meta-'))
    const storage = new Store(directory)
    t.after(() => {
      storage.close()
      rmSync(directory, { recursive: true, force: true })
    })
    const saved = await saveModelProfile(
      {
        name: 'Throttled',
        endpoint: 'https://llm-a.invalid/v1',
        model: 'model-a',
        protocol: 'chat-completions',
        key: 'sk-c45-fixture-key-0001',
        priority: 100,
        contextWindow: 64_000,
      },
      storage,
      { skipConnectionCheck: true },
    )
    const { onProfileFailure } = llmRunHooks(storage, 'run-failure-meta')
    const startedAt = Date.now()
    const { models, model } = providerPool(
      privateModelProfiles(storage),
      'worker-investigation',
      { onProfileFailure, maxTransportRetries: 0, timeouts: defaultExplicitProviderTimeouts },
      {
        fetch: async () =>
          new Response(JSON.stringify({ error: { message: 'slow down' } }), {
            status: 429,
            headers: { 'content-type': 'application/json', 'retry-after': '45' },
          }),
      },
    )
    const stream = models.stream(model, {
      systemPrompt: 'loopback',
      messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }],
      tools: [],
    })
    await assert.rejects(async () => {
      for await (const _event of stream) {
        /* drain */
      }
      const res = await stream.result()
      if (res.stopReason === 'error') throw new Error(res.errorMessage)
    })
    const row = privateModelProfiles(storage).find(p => p.id === saved.id)
    assert.equal(row?.healthState, 'open')
    const cooldownMs = (row?.cooldownUntil ?? 0) - startedAt
    assert.ok(cooldownMs >= 45_000 && cooldownMs < 60_000, `Retry-After honored, got ${cooldownMs}`)
  })
})

describe('C45-S01 selectProfilePool', () => {
  const pool = [
    profile({ id: 'low', name: 'Low Pool', priority: 10 }),
    profile({ id: 'high', name: 'High Pool', model: 'vendor/flash', priority: 90 }),
    profile({ id: 'off', name: 'Off Pool', priority: 99, enabled: false }),
    profile({
      id: 'open',
      name: 'Open Pool',
      priority: 95,
      healthState: 'open',
      cooldownUntil: Date.now() + 60_000,
    }),
    profile({ id: 'half', name: 'Half Pool', priority: 50, healthState: 'half_open' }),
  ]

  test('orders enabled, non-open profiles by priority and narrows by name / model / endpoint', () => {
    assert.deepEqual(
      selectProfilePool(pool).map(p => p.id),
      ['high', 'half', 'low'],
    )
    assert.deepEqual(
      selectProfilePool(pool, '  FLASH ').map(p => p.id),
      ['high'],
    )
    assert.deepEqual(
      selectProfilePool(pool, '').map(p => p.id),
      ['high', 'half', 'low'],
    )
  })

  test('fails closed: an explicit filter matching nothing (or only disabled / open profiles) yields []', () => {
    assert.deepEqual(selectProfilePool(pool, 'no-such-provider'), [])
    assert.deepEqual(selectProfilePool(pool, 'Off Pool'), [])
    assert.deepEqual(selectProfilePool(pool, 'Open Pool'), [])
  })
})
