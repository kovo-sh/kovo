/**
 * A peak-load rejection (429 / 529) or a retryable streamed error frame before any output is retried ONCE on the same profile. Only when that retry fails too
 * does the profile lose its health (the run circuit's failback hold) and the turn move to the next one.
 *
 * Both loops that route a turn are driven on simulated time against a scripted wire: the runtime `providerPool` and the
 * v9 turn driver, whose run-shared circuit holds a faulting primary for `PROVIDER_FAILBACK_BACKOFF_BOUNDS.floorMs`.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { after, describe, test, type TestContext } from 'node:test'
import { RUN_SHARED_COOLDOWN_POLICY } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver, readTurnLlmCounters } from '../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { FAILURE_POLICY, isPeakLoadRejection } from '../src/server/runtime/llm/failure-policy.ts'
import { failureFromFrame } from '../src/server/runtime/llm/provider-core-errors.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import { computePeakLoadRetryMs } from '../src/server/runtime/llm/retry-backoff.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { err } from '../src/server/core/fx/result.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const { peakLoadRetryJitterMs: jitter, maxWarmRetryAfterMs } = FAILURE_POLICY.transport

type Reply = 'ok' | (() => Response)
const reject =
  (status: number, code: string, retryAfter?: string): Reply =>
  () =>
    new Response(JSON.stringify({ error: { message: 'scripted', type: code, code } }), {
      status,
      headers: {
        'content-type': 'application/json',
        ...(retryAfter === undefined ? {} : { 'retry-after': retryAfter }),
      },
    })
const sse = (...events: Record<string, unknown>[]): Reply => {
  const body = events.map(e => `data: ${JSON.stringify(e)}\n\n`).join('')
  return () => new Response(body, { headers: { 'content-type': 'text/event-stream' } })
}

const LIMITED = reject(429, 'rate_limit_exceeded')
const OVERLOADED = reject(529, 'overloaded_error')
const CREATED = { type: 'response.created', response: { id: 'r', status: 'in_progress' } }
const RATE_FRAME = { type: 'error', code: 'rate_limit_exceeded', message: 'scripted' }
/** The provider accepted the stream, then refused it: nothing was generated yet. */
const ACCEPTED_THEN_LIMITED = sse(CREATED, RATE_FRAME)
const OUTPUT_THEN_LIMITED = sse(
  CREATED,
  {
    type: 'response.output_item.added',
    output_index: 0,
    item: { type: 'message', id: 'm', role: 'assistant', content: [], status: 'in_progress' },
  },
  { type: 'response.output_text.delta', output_index: 0, delta: 'partial' },
  RATE_FRAME,
)

const errorFrame = (fields: Record<string, unknown>) => ({
  type: 'error',
  message: 'scripted',
  ...fields,
})
const failedResponse = (code: string | number) => ({
  type: 'response.failed',
  response: { id: 'r', status: 'failed', error: { code, message: 'scripted' } },
})
/** Refusals seen live inside an accepted stream, with the raw `code` / `type` a failover event must record. */
const RETRYABLE_FRAMES = [
  ['error server_error', errorFrame({ code: 'server_error' }), 'server_error', 'error'],
  ['error without a code', errorFrame({}), undefined, 'error'],
  ['failed server_error', failedResponse('server_error'), 'server_error', 'response.failed'],
  [
    'failed too_many_requests',
    failedResponse('too_many_requests'),
    'too_many_requests',
    'response.failed',
  ],
  [
    'failed unmapped code',
    failedResponse('capacity_burst_unmapped'),
    'capacity_burst_unmapped',
    'response.failed',
  ],
  ['error numeric 429', errorFrame({ code: 429 }), '429', 'error'],
  ['error numeric 503', errorFrame({ code: 503 }), '503', 'error'],
  ['failed numeric 429', failedResponse(429), '429', 'response.failed'],
  ['failed numeric 503', failedResponse(503), '503', 'response.failed'],
] as const
/** Frames that refuse the account or the request itself: the same profile refuses them again. */
const REFUSED_FRAMES = [
  'insufficient_quota',
  'invalid_api_key',
  'context_length_exceeded',
  'invalid_request_error',
  'bad_request',
  '400',
].flatMap(code => [
  [`error ${code}`, errorFrame({ code })] as const,
  [`failed ${code}`, failedResponse(code)] as const,
])
/** Accepted, then cut with neither output nor an error frame. */
const ACCEPTED_THEN_CUT = sse(CREATED)

/** Two simulated profiles; the primary answers from `script` first, then serves like the fallback always does. */
function wire(script: Reply[]) {
  const runtime = createSimRuntime(1)
  const provider = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
    profiles: ['primary', 'fallback'].map(id => ({ id, fault: () => undefined })),
    brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
  })
  const sent: { readonly id: string; readonly atMs: number }[] = []
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    const id = new URL(url).pathname.split('/')[2]!
    sent.push({ id, atMs: runtime.monotonicNow() })
    const reply = id === 'primary' ? (script.shift() ?? 'ok') : 'ok'
    return reply === 'ok' ? provider.seams.fetch!(input, init) : reply()
  }
  return { runtime, profiles: provider.profiles, sent, seams: { fetch: fetchImpl } }
}

const assertJittered = (sent: readonly { readonly atMs: number }[], from: number): void => {
  const waited = sent[from + 1]!.atMs - sent[from]!.atMs
  assert.ok(waited >= jitter.minMs && waited <= jitter.maxMs, `waited ${waited}ms`)
}

describe('providerPool', () => {
  function pool(script: Reply[], signal = new AbortController().signal) {
    const w = wire(script)
    // The run circuit's policy, so a recorded failure shows as the failback hold.
    const circuit = new ProviderCircuitBreakerRouter({
      ...RUN_SHARED_COOLDOWN_POLICY,
      now: w.runtime.monotonicNow,
    })
    const failures: string[] = []
    const { models, model } = providerPool(
      w.profiles,
      'peak-load-retry',
      {
        ...{ runtime: w.runtime, signal, circuitBreaker: circuit },
        timeouts: { kind: 'explicit', firstEventMs: 30_000, idleMs: 30_000, totalMs: 60_000 },
        onProfileFailure: id => failures.push(id),
      },
      w.seams,
    )
    const turn = async () => {
      const from = w.sent.length
      let text = ''
      const stream = models.stream(model, {
        systemPrompt: 'Peak-load retry.',
        messages: [{ role: 'user', content: 'ping', timestamp: 0 }],
        tools: [],
      })
      for await (const e of stream) if (e.type === 'text_delta') text += e.delta
      const { stopReason } = await stream.result()
      return { stopReason, text, ids: w.sent.slice(from).map(s => s.id) }
    }
    const held = () => circuit.orderCandidates(w.profiles).ordered[0]!.id !== 'primary'
    return { ...w, turn, failures, held }
  }

  for (const [name, rejection] of [
    ['429', LIMITED],
    ['529', OVERLOADED],
  ] as const) {
    test(`an unpinned primary's ${name} is retried once and starts no hold`, async () => {
      const p = pool([rejection])
      await p.runtime.run(async () => {
        const { stopReason, ids } = await p.turn()
        assert.equal(stopReason, 'stop')
        assert.deepEqual(ids, ['primary', 'primary'])
        assertJittered(p.sent, 0)
        assert.deepEqual(p.failures, [])
        assert.equal(p.held(), false)
        assert.deepEqual((await p.turn()).ids, ['primary'])
      })
    })

    test(`a pinned primary's ${name} is retried once and starts no hold`, async () => {
      const p = pool(['ok', rejection])
      await p.runtime.run(async () => {
        assert.deepEqual((await p.turn()).ids, ['primary'])
        assert.deepEqual((await p.turn()).ids, ['primary', 'primary'])
        assertJittered(p.sent, 1)
        assert.deepEqual(p.failures, [])
        assert.equal(p.held(), false)
      })
    })
  }

  test('a retry that fails too records one failure, starts the hold and fails over', async () => {
    const p = pool([LIMITED, LIMITED])
    await p.runtime.run(async () => {
      const { stopReason, ids } = await p.turn()
      assert.equal(stopReason, 'stop')
      assert.deepEqual(ids, ['primary', 'primary', 'fallback'])
      assert.deepEqual(p.failures, ['primary'])
      assert.equal(p.held(), true)
      assert.deepEqual((await p.turn()).ids, ['fallback'])
    })
  })

  for (const [name, reply] of [
    ['rate_limit_exceeded', ACCEPTED_THEN_LIMITED],
    ...RETRYABLE_FRAMES.map(([label, frame]) => [label, sse(CREATED, frame)] as const),
  ] as const) {
    test(`an accepted stream's ${name} frame is retried once and starts no hold`, async () => {
      const p = pool([reply])
      await p.runtime.run(async () => {
        const { stopReason, ids } = await p.turn()
        assert.equal(stopReason, 'stop')
        assert.deepEqual(ids, ['primary', 'primary'])
        assertJittered(p.sent, 0)
        assert.deepEqual(p.failures, [])
        assert.equal(p.held(), false)
      })
    })

    test(`an accepted stream's ${name} frame sent twice fails over with one failure`, async () => {
      const p = pool([reply, reply])
      await p.runtime.run(async () => {
        assert.deepEqual((await p.turn()).ids, ['primary', 'primary', 'fallback'])
        assert.deepEqual(p.failures, ['primary'])
      })
    })
  }

  for (const [name, frame] of REFUSED_FRAMES)
    test(`an accepted stream's ${name} frame is never re-sent to the primary`, async () => {
      const p = pool([sse(CREATED, frame)])
      await p.runtime.run(async () => {
        await p.turn().catch(() => undefined)
        assert.equal(p.sent.filter(s => s.id === 'primary').length, 1)
      })
    })

  test('an accepted stream cut without an error frame fails over without a retry', async () => {
    const p = pool([ACCEPTED_THEN_CUT])
    await p.runtime.run(async () => {
      assert.deepEqual((await p.turn()).ids, ['primary', 'fallback'])
      assert.deepEqual(p.failures, ['primary'])
      assert.equal(p.held(), true)
    })
  })

  test('a rejection after output is neither retried nor failed over', async () => {
    const p = pool([OUTPUT_THEN_LIMITED])
    await p.runtime.run(async () => {
      const { stopReason, text, ids } = await p.turn()
      assert.equal(stopReason, 'error')
      assert.equal(text, 'partial')
      assert.deepEqual(ids, ['primary'])
    })
  })

  test('an abort during the wait ends the call without the second attempt', async () => {
    const controller = new AbortController()
    const p = pool([LIMITED], controller.signal)
    await p.runtime.run(async () => {
      p.runtime.schedule(
        jitter.minMs / 2,
        () => controller.abort(new Error('run cancelled')),
        'ref',
      )
      await assert.rejects(p.turn(), /run cancelled/)
      assert.equal(p.runtime.monotonicNow() - p.sent[0]!.atMs, jitter.minMs / 2)
      assert.deepEqual(
        p.sent.map(s => s.id),
        ['primary'],
      )
    })
  })

  for (const [name, reply] of [
    ['401', reject(401, 'invalid_api_key')],
    ['503', reject(503, 'server_error')],
    ['a 429 quota body', reject(429, 'insufficient_quota')],
    [
      'a Retry-After above the ceiling',
      reject(429, 'rate_limit_exceeded', String(maxWarmRetryAfterMs / 1_000 + 1)),
    ],
  ] as const)
    test(`${name} fails over at once`, async () => {
      const p = pool([reply])
      await p.runtime.run(async () => {
        assert.deepEqual((await p.turn()).ids, ['primary', 'fallback'])
        assert.equal(p.sent[0]!.atMs, p.sent[1]!.atMs, 'no wait')
        assert.deepEqual(p.failures, ['primary'])
      })
    })

  test('a 400 is neither retried nor failed over', async () => {
    const p = pool([reject(400, 'bad_request')])
    await p.runtime.run(async () => {
      await p.turn().catch(() => undefined)
      assert.deepEqual(
        p.sent.map(s => s.id),
        ['primary'],
      )
    })
  })
})

describe('v9 turn driver', () => {
  async function driven(t: TestContext, script: Reply[]) {
    const dir = storeScratchDir('kovo-peak-load-')
    const storage = openPrimedStore(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(storage)
    t.after(() => disposeRunScope(runId))
    const w = wire(script)
    const { runtime } = w
    const controller = new AbortController()
    const { signal } = controller
    const driver = createV9TurnDriver({
      ...{ runtime, storage, signal, providerSeams: w.seams },
      ...{ run: storage.run(runId), pool: w.profiles, secrets: [] },
      metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
      horizon: createStallCreditedRunTimeHorizon({
        ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
        ...{ signal, runtime },
      }),
      ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
    })
    const turn = async (branchId: string, n = 1) => {
      const from = w.sent.length
      const request: Option7TurnRequest = {
        asset: {
          ...{ assetId: 'asset', title: 'asset', score: 1 },
          ...{ routes: [], invariants: [], signals: [] },
        } as never,
        ...{ branchId, turn: n, toolNames: ['bash'] },
        messages: [
          { role: 'system', content: 'Verify the operation.' },
          { role: 'user', content: 'Dossier.' },
        ],
      }
      const result = await driver(request)
      const ids = w.sent.slice(from).map(s => s.id)
      return { result, ids, counters: readTurnLlmCounters(result) }
    }
    const events = (kind: string) => storage.eventsAfter(runId, 0).filter(e => e.kind === kind)
    const failures = () =>
      runProviderCircuit(runId).getSnapshot().providers.primary?.windowErrors ?? 0
    return { ...w, controller, turn, events, failures }
  }

  for (const [name, rejection] of [
    ['429', LIMITED],
    ['529', OVERLOADED],
  ] as const)
    test(`a primary's ${name} is retried once: no failover, and new sessions still start on it`, async t => {
      const d = await driven(t, [rejection])
      await d.runtime.run(async () => {
        const { ids, counters } = await d.turn('a')
        assert.deepEqual(ids, ['primary', 'primary'])
        assertJittered(d.sent, 0)
        assert.equal(counters?.['llm.retries'], 1)
        assert.equal(counters?.['llm.profile_failovers'], undefined)
        assert.equal(d.failures(), 0)
        assert.deepEqual((await d.turn('b')).ids, ['primary'])
      })
      assert.equal(d.events('v9.option7.provider_peak_load_retry').length, 1)
      assert.equal(d.events('v9.option7.provider_failover').length, 0)
    })

  test('a retry that fails too starts the failback hold and fails over', async t => {
    const d = await driven(t, [LIMITED, LIMITED])
    const { floorMs } = RUN_SHARED_COOLDOWN_POLICY.failback
    await d.runtime.run(async () => {
      assert.deepEqual((await d.turn('a')).ids, ['primary', 'primary', 'fallback'])
      assert.equal(d.failures(), 1, 'one episode, recorded once')
      const heldAtMs = d.sent[1]!.atMs
      assert.deepEqual((await d.turn('b')).ids, ['fallback'], 'the primary is held')
      const leftMs = floorMs - (d.runtime.monotonicNow() - heldAtMs)
      assert.ok(leftMs > 0, 'the hold outlasts the turns so far')
      await d.runtime.sleep(leftMs, new AbortController().signal)
      assert.deepEqual((await d.turn('c')).ids, ['primary'], 'the hold ended')
    })
    assert.equal(d.events('v9.option7.provider_failover').length, 1)
  })

  for (const [name, reply] of [
    ['rate_limit_exceeded', ACCEPTED_THEN_LIMITED],
    ...RETRYABLE_FRAMES.map(([label, frame]) => [label, sse(CREATED, frame)] as const),
  ] as const)
    test(`an accepted stream's ${name} frame is retried once and starts no hold`, async t => {
      const d = await driven(t, [reply])
      await d.runtime.run(async () => {
        assert.deepEqual((await d.turn('a')).ids, ['primary', 'primary'])
        assertJittered(d.sent, 0)
        assert.equal(d.failures(), 0)
        assert.deepEqual((await d.turn('b')).ids, ['primary'])
      })
      assert.equal(d.events('v9.option7.provider_peak_load_retry').length, 1)
      assert.equal(d.events('v9.option7.provider_failover').length, 0)
    })

  for (const [name, frame, code, type] of RETRYABLE_FRAMES)
    test(`${name} sent twice fails over and records the frame's code and type`, async t => {
      const d = await driven(t, [sse(CREATED, frame), sse(CREATED, frame)])
      await d.runtime.run(async () => {
        assert.deepEqual((await d.turn('a')).ids, ['primary', 'primary', 'fallback'])
        assert.equal(d.failures(), 1)
      })
      const failovers = d.events('v9.option7.provider_failover')
      assert.equal(failovers.length, 1)
      const data = failovers[0]!.detail as Record<string, unknown>
      assert.equal(data.providerErrorCode, code)
      assert.equal('providerErrorCode' in data, code !== undefined)
      assert.equal(data.providerErrorType, type)
    })

  for (const [name, frame] of REFUSED_FRAMES)
    test(`an accepted stream's ${name} frame is never re-sent to the primary`, async t => {
      const d = await driven(t, [sse(CREATED, frame)])
      await d.runtime.run(async () => {
        await d.turn('a')
        assert.equal(d.sent.filter(s => s.id === 'primary').length, 1)
      })
      assert.equal(d.events('v9.option7.provider_peak_load_retry').length, 0)
    })

  for (const [name, reply] of [
    ['a stream cut without an error frame', ACCEPTED_THEN_CUT],
    ['started output', OUTPUT_THEN_LIMITED],
    ['401', reject(401, 'invalid_api_key')],
    ['503', reject(503, 'server_error')],
    ['a long Retry-After', reject(429, 'rate_limit_exceeded', '30')],
  ] as const)
    test(`${name} fails over without a same-profile retry`, async t => {
      const d = await driven(t, [reply])
      await d.runtime.run(async () => {
        assert.deepEqual((await d.turn('a')).ids, ['primary', 'fallback'])
      })
      assert.equal(d.events('v9.option7.provider_peak_load_retry').length, 0)
    })

  test('an abort during the wait ends the turn without the second attempt', async t => {
    const d = await driven(t, [LIMITED])
    await d.runtime.run(async () => {
      d.runtime.schedule(
        jitter.minMs / 2,
        () => d.controller.abort(new Error('run cancelled')),
        'ref',
      )
      const { result, ids } = await d.turn('a')
      assert.deepEqual(result, err({ kind: 'stopped' }))
      assert.deepEqual(ids, ['primary'])
      assert.equal(d.runtime.monotonicNow() - d.sent[0]!.atMs, jitter.minMs / 2)
    })
  })
})

for (const [code, kind] of [
  [429, 'rate_limited'],
  [503, 'server'],
] as const)
  for (const [name, frame] of [
    ['error', errorFrame({ code })],
    ['response.failed', failedResponse(code)],
  ] as const)
    test(`a ${name} frame's numeric code ${code} is recorded as text and still types the failure`, () => {
      const failure = failureFromFrame(frame, { emitted: false })
      assert.equal(failure.providerErrorCode, String(code))
      assert.equal(failure.providerErrorStatus, code)
      assert.equal(failure.status, code)
      assert.equal(failure.kind, kind)
    })

test('the wait honors Retry-After, else spreads over the jitter window', () => {
  assert.equal(computePeakLoadRetryMs({ retryAfterMs: 3_000, random: () => 0.5 }), 3_000)
  assert.equal(computePeakLoadRetryMs({ random: () => 0 }), jitter.minMs)
  assert.equal(computePeakLoadRetryMs({ random: () => 1 }), jitter.maxMs)
})

test('only a rate limit and a 529 overload are peak load', () => {
  assert.equal(isPeakLoadRejection({ kind: 'rate_limited', status: 429 }), true)
  assert.equal(isPeakLoadRejection({ kind: 'server', status: 529 }), true)
  for (const status of [500, 502, 503, 504, 408, undefined])
    assert.equal(isPeakLoadRejection({ kind: 'server', status }), false)
  assert.equal(isPeakLoadRejection({ kind: 'quota', status: 402 }), false)
})
