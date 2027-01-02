/**
 * Reasoning telemetry persisted by the real path (v9 turn driver, seam LLM port, transcript writer, store): one run
 * event per reasoning adaptation, `reasoningTokens` on every durable turn row, and the upstream provider OpenRouter names
 * only in its generation record. The wire is a scripted fetch seam (no network).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import { after, describe, test, type TestContext } from 'node:test'
import { setImmediate as nextTick } from 'node:timers/promises'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { readTurnUsage } from '../src/server/core/usage/turn-usage.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import {
  createV9DurableTranscriptWriter,
  turnUsageMetadata,
} from '../src/server/engine/live-transcript-writer.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { resolveOpenRouterGenerationMeta } from '../src/server/runtime/llm/provider-routing.ts'
import { SseUsageAccumulator } from '../src/server/runtime/llm/provider-stream.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import {
  disposeRunTokenTelemetry,
  lookupRunTokenTelemetry,
  type ProviderUsageTelemetryInput,
} from '../src/server/runtime/llm/token-telemetry.ts'
import { readSessionDb } from '../src/server/session-query/session-db.ts'
import { measuredRunTelemetry } from './helpers/run-telemetry.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const env = withEnv({ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
after(() => env[Symbol.dispose]())
const warn = console.warn
console.warn = () => undefined // the transport's own log line per adaptation
after(() => void (console.warn = warn))

const ORIGIN = 'https://openrouter.ai'
const KEY = 'sk-or-fixture-key-000003'
const TOKENS = {
  input_tokens: 1_000,
  output_tokens: 50,
  output_tokens_details: { reasoning_tokens: 32 },
}

/** A profile on a fresh model, so no test inherits another's remembered refusals. */
function profile(extra: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    ...{ id: 'prof-r', name: 'Router', endpoint: `${ORIGIN}/api/v1`, key: KEY },
    ...{ model: `vendor/${randomUUID()}`, protocol: 'responses', priority: 100, enabled: true },
    ...{ contextWindow: 131_072, maxTokens: 4_096, thinkingLevel: 'high', roleAffinity: 'any' },
    ...{ inputCostPerMtok: 1, cachedInputCostPerMtok: 0.1, outputCostPerMtok: 2 },
    ...{
      retention: 'none',
      region: 'any',
      healthState: 'closed',
      cooldownUntil: null,
      lastError: null,
    },
    ...extra,
  }
}

function served(usage: Record<string, unknown>, response: Record<string, unknown> = {}): Response {
  const id = 'gen-123'
  const content = [{ type: 'output_text', text: 'ok', annotations: [] }]
  const item = { type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content }
  const frames = [
    { type: 'response.created', response: { id, status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
    { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'ok' },
    { type: 'response.output_item.done', output_index: 0, item },
    {
      type: 'response.completed',
      response: { id, status: 'completed', output: [item], usage, ...response },
    },
  ]
  return new Response(frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join(''), {
    headers: { 'content-type': 'text/event-stream' },
  })
}

const refused = (message: string): Response =>
  Response.json({ error: { message, param: 'reasoning.effort' } }, { status: 400 })

interface Lookup {
  readonly url: string
  readonly authorization: string | null
}

/** Model requests are answered by `reply` in turn; every generation lookup by `generation`. */
function wire(reply: (send: number) => Response, generation: () => Response | Promise<Response>) {
  const efforts: unknown[] = []
  const lookups: Lookup[] = []
  const fetchImpl: typeof fetch = async (input, init) => {
    if (init?.method === 'GET') {
      const authorization = new Headers(init.headers).get('authorization')
      lookups.push({ url: String(input), authorization })
      return generation()
    }
    const body = JSON.parse(String(init?.body)) as { reasoning?: { effort?: unknown } }
    efforts.push(body.reasoning?.effort)
    return reply(efforts.length)
  }
  return { efforts, lookups, seams: { fetch: fetchImpl } }
}

const notFound = (): Response => new Response(null, { status: 404 })

/** The production chain of one swarm turn over a real store: turn driver, then the seam LLM port. */
async function swarm(t: TestContext, pool: ResolvedModelProfile, w: ReturnType<typeof wire>) {
  const dir = storeScratchDir('kovo-reasoning-')
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const runtime = liveHostRuntime
  const { signal } = new AbortController()
  const turnDriver = createV9TurnDriver({
    ...{ runtime, storage, signal, providerSeams: w.seams },
    ...{ run: storage.run(runId), pool: [pool], secrets: [] },
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + 60_000, maxDurationMs: 60_000 },
      ...{ signal, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  })
  const counters: Record<string, number> = {}
  const llm = { model: pool.model, contextWindow: pool.contextWindow, turnDriver }
  const port = createSeamLlmPort(llm as Parameters<typeof createSeamLlmPort>[0], (name, delta) => {
    counters[name] = (counters[name] ?? 0) + delta
  })
  const ask = () => port.complete({ messages: [{ role: 'user', content: 'Verify it.' }] })
  const events = () =>
    storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind.startsWith('llm.reasoning_'))
      .map(e => ({ kind: e.kind, detail: e.detail }))
  return { dir, ask, events, counters }
}

describe('reasoning adaptations are durable run events', () => {
  test('a replaced effort records what was asked for and what was sent', async t => {
    const settings = profile()
    const w = wire(
      n =>
        n === 1
          ? refused("Unsupported value: 'high'. Supported values are: 'low' and 'medium'.")
          : served(TOKENS),
      notFound,
    )
    const s = await swarm(t, settings, w)
    await s.ask()
    await s.ask()
    assert.deepEqual(w.efforts, ['high', 'medium', 'medium'])
    const { model, protocol } = settings
    assert.deepEqual(s.events(), [
      {
        kind: 'llm.reasoning_effort_negotiated',
        detail: {
          ...{ provider: 'Router', profileId: 'prof-r', model, protocol },
          ...{ from: 'high', to: 'medium' },
        },
      },
    ])
  })

  test('stripped reasoning records `none` and why', async t => {
    const settings = profile()
    const w = wire(
      n => (n === 1 ? refused("Unsupported parameter: 'reasoning.effort'") : served(TOKENS)),
      notFound,
    )
    const s = await swarm(t, settings, w)
    await s.ask()
    assert.deepEqual(w.efforts, ['high', undefined])
    const { model, protocol } = settings
    assert.deepEqual(s.events(), [
      {
        kind: 'llm.reasoning_stripped',
        detail: {
          ...{ provider: 'Router', profileId: 'prof-r', model, protocol },
          ...{ from: 'high', to: 'none', reason: 'refused_without_alternatives' },
        },
      },
    ])
  })

  test('an accepted effort records nothing', async t => {
    const s = await swarm(
      t,
      profile(),
      wire(() => served(TOKENS), notFound),
    )
    await s.ask()
    assert.deepEqual(s.events(), [])
  })
})

describe('reasoning tokens per turn', () => {
  test('the provider count reaches the durable turn row; a turn without one stays null', async t => {
    const w = wire(
      n => served(n === 1 ? TOKENS : { input_tokens: 1_000, output_tokens: 50 }),
      notFound,
    )
    const s = await swarm(t, profile(), w)
    const responses = [await s.ask(), await s.ask()]
    assert.equal(responses[0]!.usage.reasoningTokens, 32)
    assert.equal(Object.hasOwn(responses[1]!.usage, 'reasoningTokens'), false)
    assert.equal(s.counters['llm.reasoning_tokens'], 32)

    const sessionId = parseSessionId('s-reasoning-1')
    assert.ok(sessionId)
    const writer = createV9DurableTranscriptWriter({ directory: s.dir, sessionId })
    for (const [turn, res] of responses.entries()) {
      const usage = readTurnUsage(turnUsageMetadata(res, 10))
      assert.ok(usage)
      const row = { assetId: 'a', branchId: 'b', turn, turnsExecuted: turn + 1, entries: [] }
      writer.recordTurn({ ...row, text: res.text, usage })
    }
    await writer.close()
    const session = readSessionDb(s.dir, sessionId)
    assert.ok(session.ok)
    const read = session.value
    assert.ok(read.kind === 'read')
    assert.deepEqual(
      read.turns.map(turn => turn.usage?.reasoningTokens),
      [32, null],
    )
  })

  test('older usage records still parse, and a malformed count drops the record', () => {
    const usage = {
      ...{ model: 'm', durationMs: 1, inputTokens: 2, cachedInputTokens: 0 },
      ...{ outputTokens: 1, costUsd: 0 },
    }
    assert.deepEqual(readTurnUsage({ usage }), usage)
    assert.deepEqual(readTurnUsage({ usage: { ...usage, reasoningTokens: 0 } }), usage)
    assert.equal(readTurnUsage({ usage: { ...usage, reasoningTokens: -1 } }), undefined)
  })
})

describe('upstream provider from the OpenRouter generation record', () => {
  const record = (data: unknown) => () => Response.json({ data })
  const STEPFUN = record({ provider_name: 'StepFun', total_cost: 0.0042 })

  async function poolTurn(
    t: TestContext,
    w: ReturnType<typeof wire>,
    settings: ResolvedModelProfile = profile(),
  ) {
    const runId = `run-generation-${randomUUID()}`
    t.after(() => disposeRunTokenTelemetry(runId))
    const telemetry: ProviderUsageTelemetryInput[] = []
    const { models, model } = providerPool(
      [settings],
      'worker-investigation',
      {
        ...{ runId, maxTransportRetries: 0, onTelemetry: e => telemetry.push(e) },
        timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 8_000 },
      },
      w.seams,
    )
    const stream = models.stream(model, {
      messages: [{ role: 'user', content: 'hi', timestamp: 1 }],
    })
    const { stopReason } = await stream.result()
    assert.equal(stopReason, 'stop')
    return { runId, telemetry }
  }

  /** Lets the detached lookup settle (its replies are in memory, so a few loop turns are enough). */
  const settle = async (): Promise<void> => {
    for (let i = 0; i < 20; i += 1) await nextTick()
  }
  const upstreams = (runId: string) =>
    measuredRunTelemetry(runId).providerBreakdown['Router']!.upstreamProviders

  test('a turn whose stream names no provider is attributed, at its actual cost', async t => {
    const w = wire(() => served(TOKENS), STEPFUN)
    const { runId, telemetry } = await poolTurn(t, w)
    await settle()
    assert.deepEqual(w.lookups, [
      { url: `${ORIGIN}/api/v1/generation?id=gen-123`, authorization: `Bearer ${KEY}` },
    ])
    assert.equal(telemetry.at(-1)!.upstreamProvider, 'StepFun')
    assert.deepEqual(upstreams(runId), {
      StepFun: { calls: 1, costUsd: 0.0042, reportedCostUsd: 0.0042 },
    })
    const run = measuredRunTelemetry(runId)
    assert.equal(run.providerCalls, 1, 'the late name is no second call')
    assert.equal(run.reasoningTokens, 32)
    assert.equal(run.totalCostUsd, 0.0011, 'run spend keeps what the attempt was billed at')
  })

  test('a cost the stream already reported is kept', async t => {
    const w = wire(() => served({ ...TOKENS, cost: 0.01 }), STEPFUN)
    const { runId } = await poolTurn(t, w)
    await settle()
    assert.deepEqual(upstreams(runId), {
      StepFun: { calls: 1, costUsd: 0.01, reportedCostUsd: 0.01 },
    })
  })

  test('no lookup when the stream names the provider, or off the OpenRouter origin', async t => {
    const named = wire(() => served(TOKENS, { provider: 'DeepInfra' }), STEPFUN)
    const first = await poolTurn(t, named)
    const foreign = wire(() => served(TOKENS), STEPFUN)
    await poolTurn(t, foreign, profile({ endpoint: 'https://llm.example/v1' }))
    await settle()
    assert.deepEqual([...named.lookups, ...foreign.lookups], [])
    assert.deepEqual(Object.keys(upstreams(first.runId)), ['DeepInfra'])
  })

  test('a failing or pending lookup never delays or fails the turn', async t => {
    const replies: readonly (() => Response | Promise<Response>)[] = [
      () => new Response('oops', { status: 500 }),
      () => new Response('not json'),
      () => Promise.reject(new DOMException('timed out', 'TimeoutError')),
      () => new Promise<Response>(() => undefined), // never answers: the turn is served regardless
    ]
    for (const generation of replies) {
      const w = wire(() => served(TOKENS), generation)
      const { runId } = await poolTurn(t, w)
      await settle()
      assert.equal(w.lookups.length, 1)
      assert.deepEqual(upstreams(runId), {})
    }
  })

  test('a record that arrives after the run was disposed does not bring its telemetry back', async t => {
    const late = Promise.withResolvers<Response>()
    const w = wire(
      () => served(TOKENS),
      () => late.promise,
    )
    const { runId } = await poolTurn(t, w)
    disposeRunTokenTelemetry(runId)
    late.resolve(STEPFUN())
    await settle()
    assert.equal(lookupRunTokenTelemetry(runId).kind, 'unavailable')
  })

  test('the resolver sends the key only to OpenRouter, for a named generation, under a deadline', async () => {
    const sent: RequestInit[] = []
    const fetchFn = async (_url: string, init: RequestInit): Promise<Response> => {
      sent.push(init)
      return record({ provider_name: `X ${KEY}`, total_cost: 'n/a' })()
    }
    for (const [origin, id] of [
      ['https://openrouter.ai.example', 'gen-1'],
      ['https://openrouter.ai:8443', 'gen-1'],
      [ORIGIN, ''],
      [ORIGIN, null],
    ] as const)
      assert.equal(await resolveOpenRouterGenerationMeta(origin, KEY, id, fetchFn), null)
    assert.equal(sent.length, 0)

    const meta = await resolveOpenRouterGenerationMeta(ORIGIN, KEY, 'gen-1', fetchFn)
    assert.ok(meta)
    assert.equal(meta.upstreamProvider.includes(KEY), false)
    assert.equal(meta.costUsd, undefined)
    assert.ok(sent[0]!.signal instanceof AbortSignal)
    assert.equal(sent[0]!.redirect, 'error')
  })

  test('the accumulator keeps the first response id, nested or top-level', () => {
    const responses = new SseUsageAccumulator()
    assert.equal(responses.responseIdSnapshot(), null)
    responses.feedData({ response: { id: 'gen-a' } })
    responses.feedData({ response: { id: 'gen-b' } })
    assert.equal(responses.responseIdSnapshot(), 'gen-a')
    const chat = new SseUsageAccumulator()
    chat.feedData({ id: 'gen-c', choices: [] })
    assert.equal(chat.responseIdSnapshot(), 'gen-c')
  })
})
