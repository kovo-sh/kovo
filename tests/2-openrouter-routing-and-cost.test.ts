/**
 * Optional OpenRouter provider routing (`providerRouting`) and upstream provider / actual cost telemetry, driven through
 * the real store, `saveModelProfile` and `providerPool` over the fetch seam (no network).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, test, type TestContext } from 'node:test'
import { prepareIsolatedDataDir } from '../scripts/benchmark-realistic-data-dir.ts'
import { MIRRORED_ROW_FIELDS, readLocalProfiles } from '../scripts/lib/pool-sync-creds.mts'
import {
  modelSaveInput,
  providerProtocols,
  type ProviderProtocol,
  type ProviderRouting,
} from '../src/domain.ts'
import type { UsageEvent } from '../src/server/core/ports/llm-judge.ts'
import { resolveInMemoryEnvModelProfile } from '../src/server/runtime/llm/env-model-bootstrap.ts'
import { readOpenRouterHostChoices } from '../src/server/runtime/llm/openrouter-host-choices.ts'
import {
  inspectModelProfileLoad,
  listModelProfiles,
  privateModelProfiles,
  recordProfileFailure,
  saveModelProfile,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { listModelProviders } from '../src/server/runtime/llm/model-providers.ts'
import { SseUsageAccumulator } from '../src/server/runtime/llm/provider-stream.ts'
import {
  ProviderFailureError,
  providerPool,
  testProvider,
  type ProviderOptions,
} from '../src/server/runtime/llm/provider.ts'
import {
  disposeRunTokenTelemetry,
  type ProviderUsageTelemetryInput,
} from '../src/server/runtime/llm/token-telemetry.ts'
import { Store } from '../src/server/store.ts'
import { measuredRunTelemetry } from './helpers/run-telemetry.ts'
import { isErr } from '../src/server/core/fx/result.ts'

const OPENROUTER = 'https://openrouter.ai/api/v1'
const KEY = 'sk-or-fixture-key-000001'
const ROUTING: ProviderRouting = {
  order: ['deepinfra/turbo', 'fireworks'],
  ignore: ['together'],
  allow_fallbacks: false,
  sort: 'price',
}

/** What a profile that allows no prompt storage adds to `provider`. */
const NO_STORAGE = { zdr: true, data_collection: 'deny' }

const runIds: string[] = []
afterEach(() => {
  for (const id of runIds.splice(0)) disposeRunTokenTelemetry(id)
})

function profile(extra: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    id: 'prof-or',
    name: 'Router',
    endpoint: OPENROUTER,
    model: 'vendor/model-x',
    protocol: 'responses',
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
    ...extra,
  }
}

const sse = (frames: readonly unknown[]): Response =>
  new Response(frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join('') + 'data: [DONE]\n\n', {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  })

function responsesTurn(response: Record<string, unknown>): Response {
  const item = {
    type: 'message',
    id: 'msg_1',
    role: 'assistant',
    status: 'completed',
    content: [{ type: 'output_text', text: 'ok', annotations: [] }],
  }
  return sse([
    { type: 'response.created', response: { id: 'resp_1', status: 'in_progress' } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { ...item, content: [], status: 'in_progress' },
    },
    { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'ok' },
    { type: 'response.output_item.done', output_index: 0, item },
    {
      type: 'response.completed',
      response: { id: 'resp_1', status: 'completed', output: [item], ...response },
    },
  ])
}

const USAGE = { input_tokens: 1_000, output_tokens: 50, cost: 0.0123 }

function chatTurn(): Response {
  const chunk = { id: 'c', object: 'chat.completion.chunk', provider: 'Fireworks' }
  return sse([
    {
      ...chunk,
      choices: [{ index: 0, delta: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }],
    },
    { ...chunk, choices: [], usage: { prompt_tokens: 100, completion_tokens: 5, cost: 0.002 } },
  ])
}

const TURN: ProviderOptions = {
  timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 8_000 },
  maxTransportRetries: 0,
}

async function runTurn(
  runId: string,
  settings: ResolvedModelProfile,
  replies: ReadonlyArray<() => Response>,
  secret?: string,
  /** The tags of the hosts OpenRouter lists for the model, or the status it answers instead. */
  listed: readonly string[] | number = 404,
) {
  runIds.push(runId)
  const bodies: string[] = []
  const usage: UsageEvent[] = []
  const telemetry: ProviderUsageTelemetryInput[] = []
  const { models, model } = providerPool(
    [settings],
    'worker-investigation',
    {
      runId,
      ...TURN,
      onUsage: u => usage.push(u),
      onTelemetry: e => telemetry.push(e),
      ...(secret ? { secrets: [{ value: secret, placeholder: '[persona]' }] } : {}),
    },
    {
      fetch: async (_url, init) => {
        if (init?.method === 'GET' && String(_url).endsWith('/endpoints') && listed !== 404) {
          if (typeof listed === 'number') return new Response(null, { status: listed })
          return Response.json({ data: { endpoints: listed.map(tag => ({ tag })) } })
        }
        // The upstream lookup of a finished generation (`p76-3`): no record here, so only model requests are scripted.
        if (init?.method === 'GET') return new Response(null, { status: 404 })
        const reply = replies[bodies.length]
        bodies.push(String(init?.body))
        assert.ok(reply, 'unexpected extra request')
        return reply()
      },
    },
  )
  const stream = models.stream(model, {
    systemPrompt: 'loopback',
    messages: [{ role: 'user', content: `hi ${secret ?? ''}`, timestamp: 1 }],
    tools: [],
  })
  for await (const _event of stream) {
    /* drain */
  }
  await stream.result()
  const requests = bodies.map(body => JSON.parse(body) as Record<string, unknown>)
  return { bodies, requests, usage, telemetry }
}

describe('provider routing on the wire', () => {
  const ok = () => responsesTurn({ usage: USAGE })

  test('an OpenRouter request carries the configured routing as `provider`, and only that is added', async () => {
    const plain = await runTurn('run-routing-plain', profile(), [ok])
    const routed = await runTurn('run-routing-on', profile({ providerRouting: ROUTING }), [ok])
    const { provider, ...rest } = routed.requests[0]!
    assert.deepEqual(provider, { ...ROUTING, ...NO_STORAGE })
    const { prompt_cache_key: _a, ...restStable } = rest
    const { prompt_cache_key: _b, provider: _p, ...plainStable } = plain.requests[0]!
    assert.deepEqual(restStable, plainStable)
  })

  test('unset, null and empty routing add nothing to `provider`, and with storage allowed there is none', async () => {
    for (const providerRouting of [undefined, null, {}]) {
      const settings = profile({ providerRouting })
      const { requests } = await runTurn('run-routing-off', settings, [ok])
      assert.deepEqual(requests[0]!.provider, NO_STORAGE)
      const allowed = profile({ providerRouting, retention: 'allowed' })
      const open = await runTurn('run-routing-open', allowed, [ok])
      assert.equal(Object.hasOwn(open.requests[0]!, 'provider'), false)
    }
  })

  test('any other origin never receives `provider`, look-alike hosts included', async () => {
    for (const endpoint of [
      'https://llm.example/v1',
      'https://openrouter.ai.example/api/v1',
      'https://openrouter.ai:8443/api/v1',
    ]) {
      const settings = profile({ endpoint, providerRouting: ROUTING })
      const { requests } = await runTurn('run-routing-foreign', settings, [ok])
      assert.equal(Object.hasOwn(requests[0]!, 'provider'), false, endpoint)
    }
  })

  test('secret scrubbing still runs on a routed request', async () => {
    const secret = 'Zx9-persona-Secret-77q1'
    const settings = profile({ providerRouting: ROUTING })
    const { bodies, requests } = await runTurn('run-routing-scrub', settings, [ok], secret)
    assert.equal(bodies[0]!.includes(secret), false)
    assert.deepEqual(requests[0]!.provider, { ...ROUTING, ...NO_STORAGE })
  })

  test('the re-send after a refused reasoning knob keeps the routing', async () => {
    const refusal = () =>
      new Response(
        JSON.stringify({
          error: { param: 'reasoning', message: "Unsupported parameter: 'reasoning'" },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      )
    const settings = profile({
      model: 'vendor/refuses-reasoning',
      thinkingLevel: 'high',
      providerRouting: ROUTING,
    })
    const { requests } = await runTurn('run-routing-resend', settings, [refusal, ok])
    assert.equal(requests.length, 2)
    assert.equal(Object.hasOwn(requests[1]!, 'reasoning'), false)
    for (const request of requests)
      assert.deepEqual(request.provider, { ...ROUTING, ...NO_STORAGE })
  })
})

describe('prompt storage and region on the wire', () => {
  const ok = () => responsesTurn({ usage: USAGE })
  const HOSTS = [
    'fireworks',
    'fireworks/us',
    'fireworks/us/spot',
    'sail/fp4/us',
    'sail/fp4/eu',
    'us',
  ]
  const sentTo = async (settings: ResolvedModelProfile, listed?: readonly string[] | number) => {
    const { requests } = await runTurn('run-hosts', settings, [ok], undefined, listed)
    return requests[0]!.provider
  }
  const failureOf = async (
    settings: ResolvedModelProfile,
    replies: ReadonlyArray<() => Response>,
    listed?: readonly string[] | number,
  ): Promise<ProviderFailureError> => {
    let failure: unknown
    await runTurn('run-no-host', settings, replies, undefined, listed).catch(e => (failure = e))
    assert.ok(failure instanceof ProviderFailureError, String(failure))
    return failure
  }
  const nobody = () => Response.json({ error: { code: 404, message: 'x' } }, { status: 404 })

  test('a profile that allows storage differs from the default one by the two fields alone', async () => {
    const send = async (retention: 'none' | 'allowed') => {
      const { bodies } = await runTurn('run-same', profile({ retention }), [ok])
      return bodies[0]!
    }
    const added = `,"provider":${JSON.stringify(NO_STORAGE)}`
    const [none, allowed] = [await send('none'), await send('allowed')]
    assert.ok(none.includes(added))
    assert.equal(none.replace(added, ''), allowed)
  })

  test('a key from the environment and an in-region OpenRouter address store no prompts', async () => {
    const found = resolveInMemoryEnvModelProfile({ OPENROUTER_API_KEY: KEY }, [])
    assert.ok(found.kind === 'env_in_memory')
    assert.deepEqual(await sentTo(found.profile), NO_STORAGE)
    const inRegion = profile({ endpoint: 'https://eu.openrouter.ai/api/v1' })
    assert.deepEqual(await sentTo(inRegion), NO_STORAGE)
  })

  test('a region sends the hosts whose tag ends in it, and a list of the user still holds', async () => {
    const us = { only: ['fireworks/us', 'sail/fp4/us'], ...NO_STORAGE }
    assert.deepEqual(await sentTo(profile({ region: 'us' }), HOSTS), us)
    const eu = profile({ region: 'eu', retention: 'allowed' })
    assert.deepEqual(await sentTo(eu, HOSTS), { only: ['sail/fp4/eu'] })
    const own = profile({ region: 'us', providerRouting: { only: ['Sail'], sort: 'price' } })
    const both = { only: ['sail/fp4/us'], sort: 'price', ...NO_STORAGE }
    assert.deepEqual(await sentTo(own, HOSTS), both)
  })

  test('with nobody in the region nothing is sent, and the sentence says so', async () => {
    const elsewhere = profile({ region: 'eu', providerRouting: { only: ['fireworks'] } })
    for (const [settings, listed] of [
      [profile({ region: 'us' }), ['fireworks', 'sail/fp4/eu']],
      [profile({ region: 'us' }), []],
      [elsewhere, HOSTS],
    ] as const) {
      const failure = await failureOf(settings, [], listed)
      assert.deepEqual([failure.kind, failure.retryable], ['no_allowed_host', false])
      assert.match(failure.message, /Nothing was sent: no OpenRouter host .* is in the (US|EU) /)
      assert.match(failure.message, /Settings, Models/)
    }
  })

  test('while the list cannot be read, a call that must stay in a region is not sent', async () => {
    const down = await failureOf(profile({ region: 'us' }), [], 500)
    assert.deepEqual([down.kind, down.retryable, down.hard], ['server', true, false])
    assert.match(
      down.message,
      /Nothing was sent: .* the US \(region\).* could not be read \(HTTP 500\)/,
    )
    const unknown = await failureOf(profile({ region: 'us' }), [], 404)
    assert.deepEqual([unknown.kind, unknown.retryable, unknown.hard], ['server', false, true])
  })

  test('when OpenRouter has no host left, the failure names the settings and nothing is tried again', async () => {
    // One scripted reply: a second request would fail the turn as an unexpected one.
    const plain = await failureOf(profile(), [nobody])
    assert.deepEqual([plain.kind, plain.retryable, plain.status], ['no_allowed_host', false, 404])
    assert.equal(
      plain.message,
      'OpenRouter has no host for this model that stores no prompts (prompt storage). ' +
        'You can change that under Settings, Models.',
    )
    const all = profile({ region: 'us', providerRouting: { only: ['sail'] } })
    const { message } = await failureOf(all, [nobody], HOSTS)
    assert.match(
      message,
      /\(prompt storage\) and is in the US \(region\) and fits its provider routing\./,
    )
    assert.ok(message.length <= 180, 'the run and the model row show its first 180 characters')
    const open = await failureOf(profile({ retention: 'allowed' }), [nobody])
    assert.equal(open.message, 'The provider endpoint or model was not found.')
  })

  test('another provider gets none of the fields, and `store: false` in every Responses request', async () => {
    const bodyOf = async (protocol: ProviderProtocol, endpoint: string) => {
      const settings = profile({ protocol, endpoint, region: 'us', providerRouting: ROUTING })
      const refuse = () => new Response('{"error":{"message":"stop"}}', { status: 400 })
      const bodies: Record<string, unknown>[] = []
      const { models, model } = providerPool([settings], 'worker', TURN, {
        fetch: async (_url, init) => {
          bodies.push(JSON.parse(String(init?.body)))
          return refuse()
        },
      })
      for (const method of ['stream', 'streamSimple'] as const) {
        const messages = [{ role: 'user' as const, content: 'hi', timestamp: 1 }]
        const { stopReason } = await models[method](model, { messages }).result()
        assert.equal(stopReason, 'error')
      }
      assert.equal(bodies.length, 2)
      return bodies
    }
    for (const endpoint of ['https://api.openai.com/v1', 'https://llm.example/v1'])
      for (const protocol of providerProtocols)
        for (const body of await bodyOf(protocol, endpoint)) {
          assert.equal(Object.hasOwn(body, 'provider'), false)
          if (protocol === 'responses') assert.equal(body.store, false)
        }
  })

  test('the connection test sends the same fields and gives the same sentence', async () => {
    const bodies: Record<string, unknown>[] = []
    const seam: typeof fetch = async (_url, init) => {
      if (init?.method === 'GET')
        return Response.json({ data: { endpoints: HOSTS.map(tag => ({ tag })) } })
      bodies.push(JSON.parse(String(init?.body)))
      return nobody()
    }
    const test = (over: Partial<ResolvedModelProfile>) =>
      testProvider(profile(over), undefined, { fetch: seam })
    const sentenceOf = async (over: Partial<ResolvedModelProfile>) => {
      const tested = await test(over)
      assert.ok(isErr(tested) && tested.error.kind === 'provider_failed')
      return tested.error.failure.message
    }
    assert.match(await sentenceOf({ region: 'eu' }), /in the EU \(region\).*Settings, Models/)
    const elsewhere = await sentenceOf({ region: 'eu', providerRouting: { only: ['fireworks'] } })
    assert.match(elsewhere, /Nothing was sent: no OpenRouter host/)
    assert.deepEqual(
      bodies.map(body => body.provider),
      [{ only: ['sail/fp4/eu'], ...NO_STORAGE }],
    )
  })
})

describe('hosts left for a choice of prompt storage and region', () => {
  const at = (tag: string, provider_name: string, prompt: string, completion: string) => ({
    tag,
    provider_name,
    pricing: { prompt, completion },
  })
  const ENDPOINTS = [
    at('fireworks', 'Fireworks', '0.0000003', '0.0000012'),
    at('fireworks/us', 'Fireworks', '0.00000045', '0.0000018'),
    at('fireworks/us/spot', 'Fireworks', '0.0000002', '0.0000009'),
    at('sail/fp4/us', 'Sail', '0.00000009', '0.0000003'),
    at('keeper', 'Keeper', '0.00000001', '0.00000002'),
  ]
  const STORE_NONE = [
    ...ENDPOINTS.filter(({ tag }) => tag !== 'keeper').map(e => ({ ...e, model_id: 'v/m' })),
    { ...ENDPOINTS[4], model_id: 'v/other' },
  ]
  const choices = (routing: ProviderRouting | null, listed = 200, model = 'v/m') =>
    readOpenRouterHostChoices(model, routing, async url => {
      if (url.endsWith('/api/v1/endpoints/zdr')) return Response.json({ data: STORE_NONE })
      assert.equal(url, 'https://openrouter.ai/api/v1/models/v/m/endpoints')
      return Response.json({ data: { endpoints: ENDPOINTS } }, { status: listed })
    })

  test('counts each host once, over the endpoints a call may reach, with their prices', async () => {
    const found = await choices(null, 200, 'v/m:nitro')
    assert.ok(found.kind === 'listed')
    const { none, allowed } = found.left
    assert.deepEqual(none.any, { kind: 'some', hosts: 2, input: [0.09, 0.45], output: [0.3, 1.8] })
    assert.deepEqual(allowed.any, {
      kind: 'some',
      hosts: 3,
      input: [0.01, 0.45],
      output: [0.02, 1.8],
    })
    // A region sends `fireworks/us`, which matches `fireworks/us/spot` too.
    assert.deepEqual(none.us, { kind: 'some', hosts: 2, input: [0.09, 0.45], output: [0.3, 1.8] })
    assert.deepEqual([none.eu, allowed.eu], [{ kind: 'none' }, { kind: 'none' }])
  })

  test("the profile's own routing narrows them, down to nobody", async () => {
    const found = await choices({ only: ['keeper'] })
    assert.ok(found.kind === 'listed')
    assert.deepEqual(found.left.none.any, { kind: 'none' })
    assert.ok(found.left.allowed.any.kind === 'some')
    assert.deepEqual(found.left.allowed.us, { kind: 'none' })
  })

  test('an unknown model and an unreadable list are told apart from nobody', async () => {
    assert.deepEqual(await choices(null, 404), { kind: 'unknown_model' })
    assert.deepEqual(await choices(null, 500), { kind: 'unreadable', why: 'HTTP 500' })
  })
})

describe('upstream provider and actual cost', () => {
  test('a Responses turn records `usage.cost` and the upstream provider everywhere', async () => {
    const runId = 'run-upstream-responses'
    const { usage, telemetry } = await runTurn(runId, profile(), [
      () => responsesTurn({ provider: 'DeepInfra', usage: USAGE }),
    ])
    assert.equal(usage.length, 1)
    for (const event of [usage[0]!, telemetry.find(e => e.outcome === 'ok')!]) {
      assert.equal(event.costUsd, 0.0123)
      assert.equal(event.costSource, 'provider_reported')
      assert.equal(event.upstreamProvider, 'DeepInfra')
    }
    assert.deepEqual(measuredRunTelemetry(runId).providerBreakdown['Router']!.upstreamProviders, {
      DeepInfra: { calls: 1, costUsd: 0.0123, reportedCostUsd: 0.0123 },
    })
  })

  test('a Chat Completions turn reads the top-level `provider` of its chunks', async () => {
    const { usage } = await runTurn(
      'run-upstream-chat',
      profile({ protocol: 'chat-completions' }),
      [chatTurn],
    )
    assert.equal(usage[0]!.upstreamProvider, 'Fireworks')
    assert.equal(usage[0]!.costUsd, 0.002)
    assert.equal(usage[0]!.costSource, 'provider_reported')
  })

  test('token-rate cost is attributed to the upstream but never counted as reported', async () => {
    const runId = 'run-upstream-rates'
    await runTurn(runId, profile(), [
      () =>
        responsesTurn({ provider: 'Together', usage: { input_tokens: 1_000, output_tokens: 0 } }),
    ])
    assert.deepEqual(measuredRunTelemetry(runId).providerBreakdown['Router']!.upstreamProviders, {
      Together: { calls: 1, costUsd: 0.001, reportedCostUsd: 0 },
    })
  })

  test('no upstream name leaves the field absent, and an echoed profile key is redacted', async () => {
    const runId = 'run-upstream-none'
    const { usage } = await runTurn(runId, profile(), [() => responsesTurn({ usage: USAGE })])
    assert.equal(Object.hasOwn(usage[0]!, 'upstreamProvider'), false)
    assert.deepEqual(measuredRunTelemetry(runId).providerBreakdown['Router']!.upstreamProviders, {})

    const echoed = await runTurn('run-upstream-echo', profile(), [
      () => responsesTurn({ provider: `X ${KEY}`, usage: USAGE }),
    ])
    assert.equal(JSON.stringify([echoed.usage, echoed.telemetry]).includes(KEY), false)
  })

  test('the accumulator reads a whole JSON response body, and ignores an echoed routing object', () => {
    const body = new SseUsageAccumulator()
    body.feedData({
      provider: 'DeepInfra',
      usage: { input_tokens: 5, output_tokens: 1, cost: 0.5 },
    })
    assert.equal(body.upstreamProviderSnapshot(), 'DeepInfra')
    assert.equal(body.reportedCostSnapshot(), 0.5)
    const echo = new SseUsageAccumulator()
    echo.feedData({ provider: { order: ['deepinfra'] } })
    assert.equal(echo.upstreamProviderSnapshot(), null)
  })
})

describe('provider routing in the store', () => {
  function tempDir(t: TestContext): string {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-routing-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const input = {
    name: 'Router',
    endpoint: OPENROUTER,
    model: 'vendor/model-x',
    protocol: 'responses' as const,
    key: KEY,
    contextWindow: 128_000,
    inputCostPerMtok: 1,
    cachedInputCostPerMtok: 0.1,
    outputCostPerMtok: 2,
  }
  const offline = { skipConnectionCheck: true }

  test('round-trips; an omitted field keeps it and `null` clears it', async t => {
    const storage = new Store(tempDir(t), { autoRecover: false })
    t.after(() => storage.close())
    const { id, provider } = await saveModelProfile(input, storage, offline)
    const stored = () => [
      listModelProfiles(storage)[0]!.providerRouting,
      privateModelProfiles(storage)[0]!.providerRouting,
    ]
    assert.deepEqual(stored(), [null, null], 'unset by default')

    const { endpoint: _e, protocol: _p, key: _k, ...fields } = input
    const update = { ...fields, id, providerId: provider.providerId }
    await saveModelProfile({ ...update, providerRouting: ROUTING }, storage, offline)
    assert.deepEqual(stored(), [ROUTING, ROUTING])
    await saveModelProfile({ ...update, priority: 7 }, storage, offline)
    assert.deepEqual(stored(), [ROUTING, ROUTING])
    await saveModelProfile({ ...update, providerRouting: null }, storage, offline)
    assert.deepEqual(stored(), [null, null])
  })

  test('a new profile stores no prompts and names no region; a save without them keeps what is stored', async t => {
    const storage = new Store(tempDir(t), { autoRecover: false })
    t.after(() => storage.close())
    const { id, provider } = await saveModelProfile(input, storage, offline)
    const stored = () => {
      const both = [listModelProfiles(storage)[0]!, privateModelProfiles(storage)[0]!]
      const [shown, used] = both.map(({ retention, region }) => ({ retention, region }))
      assert.deepEqual(shown, used)
      return used
    }
    assert.deepEqual(stored(), { retention: 'none', region: 'any' })
    const [fresh] = privateModelProfiles(storage)
    const { requests } = await runTurn('run-new-profile', fresh!, [
      () => responsesTurn({ usage: USAGE }),
    ])
    assert.deepEqual(requests[0]!.provider, NO_STORAGE)

    const { endpoint: _e, protocol: _p, key: _k, ...fields } = input
    const update = { ...fields, id, providerId: provider.providerId }
    await saveModelProfile({ ...update, retention: 'allowed', region: 'eu' }, storage, offline)
    assert.deepEqual(stored(), { retention: 'allowed', region: 'eu' })
    await saveModelProfile({ ...update, priority: 7 }, storage, offline)
    assert.deepEqual(stored(), { retention: 'allowed', region: 'eu' })
    await saveModelProfile({ ...update, retention: 'none' }, storage, offline)
    assert.deepEqual(stored(), { retention: 'none', region: 'eu' })
    for (const bad of [{ retention: 'some' }, { retention: true }, { region: 'ca' }])
      assert.equal(modelSaveInput.safeParse({ ...input, ...bad }).success, false)

    const why = 'OpenRouter has no host for this model.'
    recordProfileFailure(id, why, true, storage, { kind: 'no_allowed_host', status: 404 })
    assert.equal(listModelProfiles(storage)[0]!.lastError, why)
    assert.equal(listModelProviders(storage)[0]!.keyHealth.state, 'ok')
  })

  test('the save schema takes only OpenRouter fields', () => {
    const accepts = (providerRouting: unknown) =>
      modelSaveInput.safeParse({ ...input, providerRouting }).success
    assert.equal(accepts(ROUTING), true)
    assert.equal(accepts(null), true)
    for (const bad of [{ prefer: ['x'] }, { sort: 'cheapest' }, { only: [] }, { order: ['a b'] }])
      assert.equal(accepts(bad), false, JSON.stringify(bad))
  })

  test('a stored routing that does not parse skips the profile with the reason', async t => {
    const storage = new Store(tempDir(t), { autoRecover: false })
    t.after(() => storage.close())
    const { id } = await saveModelProfile(input, storage, offline)
    for (const bad of ['{', '{"sort":"cheapest"}']) {
      storage.modelProfileRows.update(id, { providerRouting: bad })
      const load = inspectModelProfileLoad(storage)
      assert.equal(load.profiles.length, 0)
      assert.match(load.errors[0]!, /'Router': its stored provider routing is/)
      assert.match(listModelProfiles(storage)[0]!.lastError!, /provider routing/)
    }
  })

  test('a database already at the current schema version gains the column and keeps its rows', async t => {
    const dir = tempDir(t)
    const before = new Store(dir, { autoRecover: false })
    const { id } = await saveModelProfile(input, before, offline)
    before.close()
    const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
    for (const column of ['provider_routing', 'retention', 'region'])
      db.exec(`ALTER TABLE model_profiles DROP COLUMN ${column}`)
    db.close()
    // Pool sync reads the file directly, so it also meets a store this code has not opened yet.
    const { row } = readLocalProfiles(dir, { home: dir }).profiles[0]!
    assert.equal(row.providerRouting, null)
    assert.deepEqual([row.retention, row.region], ['none', 'any'])

    const after = new Store(dir, { autoRecover: false })
    t.after(() => after.close())
    assert.deepEqual(after.migrationReport.applied, [])
    const [loaded] = privateModelProfiles(after)
    assert.equal(loaded!.id, id)
    assert.equal(loaded!.providerRouting, null)
    const { requests } = await runTurn('run-old-profile', loaded!, [
      () => responsesTurn({ usage: USAGE }),
    ])
    assert.deepEqual(requests[0]!.provider, NO_STORAGE)
  })

  test('benchmark data-dir copies and pool sync carry the routing, prompt storage and region', async t => {
    const root = tempDir(t)
    const source = join(root, 'source')
    const target = join(root, 'target')
    const storage = new Store(source, { autoRecover: false })
    const hosts = { retention: 'allowed', region: 'eu' } as const
    await saveModelProfile({ ...input, ...hosts, providerRouting: ROUTING }, storage, offline)
    storage.close()

    prepareIsolatedDataDir({ sourceDataDir: source, targetDir: target })
    const copy = new Store(target, { autoRecover: false })
    t.after(() => copy.close())
    const [copied] = listModelProfiles(copy)
    assert.deepEqual(copied!.providerRouting, ROUTING)
    assert.deepEqual([copied!.retention, copied!.region], ['allowed', 'eu'])

    const { row } = readLocalProfiles(source, { home: root }).profiles[0]!
    assert.deepEqual(JSON.parse(String(row.providerRouting)), ROUTING)
    assert.deepEqual([row.retention, row.region], ['allowed', 'eu'])
    for (const field of ['providerRouting', 'retention', 'region'])
      assert.equal(MIRRORED_ROW_FIELDS.includes(field), true)
  })
})
