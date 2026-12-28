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
import { modelSaveInput, type ProviderRouting } from '../src/domain.ts'
import type { UsageEvent } from '../src/server/core/ports/llm-judge.ts'
import {
  inspectModelProfileLoad,
  listModelProfiles,
  privateModelProfiles,
  saveModelProfile,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { SseUsageAccumulator } from '../src/server/runtime/llm/provider-stream.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import {
  disposeRunTokenTelemetry,
  type ProviderUsageTelemetryInput,
} from '../src/server/runtime/llm/token-telemetry.ts'
import { Store } from '../src/server/store.ts'
import { measuredRunTelemetry } from './helpers/run-telemetry.ts'

const OPENROUTER = 'https://openrouter.ai/api/v1'
const KEY = 'sk-or-fixture-key-000001'
const ROUTING: ProviderRouting = {
  order: ['deepinfra/turbo', 'fireworks'],
  ignore: ['together'],
  allow_fallbacks: false,
  sort: 'price',
}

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

async function runTurn(
  runId: string,
  settings: ResolvedModelProfile,
  replies: ReadonlyArray<() => Response>,
  secret?: string,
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
      timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 8_000 },
      maxTransportRetries: 0,
      onUsage: u => usage.push(u),
      onTelemetry: e => telemetry.push(e),
      ...(secret ? { secrets: [{ value: secret, placeholder: '[persona]' }] } : {}),
    },
    {
      fetch: async (_url, init) => {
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
    assert.deepEqual(provider, ROUTING)
    const { prompt_cache_key: _a, ...restStable } = rest
    const { prompt_cache_key: _b, ...plainStable } = plain.requests[0]!
    assert.deepEqual(restStable, plainStable)
  })

  test('unset, null and empty routing never emit `provider`', async () => {
    for (const settings of [
      profile(),
      profile({ providerRouting: null }),
      profile({ providerRouting: {} }),
    ]) {
      const { requests } = await runTurn('run-routing-off', settings, [ok])
      assert.equal(Object.hasOwn(requests[0]!, 'provider'), false)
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
    assert.deepEqual(requests[0]!.provider, ROUTING)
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
    for (const request of requests) assert.deepEqual(request.provider, ROUTING)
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
    db.exec('ALTER TABLE model_profiles DROP COLUMN provider_routing')
    db.close()
    // Pool sync reads the file directly, so it also meets a store this code has not opened yet.
    assert.equal(readLocalProfiles(dir, { home: dir }).profiles[0]!.row.providerRouting, null)

    const after = new Store(dir, { autoRecover: false })
    t.after(() => after.close())
    assert.deepEqual(after.migrationReport.applied, [])
    const [loaded] = privateModelProfiles(after)
    assert.equal(loaded!.id, id)
    assert.equal(loaded!.providerRouting, null)
  })

  test('benchmark data-dir copies and pool sync carry the routing', async t => {
    const root = tempDir(t)
    const source = join(root, 'source')
    const target = join(root, 'target')
    const storage = new Store(source, { autoRecover: false })
    await saveModelProfile({ ...input, providerRouting: ROUTING }, storage, offline)
    storage.close()

    prepareIsolatedDataDir({ sourceDataDir: source, targetDir: target })
    const copy = new Store(target, { autoRecover: false })
    t.after(() => copy.close())
    assert.deepEqual(listModelProfiles(copy)[0]!.providerRouting, ROUTING)

    const { row } = readLocalProfiles(source, { home: root }).profiles[0]!
    assert.deepEqual(JSON.parse(String(row.providerRouting)), ROUTING)
    assert.equal(MIRRORED_ROW_FIELDS.includes('providerRouting'), true)
  })
})
