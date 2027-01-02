/**
 * DeepInfra, Fireworks, Together and Parasail as providers with a name: a key check, turns with tools, refusals, the US choice and the budget,
 * over the real way out (`EgressGateway`) to a stand-in on this machine. No key and no call here is real.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, beforeEach, describe, test, type TestContext } from 'node:test'
import type { Message } from '@earendil-works/pi-ai'
import './helpers/openrouter-stand-in-preload.mjs'
import {
  defaultModelAt,
  isFlashFamilyModelId,
  knownProviders,
  sameModelFamily,
  type HostRegion,
  type KnownProvider,
} from '../src/domain.ts'
import type { UsageEvent } from '../src/server/core/ports/llm-judge.ts'
import {
  CONSERVATIVE_FALLBACK_PRICING,
  resolveBillingPricing,
  resolveProfileContextWindow,
  resolveProfilePricing,
} from '../src/server/provider-runtime-policy.ts'
import { listModelProviders } from '../src/server/runtime/llm/model-providers.ts'
import {
  listModelProfiles,
  privateModelProfiles,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { maxCallCostUsd } from '../src/server/runtime/llm/provider-core-options.ts'
import {
  probeProviderKey,
  saveProviderCheckingKey,
} from '../src/server/runtime/llm/provider-key-check.ts'
import {
  provider,
  type ProviderFailureError,
  testProvider,
  type ProviderConfig,
} from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import {
  startNamedProviderStandIn,
  type StandInRefusal,
} from './helpers/named-provider-stand-in.ts'
import { withEnv } from './helpers/with-env.ts'
import { isErr } from '../src/server/core/fx/result.ts'

const KEY = 'fixture-key-that-works'
const refusal = (status: number, body: unknown, on: StandInRefusal['on'] = 'calls') => ({
  status,
  body,
  on,
})
const REFUSALS = {
  'fixture-key-refused': refusal(401, { error: { code: 'invalid_api_key' } }, 'both'),
  'fixture-key-no-money': refusal(402, {
    detail: { error: 'You need positive balance to do inference' },
  }),
  'fixture-key-suspended': refusal(412, { error: { code: 'PRECONDITION_FAILED' } }),
  'fixture-key-too-many': refusal(429, { error: { code: 'engine_overloaded' } }),
  'fixture-key-no-model': refusal(404, {
    error: { code: 'NOT_FOUND', message: 'Model not found, inaccessible, and/or not deployed' },
  }),
  'fixture-key-forbidden': refusal(403, { detail: { error: "no 'inference' scope" } }),
  'fixture-key-forbidden-everywhere': refusal(403, { error: { message: 'Forbidden' } }, 'both'),
  'fixture-key-no-list': refusal(403, { detail: 'This API key does not have access.' }, 'list'),
}
type RefusedKey = keyof typeof REFUSALS

const named = (id: string): KnownProvider => knownProviders.find(known => known.id === id)!
const deepInfra = named('deepinfra')
const fireworks = named('fireworks')
const together = named('together')
const parasail = named('parasail')

/** The profile the sheet makes of a name and a key. */
const profileAt = (
  known: KnownProvider,
  key: string = KEY,
  region: HostRegion = 'any',
): ProviderConfig => ({
  endpoint: known.endpoint,
  protocol: known.protocol,
  model: defaultModelAt(known),
  key,
  region,
  thinkingLevel: 'high',
})

const TOOLS = [
  {
    name: 'read_file',
    description: 'Read one file.',
    parameters: { type: 'object', properties: { status: { type: 'string' } } },
  },
]

let standIn: Awaited<ReturnType<typeof startNamedProviderStandIn>>
let env: Disposable
before(async () => {
  standIn = await startNamedProviderStandIn(REFUSALS)
  env = withEnv({ KOVO_OFFLINE: undefined, KOVO_TEST_NAMED_PROVIDERS_PORT: String(standIn.port) })
})
beforeEach(() => void standIn.calls.splice(0))
after(async () => {
  env[Symbol.dispose]()
  await standIn.close()
})

async function turn(settings: ProviderConfig, messages: Message[], usage: UsageEvent[] = []) {
  const { models, model } = provider(settings, 'test', {
    timeouts: { kind: 'policy' },
    maxTransportRetries: 0,
    sessionId: 'session-1',
    onUsage: event => void usage.push(event),
  })
  const stream = models.stream(model, {
    systemPrompt: 'You read files.',
    messages,
    tools: TOOLS as never,
  })
  const events: string[] = []
  for await (const { type } of stream) events.push(type)
  return { events, result: await stream.result() }
}

const failureOf = async (settings: ProviderConfig): Promise<ProviderFailureError> => {
  const tested = await testProvider(settings)
  assert.ok(isErr(tested), 'the provider refuses this key')
  assert.ok(tested.error.kind === 'provider_failed', tested.error.kind)
  return tested.error.failure
}
const asked: Message = { role: 'user', content: 'Read a.txt', timestamp: 0 }

function openStore(t: TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-known-providers-'))
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

test('every name of the default model is the same model, with its window', () => {
  const names = knownProviders.map(defaultModelAt)
  assert.deepEqual(
    knownProviders.map(({ id }) => id),
    ['openrouter', 'deepinfra', 'fireworks', 'together', 'parasail'],
  )
  for (const name of [...names, 'accounts/fireworks/routers/deepseek-v4p1-flash-1017-us']) {
    assert.ok(isFlashFamilyModelId(name), name)
    assert.ok(sameModelFamily(name, names[0]), name)
    assert.equal(resolveProfileContextWindow({ model: name }), 1_048_576)
  }
  assert.equal(isFlashFamilyModelId('accounts/fireworks/models/deepseek-v4p2-flash'), false)
})

describe('turns', () => {
  for (const known of [deepInfra, fireworks, together, parasail])
    test(`${known.name}: a stream with a tool call, then its result, in the body it documents`, async () => {
      const usage: UsageEvent[] = []
      const { events, result } = await turn(profileAt(known), [asked], usage)
      assert.ok(events.includes('toolcall_delta') && events.includes('thinking_delta'))
      const call = result.content.find(part => part.type === 'toolCall')
      assert.deepEqual(call?.arguments, { status: 'ready' })

      await turn(profileAt(known), [
        asked,
        result,
        {
          role: 'toolResult',
          toolCallId: call!.id,
          toolName: call!.name,
          content: [{ type: 'text', text: 'file text' }],
          isError: false,
          timestamp: 0,
        },
      ])
      const [first, second] = standIn.calls
      assert.equal(first!.host, new URL(known.endpoint).host)
      assert.equal(first!.route, `POST ${new URL(known.endpoint).pathname}/chat/completions`)
      const { messages, tools, prompt_cache_key, ...rest } = first!.body
      assert.deepEqual(rest, {
        model: defaultModelAt(known),
        stream: true,
        stream_options: { include_usage: true },
        max_tokens: 32_768,
        parallel_tool_calls: true,
        reasoning_effort: 'high',
        ...(known === together ? { reasoning: { enabled: true } } : {}),
      })
      assert.equal(typeof prompt_cache_key, 'string')
      assert.equal((tools as unknown[]).length, 1)
      assert.deepEqual(messages, [
        { role: 'system', content: 'You read files.' },
        { role: 'user', content: 'Read a.txt' },
      ])
      const replayed = second!.body.messages as Array<Record<string, unknown>>
      assert.deepEqual(
        replayed.map(({ role }) => role),
        ['system', 'user', 'assistant', 'tool'],
      )
      assert.equal(replayed[2]!.reasoning_content, 'I will call the tool.')

      const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } = resolveProfilePricing(
        profileAt(known),
      )
      const cost =
        (600 * inputCostPerMtok + 400 * cachedInputCostPerMtok + 100 * outputCostPerMtok) / 1e6
      assert.ok(Math.abs(usage.at(-1)!.costUsd! - cost) < 1e-12)
    })

  test('in the United States: the US address, and the US name for the model where there is one', async () => {
    await turn(profileAt(together, KEY, 'us'), [asked])
    await turn(profileAt(fireworks, KEY, 'us'), [asked])
    await turn({ ...profileAt(fireworks, KEY, 'us'), model: 'accounts/x/models/other' }, [asked])
    assert.deepEqual(
      standIn.calls.map(({ host, body }) => [host, body.model]),
      [
        ['us-api.together.ai', 'deepseek-ai/DeepSeek-V4.1-Flash-1017'],
        ['us.api.fireworks.ai', 'accounts/fireworks/routers/deepseek-v4p1-flash-1017-us'],
        ['us.api.fireworks.ai', 'accounts/x/models/other'],
      ],
    )
  })
})

describe('refusals in words', () => {
  const cases: ReadonlyArray<[KnownProvider, RefusedKey, HostRegion, string, RegExp]> = [
    [deepInfra, 'fixture-key-refused', 'any', 'auth', /rejected the API key/],
    [deepInfra, 'fixture-key-forbidden', 'any', 'auth', /"inference" scope/],
    [deepInfra, 'fixture-key-no-money', 'any', 'quota', /DeepInfra account has no money left/],
    [deepInfra, 'fixture-key-no-model', 'any', 'server', /no model with this ID that your account/],
    [deepInfra, 'fixture-key-too-many', 'any', 'rate_limited', /rate limit/],
    [fireworks, 'fixture-key-refused', 'any', 'auth', /rejected the API key/],
    [fireworks, 'fixture-key-no-money', 'any', 'quota', /Fireworks account has no credit left/],
    [fireworks, 'fixture-key-suspended', 'any', 'quota', /Fireworks account is suspended/],
    [fireworks, 'fixture-key-no-model', 'any', 'server', /no model with this ID that your account/],
    [
      fireworks,
      'fixture-key-no-model',
      'any',
      'server',
      /name may be wrong; .*nothing about the key/,
    ],
    [fireworks, 'fixture-key-too-many', 'any', 'rate_limited', /rate limit/],
    [fireworks, 'fixture-key-forbidden', 'any', 'auth', /rejected the API key/],
    // 403 at the US address is about the model there, never about the key.
    [fireworks, 'fixture-key-forbidden', 'us', 'no_allowed_host', /in the United States/],
    [together, 'fixture-key-refused', 'any', 'auth', /rejected the API key/],
    [together, 'fixture-key-no-money', 'any', 'quota', /first payment yet \(at least 15 dollars\)/],
    [
      together,
      'fixture-key-forbidden',
      'any',
      'server',
      /does not let your account use this model/,
    ],
    [together, 'fixture-key-no-model', 'any', 'server', /model's name may be wrong/],
    [together, 'fixture-key-no-model', 'us', 'no_allowed_host', /in the United States/],
    [together, 'fixture-key-no-money', 'us', 'quota', /Together account has no credit left/],
    [parasail, 'fixture-key-refused', 'any', 'auth', /rejected the API key/],
    [parasail, 'fixture-key-no-money', 'any', 'quota', /charges 25 dollars at once\. When 5/],
    // No payment method and a "Read-only" key are the same 403 there.
    [parasail, 'fixture-key-forbidden', 'any', 'quota', /no payment method yet, or .*"Read-only"/],
    [parasail, 'fixture-key-no-model', 'any', 'server', /no model with this ID that the org/],
    [parasail, 'fixture-key-too-many', 'any', 'rate_limited', /rate limit/],
  ]
  test('each answer is the failure it stands for, and says so', async () => {
    for (const [known, key, region, kind, says] of cases) {
      const failure = await failureOf(profileAt(known, key, region))
      assert.equal(failure.kind, kind, `${known.name} ${key} ${region}`)
      assert.match(failure.message, says)
    }
  })
})

describe('key check', () => {
  const check = (known: KnownProvider, key: string) =>
    probeProviderKey({ endpoint: known.endpoint, protocol: known.protocol, key })

  test('asks for the model list, then makes one small call; a refused key gets no call', async () => {
    for (const known of [deepInfra, fireworks, together, parasail]) {
      assert.deepEqual(await check(known, KEY), { kind: 'ok' })
      const { pathname } = new URL(known.endpoint)
      const routes = standIn.calls.splice(0).map(({ route }) => route)
      assert.deepEqual(routes, [`GET ${pathname}/models`, `POST ${pathname}/chat/completions`])
      assert.equal((await check(known, 'fixture-key-refused')).kind, 'rejected')
      assert.equal(standIn.calls.splice(0).length, 1)
    }
  })

  test('a key that may not read the model list is judged by the small call', async () => {
    assert.deepEqual(await check(parasail, 'fixture-key-no-list'), { kind: 'ok' })
    const forbidden = await check(parasail, 'fixture-key-forbidden-everywhere')
    assert.ok(forbidden.kind === 'no_credit' && /no payment method/.test(forbidden.error))
  })

  test('the small call tells an empty account, and says nothing of the key when the provider is busy', async () => {
    assert.deepEqual(await check(fireworks, 'fixture-key-suspended'), {
      kind: 'no_credit',
      error:
        'The Fireworks account is suspended: it has no credit left, reached its spending limit, or a payment failed.',
    })
    assert.equal((await check(deepInfra, 'fixture-key-no-money')).kind, 'no_credit')
    assert.equal((await check(deepInfra, 'fixture-key-too-many')).kind, 'unchecked')
    assert.equal((await check(together, 'fixture-key-no-money')).kind, 'no_credit')
    // Together's 403 is about the account, also on the model list; DeepInfra's is about the key.
    const everywhere = 'fixture-key-forbidden-everywhere'
    assert.equal((await check(together, everywhere)).kind, 'unchecked')
    assert.equal((await check(deepInfra, everywhere)).kind, 'rejected')
    // An unknown model name comes before the key at Fireworks: the answer blames the name, not the key.
    const noModel = await check(fireworks, 'fixture-key-no-model')
    assert.ok(noModel.kind === 'unchecked' && /model's name may be wrong/.test(noModel.reason))
    // DeepInfra documents no 412, so it means nothing about money there.
    assert.equal((await check(deepInfra, 'fixture-key-suspended')).kind, 'unchecked')
  })
})

describe('prices and the budget', () => {
  const pricesOf = (place: Parameters<typeof resolveProfilePricing>[0]) => {
    const { source, ...rates } = resolveProfilePricing(place)
    return [source, ...Object.values(rates)]
  }

  test('the listed prices of the place count, and only for the model they belong to', () => {
    assert.deepEqual(pricesOf(profileAt(deepInfra)), ['known_provider', 0.098, 0.00294, 0.294])
    assert.deepEqual(pricesOf(profileAt(fireworks)), ['known_provider', 0.3, 0.006, 1.2])
    const us = ['known_provider', 0.45, 0.009, 1.8]
    assert.deepEqual(pricesOf(profileAt(fireworks, KEY, 'us')), us)
    const usName = 'accounts/fireworks/routers/deepseek-v4p1-flash-1017-us'
    assert.deepEqual(pricesOf({ ...profileAt(fireworks), model: usName }), us)
    const usAddress = {
      ...profileAt(fireworks),
      endpoint: 'https://us.api.fireworks.ai/inference/v1',
    }
    assert.deepEqual(pricesOf(usAddress), us)
    // Together has one name for the model in both places, so only the address tells the price.
    assert.deepEqual(pricesOf(profileAt(together)), ['known_provider', 0.3, 0.006, 1.2])
    assert.deepEqual(pricesOf(profileAt(parasail)), ['known_provider', 0.3, 0.006, 1.2])
    const togetherUs = ['known_provider', 0.375, 0.0075, 1.5]
    assert.deepEqual(pricesOf(profileAt(together, KEY, 'us')), togetherUs)
    const togetherUsAddress = { ...profileAt(together), endpoint: 'https://us-api.together.ai/v1' }
    assert.deepEqual(pricesOf(togetherUsAddress), togetherUs)
    const other = pricesOf({ ...profileAt(fireworks), model: 'accounts/fireworks/models/other' })
    assert.deepEqual(other, [
      'conservative_fallback',
      ...Object.values(CONSERVATIVE_FALLBACK_PRICING),
    ])
  })

  test('a call is set aside at the full price of its place, also when the profile says $0', () => {
    const free = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    const us = { ...profileAt(fireworks, KEY, 'us'), ...free }
    assert.equal(resolveBillingPricing(us).outputCostPerMtok, 1.8)
    // Never as cached, and with the 1.25 of a cache write: more than either provider charges.
    const most = maxCallCostUsd(profileAt(fireworks), 1e6, 1e6, null)
    assert.ok(most >= 0.3 + 1.2 && most <= 0.3 * 1.25 + 1.2 + 1e-9)
  })

  test('saved with a name and a key only: priced by the table, again when the region changes', async t => {
    const storage = openStore(t)
    const { endpoint, protocol } = fireworks
    const model = defaultModelAt(fireworks)
    const { providerId } = await saveProviderCheckingKey(
      { name: 'Fireworks', endpoint, protocol, key: KEY },
      storage,
    )
    assert.equal(listModelProviders(storage)[0]!.keyHealth.state, 'ok')
    const { id } = await saveModelProfile({ providerId, name: 'FW', model }, storage)
    const stored = () => {
      const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok, region, contextWindow } =
        listModelProfiles(storage)[0]!
      return [region, inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok, contextWindow]
    }
    assert.deepEqual(stored(), ['any', 0.3, 0.006, 1.2, 1_048_576])

    standIn.calls.splice(0)
    await saveModelProfile({ id, providerId, name: 'FW', model, region: 'us' }, storage)
    assert.deepEqual(stored(), ['us', 0.45, 0.009, 1.8, 1_048_576])
    assert.equal(standIn.calls[0]!.host, 'us.api.fireworks.ai', 'tested where it will run')
    await turn(privateModelProfiles(storage)[0]!, [asked])
    assert.equal(standIn.calls.at(-1)!.host, 'us.api.fireworks.ai')

    // A price the user typed stays, whatever else is saved.
    const typed = { inputCostPerMtok: 0.2, cachedInputCostPerMtok: 0.004, outputCostPerMtok: 1 }
    await saveModelProfile({ id, providerId, name: 'FW', model, ...typed }, storage)
    await saveModelProfile({ id, providerId, name: 'FW 2', model }, storage)
    assert.deepEqual(stored(), ['us', 0.2, 0.004, 1, 1_048_576])
  })

  test('one saved key serves both regions of a provider, which is listed once', async t => {
    const storage = openStore(t)
    const { name, endpoint, protocol } = together
    const { providerId } = await saveProviderCheckingKey(
      { name, endpoint, protocol, key: KEY },
      storage,
    )
    const model = defaultModelAt(together)
    await saveModelProfile({ providerId, name: 'Anywhere', model }, storage)
    await saveModelProfile({ providerId, name: 'US', model, region: 'us' }, storage)
    standIn.calls.splice(0)
    for (const profile of privateModelProfiles(storage)) await turn(profile, [asked])
    assert.deepEqual(standIn.calls.map(({ host }) => host).sort(), [
      'api.together.ai',
      'us-api.together.ai',
    ])
    for (const { headers } of standIn.calls) assert.equal(headers.authorization, `Bearer ${KEY}`)
    const listed = listModelProviders(storage)
    assert.deepEqual(
      listed.map(row => [row.name, row.models.length]),
      [['Together', 2]],
    )
  })

  test('a region the provider does not offer is refused; a model that moves there loses it', async t => {
    const storage = openStore(t)
    const at = (known: KnownProvider) => ({
      name: 'M',
      endpoint: known.endpoint,
      protocol: known.protocol,
      model: defaultModelAt(known),
      key: KEY,
    })
    await assert.rejects(
      saveModelProfile({ ...at(fireworks), region: 'eu' }, storage),
      /Fireworks offers no choice of the region 'eu'/,
    )
    await assert.rejects(saveModelProfile({ ...at(deepInfra), region: 'us' }, storage), /DeepInfra/)
    await assert.rejects(saveModelProfile({ ...at(parasail), region: 'us' }, storage), /Parasail/)
    const { id } = await saveModelProfile({ ...at(fireworks), region: 'us' }, storage)
    await saveModelProfile({ id, ...at(deepInfra) }, storage)
    const [moved] = listModelProfiles(storage)
    assert.deepEqual([moved!.region, moved!.outputCostPerMtok], ['any', 0.294])
  })
})
