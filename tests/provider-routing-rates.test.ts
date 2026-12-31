import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostRegion, ProviderRouting } from '../src/domain.ts'
import type { LlmCallRates, LlmPriceList } from '../src/server/core/ports/llm-spend.ts'
import {
  listedHosts,
  listedRatesAfterRefusal,
  noHostLeft,
  routeOf,
  type WireFetch,
} from '../src/server/runtime/llm/provider-routing.ts'
import { unlimitedSpend } from './helpers/unlimited-spend.ts'

/** An upstream as OpenRouter lists it, priced in USD per million tokens. */
const upstream = (
  tag: string | undefined,
  provider_name: string,
  input: number,
  output: number,
) => ({
  ...(tag === undefined ? {} : { tag }),
  provider_name,
  pricing: { prompt: String(input / 1e6), completion: String(output / 1e6) },
})

const LISTING = [
  upstream('fireworks/fp8', 'Fireworks', 0.3, 1.2),
  upstream('fireworks/ultrafast', 'Fireworks', 1.2, 4.8),
  upstream('deepinfra/fp8', 'DeepInfra', 0.1, 1.5),
  upstream('azure', 'Azure', 2, 8),
  upstream('azure/fp8', 'Azure', 3, 9),
]
const DEAREST = { inputPerMtok: 3, outputPerMtok: 9 }

const profile = (providerRouting?: ProviderRouting, region: HostRegion = 'any') => ({
  endpoint: 'https://openrouter.ai/api/v1',
  model: 'vendor/model',
  key: 'sk-test',
  ...(providerRouting ? { providerRouting } : {}),
  region,
})

/** The dearest rates of the hosts listed for `settings`, as the run keeps them; `null`: none listed. */
async function dearestListedRates(
  settings: ReturnType<typeof profile>,
  prices: LlmPriceList,
  fetch: WireFetch,
): Promise<LlmCallRates | null> {
  const found = await listedHosts(settings, prices, fetch)
  return found.kind === 'listed' ? found.hosts : null
}

const ratesOf = (listed: LlmCallRates | null | undefined) =>
  listed && { inputPerMtok: listed.inputPerMtok, outputPerMtok: listed.outputPerMtok }

function listing(endpoints: readonly unknown[]): { fetch: WireFetch; lookups: () => number } {
  let lookups = 0
  return {
    fetch: async () => {
      lookups += 1
      return Response.json({ data: { endpoints } })
    },
    lookups: () => lookups,
  }
}

const ratesFor = async (
  routing?: ProviderRouting,
  endpoints: readonly unknown[] = LISTING,
  region?: HostRegion,
) =>
  ratesOf(
    await dearestListedRates(
      profile(routing, region),
      unlimitedSpend().prices,
      listing(endpoints).fetch,
    ),
  )

describe('a call is priced over the upstreams its routing allows', () => {
  test('`only` leaves the dearer tier of an allowed provider out', async () => {
    assert.deepEqual(await ratesFor({ only: ['fireworks/fp8', 'deepinfra/fp8'] }), {
      inputPerMtok: 0.3,
      outputPerMtok: 1.5,
    })
  })

  test('`ignore` drops a whole provider and one exact tag', async () => {
    assert.deepEqual(await ratesFor({ ignore: ['azure', 'fireworks/ultrafast'] }), {
      inputPerMtok: 0.3,
      outputPerMtok: 1.5,
    })
  })

  test('`ignore` applies to what `only` kept, in any letter case', async () => {
    const routing = { only: ['Fireworks'], ignore: ['FIREWORKS/UltraFast'] }
    assert.deepEqual(await ratesFor(routing), { inputPerMtok: 0.3, outputPerMtok: 1.2 })
  })

  test('a slug covers the regions and tiers below it, never a longer name', async () => {
    const endpoints = [
      upstream('crusoe/fp8', 'Crusoe', 0.2, 0.9),
      upstream('crusoe/fp8/fast', 'Crusoe', 0.6, 2.4),
      upstream('crusoe/fp80', 'Crusoe', 5, 20),
      upstream('crusoe-two/fp8', 'Crusoe Two', 6, 30),
    ]
    const rates = await ratesFor({ only: ['crusoe/fp8'] }, endpoints)
    assert.deepEqual(rates, { inputPerMtok: 0.6, outputPerMtok: 2.4 })
    const bare = await ratesFor({ only: ['crusoe'] }, endpoints)
    assert.deepEqual(bare, { inputPerMtok: 5, outputPerMtok: 20 })
  })

  test('a bare entry also matches a display name that differs from the tag', async () => {
    const endpoints = [upstream('google-vertex/global', 'Google', 0.3, 1.2), ...LISTING]
    const rates = await ratesFor({ only: ['google'] }, endpoints)
    assert.deepEqual(rates, { inputPerMtok: 0.3, outputPerMtok: 1.2 })
  })
})

describe('a listing the routing cannot be read against is priced at its dearest', () => {
  const untagged = LISTING.map(({ provider_name, pricing }) => ({ provider_name, pricing }))
  const cases: ReadonlyArray<readonly [string, ProviderRouting | undefined, readonly unknown[]]> = [
    ['no routing', undefined, LISTING],
    ['routing without `only` or `ignore`', { sort: 'price' }, LISTING],
    ['`only` matches nothing', { only: ['unknown/fp8'] }, LISTING],
    ['`ignore` drops everything', { ignore: ['fireworks', 'deepinfra', 'azure'] }, LISTING],
    ['no endpoint has a tag', { only: ['fireworks/fp8'] }, untagged],
    ['a tag is not a string', { only: ['fireworks/fp8'] }, LISTING.map(e => ({ ...e, tag: 7 }))],
  ]
  for (const [name, routing, endpoints] of cases) {
    test(name, async () => assert.deepEqual(await ratesFor(routing, endpoints), DEAREST))
  }

  test('one endpoint without a tag still counts beside a match', async () => {
    const endpoints = [...LISTING, upstream(undefined, 'Other', 0.7, 0.8)]
    const rates = await ratesFor({ only: ['fireworks/fp8'] }, endpoints)
    assert.deepEqual(rates, { inputPerMtok: 0.7, outputPerMtok: 1.2 })
  })
})

describe('a region narrows the price to the hosts that may serve it', () => {
  const REGIONAL = [
    ...LISTING,
    upstream('fireworks/us', 'Fireworks', 0.33, 1.32),
    upstream('fireworks/us/spot', 'Fireworks', 0.4, 1.4),
    upstream('sail/fp4/us', 'Sail', 0.2, 2),
    upstream('sail/fp4/eu', 'Sail', 0.9, 0.9),
  ]

  test('the hosts of the region count, with the tiers below them and any host without a tag', async () => {
    const us = { inputPerMtok: 0.4, outputPerMtok: 2 }
    assert.deepEqual(await ratesFor(undefined, REGIONAL, 'us'), us)
    const untagged = [...REGIONAL, upstream(undefined, 'Other', 7, 1)]
    assert.deepEqual(await ratesFor(undefined, untagged, 'us'), { ...us, inputPerMtok: 7 })
    const own = await ratesFor({ only: ['sail'] }, REGIONAL, 'us')
    assert.deepEqual(own, { inputPerMtok: 0.2, outputPerMtok: 2 })
  })

  test('while the prices are unknown, a 404 is not put down to the hosts alone', () => {
    const unread = { kind: 'failed', why: 'HTTP 500', status: 500 } as const
    const failure = noHostLeft(routeOf(profile(), unread, DEAREST), 404)
    assert.match(
      failure?.message ?? '',
      /\(prompt storage\) and costs no more than its saved price\./,
    )
    const hosts = { ...DEAREST, regionHosts: null }
    const read = noHostLeft(routeOf(profile(), { kind: 'listed', hosts }, DEAREST), 404)
    assert.doesNotMatch(read?.message ?? '', /price/)
  })

  test('the regions of one model are kept apart, each looked up once', async () => {
    const { prices } = unlimitedSpend()
    const wire = listing(REGIONAL)
    const hostsIn = async (region: HostRegion) => {
      const found = await listedHosts(profile(undefined, region), prices, wire.fetch)
      return found.kind === 'listed' ? found.hosts.regionHosts : found.kind
    }
    for (const _twice of [1, 2]) {
      assert.deepEqual(await hostsIn('us'), ['fireworks/us', 'sail/fp4/us'])
      assert.deepEqual(await hostsIn('eu'), ['sail/fp4/eu'])
      assert.equal(await hostsIn('any'), null)
    }
    assert.equal(wire.lookups(), 3)
  })
})

describe('profiles of one model share rates only when they route alike', () => {
  test('different `only` lists do not collide, asked together or later', async () => {
    const { prices } = unlimitedSpend()
    const wire = listing(LISTING)
    const ask = async (routing?: ProviderRouting) =>
      ratesOf(await dearestListedRates(profile(routing), prices, wire.fetch))
    const cheap = { only: ['fireworks/fp8'] }
    const fast = { only: ['fireworks/ultrafast'] }
    const expected = [
      { inputPerMtok: 0.3, outputPerMtok: 1.2 },
      { inputPerMtok: 1.2, outputPerMtok: 4.8 },
      DEAREST,
    ]
    assert.deepEqual(await Promise.all([ask(cheap), ask(fast), ask()]), expected)
    assert.deepEqual([await ask(cheap), await ask(fast), await ask()], expected)
    assert.equal(wire.lookups(), 3)
    assert.deepEqual(
      ratesOf(prices.known.get('vendor/model')),
      DEAREST,
      'no routing: the bare model',
    )
    assert.equal(prices.asking.size, 0)
  })

  test('order and letter case of the entries do not matter', async () => {
    const { prices } = unlimitedSpend()
    const wire = listing(LISTING)
    for (const only of [
      ['fireworks/fp8', 'azure'],
      ['Azure', 'Fireworks/FP8'],
    ])
      await dearestListedRates(profile({ only }), prices, wire.fetch)
    assert.equal(wire.lookups(), 1)
  })

  test('after a refusal, the new rates are looked up for the same routing', async () => {
    const { prices } = unlimitedSpend()
    const routed = profile({ only: ['fireworks/fp8'] })
    const used = await dearestListedRates(routed, prices, listing(LISTING).fetch)
    await dearestListedRates(profile(), prices, listing(LISTING).fetch)
    const risen = listing([upstream('fireworks/fp8', 'Fireworks', 0.4, 1.6), ...LISTING.slice(1)])
    const now = await listedRatesAfterRefusal(routed, 404, used, prices, risen.fetch)
    assert.deepEqual(ratesOf(now), { inputPerMtok: 0.4, outputPerMtok: 1.6 })
    assert.equal(risen.lookups(), 1)
  })
})
