/**
 * A model profile that moves to another provider Kovo knows by name, under the same model ID and with blank prices, is
 * priced and billed at the new provider's list prices: the run budget must not count the old provider's lower ones.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { readAutoLimitFields } from '../src/components/settings/model-profile-form.ts'
import { defaultModelAt, knownProviders, listedPrice, type ModelPrice } from '../src/domain.ts'
import {
  CONSERVATIVE_FALLBACK_PRICING,
  resolveBillingPricing,
} from '../src/server/provider-runtime-policy.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerAccountIdText } from '../src/server/core/ids/provider-account-id.ts'
import { Store } from '../src/server/store.ts'

const deepInfra = knownProviders.find(known => known.id === 'deepinfra')!
const together = knownProviders.find(known => known.id === 'together')!
const model = defaultModelAt(deepInfra)
const deepInfraPrice = listedPrice({ endpoint: deepInfra.endpoint, model })!
const togetherPrice = listedPrice({ endpoint: together.endpoint, model })!
const offline = { skipConnectionCheck: true }

/** What the settings form sends for prices and window left blank: nothing. */
const blankLimits = readAutoLimitFields(new FormData())

function openStore(t: TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-provider-move-price-'))
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

/** One profile on each provider, saved with blank prices. */
async function saveOneOnEach(storage: Store) {
  const save = ({ name, endpoint, protocol, id }: typeof deepInfra) =>
    saveModelProfile(
      { name, model, endpoint, protocol, key: `fixture-key-${id}`, ...blankLimits },
      storage,
      offline,
    )
  await save(deepInfra)
  await save(together)
  const profiles = privateModelProfiles(storage)
  const idAt = (endpoint: string) => profiles.find(profile => profile.endpoint === endpoint)!.id
  const onDeepInfra = storage.modelProfileRows.find(idAt(deepInfra.endpoint))!
  const onTogether = storage.modelProfileRows.find(idAt(together.endpoint))!
  return { onDeepInfra, onTogether }
}

/** Where the profile runs, and the prices its run spend is counted at. */
function billed(storage: Store, id: string): { endpoint: string; price: ModelPrice } {
  const profile = privateModelProfiles(storage).find(candidate => candidate.id === id)!
  const { source: _source, ...price } = resolveBillingPricing(profile)
  return { endpoint: profile.endpoint, price }
}

test('the two providers list the same model ID at different prices', () => {
  assert.equal(defaultModelAt(together), model)
  assert.ok(togetherPrice.inputCostPerMtok > deepInfraPrice.inputCostPerMtok)
  assert.ok(togetherPrice.outputCostPerMtok > deepInfraPrice.outputCostPerMtok)
})

test('moved to another listed provider with blank prices: billed at the new list prices', async t => {
  const storage = openStore(t)
  const { onDeepInfra, onTogether } = await saveOneOnEach(storage)
  const { id, name } = onDeepInfra
  assert.deepEqual(billed(storage, id), { endpoint: deepInfra.endpoint, price: deepInfraPrice })
  assert.deepEqual(billed(storage, onTogether.id).price, togetherPrice)

  const providerId = providerAccountIdText(onTogether.providerId)
  await saveModelProfile({ id, providerId, name, model, ...blankLimits }, storage, offline)

  assert.deepEqual(billed(storage, id), { endpoint: together.endpoint, price: togetherPrice })
})

test('moved to an address with no listed price: billed at the conservative fallback', async t => {
  const storage = openStore(t)
  const { id, name } = (await saveOneOnEach(storage)).onDeepInfra
  const { protocol } = deepInfra
  const endpoint = 'https://api.example.test/v1'
  const moved = { id, name, model, endpoint, protocol, key: 'fixture-key-unlisted' }
  await saveModelProfile({ ...moved, ...blankLimits }, storage, offline)

  assert.deepEqual(billed(storage, id), { endpoint, price: CONSERVATIVE_FALLBACK_PRICING })
})

test('saved again on the same provider with blank prices: a typed price stays', async t => {
  const storage = openStore(t)
  const { onDeepInfra } = await saveOneOnEach(storage)
  const { id, name } = onDeepInfra
  const providerId = providerAccountIdText(onDeepInfra.providerId)
  const typed = { inputCostPerMtok: 0.2, cachedInputCostPerMtok: 0.004, outputCostPerMtok: 1 }
  await saveModelProfile({ id, providerId, name, model, ...typed }, storage, offline)

  await saveModelProfile({ id, providerId, name, model, ...blankLimits }, storage, offline)

  assert.deepEqual(billed(storage, id), { endpoint: deepInfra.endpoint, price: typed })
})
