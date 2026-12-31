// The model sheet's "Add a new provider…" choice sends the endpoint + protocol + key shape to `saveModel`
// (ModelProfileSheet.onSubmit: "a new one sends them (the server creates it)"). Picking it with a second account's
// key on an endpoint another provider already uses must create a new provider: the existing provider's models keep
// their own account's key.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const ENDPOINT = 'https://api.provider-a.example/v1'
const KEY_1 = 'sk-test-account-one-key-1111'
const KEY_2 = 'sk-test-account-two-key-2222'
const MODEL_FIELDS = {
  model: 'vendor/model-a',
  contextWindow: 128_000,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

async function seed(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sheet-new-provider-'))
  const store = new Store(join(root, 'store'), { autoRecover: false })
  t.after(() => {
    store.close()
    rmSync(root, { recursive: true, force: true })
  })
  const { providerId } = saveModelProvider(
    { name: 'Account one', endpoint: ENDPOINT, protocol: 'responses', key: KEY_1 },
    store,
  )
  const a = await saveModelProfile({ providerId, name: 'Model A', ...MODEL_FIELDS }, store, {
    skipConnectionCheck: true,
  })
  await saveModelProfile({ providerId, name: 'Model B', ...MODEL_FIELDS }, store, {
    skipConnectionCheck: true,
  })
  return { store, providerId, modelAId: a.id }
}

const keysByModel = (store: Store) =>
  Object.fromEntries(privateModelProfiles(store).map(p => [p.name, p.key]))

test('"Add a new provider…" with a second key on a used endpoint creates a provider for a new model', async t => {
  const { store, providerId } = await seed(t)
  // Exactly the `data` ModelProfileSheet.onSubmit builds when chosenProvider === NEW_PROVIDER.
  const saved = await saveModelProfile(
    { name: 'Model C', ...MODEL_FIELDS, endpoint: ENDPOINT, protocol: 'responses', key: KEY_2 },
    store,
    { skipConnectionCheck: true },
  )
  assert.equal(
    saved.provider.kind,
    'created',
    `expected a new provider, got ${JSON.stringify(saved.provider)}`,
  )
  assert.notEqual(saved.provider.providerId, providerId)
  assert.equal(store.modelProviderRows.list().length, 2)
  assert.deepEqual(keysByModel(store), { 'Model A': KEY_1, 'Model B': KEY_1, 'Model C': KEY_2 })
})

test('"Add a new provider…" while editing a model moves only that model to the second key', async t => {
  const { store, modelAId } = await seed(t)
  const saved = await saveModelProfile(
    {
      id: modelAId,
      name: 'Model A',
      ...MODEL_FIELDS,
      endpoint: ENDPOINT,
      protocol: 'responses',
      key: KEY_2,
    },
    store,
    { skipConnectionCheck: true },
  )
  assert.equal(
    saved.provider.kind,
    'created',
    `expected a new provider, got ${JSON.stringify(saved.provider)}`,
  )
  assert.deepEqual(keysByModel(store), { 'Model A': KEY_2, 'Model B': KEY_1 })
})

test('a second key on the same endpoint keeps the typed prices when the save leaves them blank', async t => {
  const { store, modelAId } = await seed(t)
  await saveModelProfile(
    {
      id: modelAId,
      name: 'Model A',
      model: MODEL_FIELDS.model,
      endpoint: `${ENDPOINT}/`,
      protocol: 'responses',
      key: KEY_2,
    },
    store,
    { skipConnectionCheck: true },
  )
  const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } =
    store.modelProfileRows.find(modelAId)!
  assert.deepEqual([inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok], [0, 0, 0])
})

test('clean twin: the same key on the same endpoint reuses the existing provider', async t => {
  const { store, providerId } = await seed(t)
  const saved = await saveModelProfile(
    { name: 'Model C', ...MODEL_FIELDS, endpoint: ENDPOINT, protocol: 'responses', key: KEY_1 },
    store,
    { skipConnectionCheck: true },
  )
  assert.deepEqual(saved.provider, { kind: 'matched', providerId })
  assert.deepEqual(keysByModel(store), { 'Model A': KEY_1, 'Model B': KEY_1, 'Model C': KEY_1 })
})
