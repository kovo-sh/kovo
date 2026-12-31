// The question before the first scan of a live app says whose account pays for the scan. While a change of provider still waits for the
// new key, Kovo goes on with the old one, so the question has to name the old one. Hermetic: the setup harness with temp homes, and a
// list in place of the models the Kovo server has; every key is made up.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  modelProfile,
  OPENROUTER_PLACE,
  placeRecord,
} from '../packages/cli/src/model-providers.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

/** Setup is complete with an OpenRouter key. */
async function readyWithOpenRouter(t) {
  const h = harness(t)
  const models = []
  h.setup.prepareOpenRouter = async (_ctx, { readStdin }) => ({
    ...{ kind: 'prepared', key: await readStdin(), source: 'stdin' },
    ...{ credit: { kind: 'ok', balanceUsd: null }, answer: () => {} },
  })
  h.setup.saveOpenRouter = async (_ctx, _conn, { source, credit, place = OPENROUTER_PLACE }) => {
    const { name, endpoint, model } = modelProfile(place)
    const id = `model-${models.length + 1}`
    models.push({
      id,
      providerId: `provider-${id}`,
      region: 'any',
      enabled: true,
      name,
      endpoint,
      model,
    })
    return {
      kind: 'ready',
      source,
      credit,
      profileId: id,
      profileName: name,
      model,
      ...placeRecord(place),
    }
  }
  h.setup.listSavedModels = async () => models
  h.setup.enableModel = async (_ctx, _conn, profileId, enabled) => {
    models.find(({ id }) => id === profileId).enabled = enabled
  }
  const type = (...args) =>
    h.cli(['setup', ...args, '--key-prompt'], {
      setup: { promptKey: async () => ({ kind: 'key', key: 'made-up-model-key-0123456789' }) },
    })
  await h.cli(['setup', '--json', '--app-current'])
  await type()
  assert.equal((await h.cli(['setup', '--json'])).data.complete, true)
  /** The provider in the question of the first scan of a live app. */
  const payer = async () => {
    const { data, envelope } = await h.cli([
      'scan',
      '--origin',
      'https://staging.example.com',
      '--json',
    ])
    assert.equal(envelope.status, 'needs_human')
    assert.equal(data.target.kind, 'needs_confirmation')
    return /spend at most \$[\d.]+ on ([^.]+)\./.exec(data.question)?.[1]
  }
  const enabled = () =>
    models.filter(model => model.enabled).map(({ endpoint }) => new URL(endpoint).hostname)
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  return { ...h, type, payer, enabled, state }
}

test('the live-app question names the provider in use, before a change of provider and after the new key is saved', async t => {
  const h = await readyWithOpenRouter(t)
  assert.equal(await h.payer(), 'OpenRouter')
  await h.cli(['setup', '--json', '--model-provider', 'deepinfra'])
  await h.type('--model-provider', 'deepinfra')
  assert.deepEqual(h.enabled(), ['api.deepinfra.com'])
  assert.equal(await h.payer(), 'DeepInfra')
})

test('while a change of provider waits for its key, the live-app question names the provider that is still paid', async t => {
  const h = await readyWithOpenRouter(t)
  const asked = await h.cli(['setup', '--json', '--model-provider', 'deepinfra'])
  assert.equal(asked.envelope.status, 'needs_human')
  // The wish is on record, and Kovo still runs on the OpenRouter key; setup itself says it is complete.
  assert.equal(h.state().modelProvider.provider, 'deepinfra')
  assert.equal(h.state().steps.model_key.status, 'done')
  assert.deepEqual(h.enabled(), ['openrouter.ai'])
  assert.equal((await h.cli(['setup', '--json'])).data.complete, true)
  assert.equal(await h.payer(), 'OpenRouter')
})
