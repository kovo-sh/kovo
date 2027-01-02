// A plain uninstall keeps the data of the Kovo server, with every AI model in it. After the reinstall, a new key for the provider that was
// in use takes the place of the key before, and the models the user has added stay on. Hermetic: the setup harness with temp homes, and one
// stand-in for the providers and the Kovo server; every key is made up.
import assert from 'node:assert/strict'
import test from 'node:test'
import { MODEL_PROVIDERS } from '../packages/cli/src/model-providers.mjs'
import { prepareOpenRouter } from '../packages/cli/src/openrouter-auth.mjs'
import { loadSetupState, resetKeepingAnswers } from '../packages/cli/src/setup-state.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const FIRST = 'made-up-model-key-0123456789-first'
const SECOND = 'made-up-model-key-0123456789-second'
const NAMES = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
const provider = wanted => MODEL_PROVIDERS.find(({ id }) => id === wanted)

/** Setup is finished at `id`, the user has added two models in the dashboard, and a plain uninstall has kept the data. */
async function reinstalled(t, id) {
  const h = harness(t)
  Object.assign(h.setup, {
    browserSignIn: waitingSignIn,
    prepareOpenRouter: undefined,
    saveOpenRouter: undefined,
    listSavedModels: undefined,
  })
  const models = []
  const answers = {
    listModels: () => models,
    saveModel: ({ key: _, ...data }) => {
      const model = { providerId: 'p', region: 'any', ...data, id: `model-${models.length + 1}` }
      models.push(model)
      return { ok: true, id: model.id }
    },
    toggleModelProfile: ({ profileId, enabled }) => {
      models.find(model => model.id === profileId).enabled = enabled
    },
  }
  const request = async (url, { body }) => {
    const { pathname, searchParams } = new URL(url)
    const name = NAMES.get(pathname.replace('/_serverFn/', ''))
    if (name === undefined) return { status: 200, headers: {}, text: '{"data":{}}' }
    const { data } = decodePayload(JSON.parse(body ?? searchParams.get('payload')))
    const text = JSON.stringify(encodePayload({ result: answers[name](data) }).t)
    return { status: 200, headers: {}, text }
  }
  const run = (args, env = {}, setup = {}) =>
    h.cli(['setup', '--json', ...args], { env, request, setup })
  const pipe = (key, ...args) => {
    const readStdin = async () => key
    const piped = (ctx, options) => prepareOpenRouter(ctx, { ...options, readStdin })
    return run(['--key-stdin', ...args], {}, { prepareOpenRouter: piped })
  }

  const done = await pipe(FIRST, '--app-current', '--model-provider', id)
  assert.equal(done.data.complete, true, done.stdout)
  const { endpoint, model } = MODEL_PROVIDERS.find(other => other.id !== id)
  const added = { providerId: 'p', enabled: true, region: 'any' }
  models.push(
    { ...added, id: 'own', name: 'Mine', endpoint: 'https://models.example.test/v1', model: 'm' },
    { ...added, id: 'failover', name: 'Failover', endpoint, model },
  )
  resetKeepingAnswers(h.home, Date.now(), false)
  const state = loadSetupState(h.home, Date.now())
  assert.equal(state.steps.model_key.status, 'pending')
  assert.equal(state.keptKey.profileId, 'model-1')
  const saved = () => models.some(({ id: at }) => at === 'model-4')
  const on = () => models.filter(({ enabled }) => enabled).map(({ id: at }) => at)
  return { run, pipe, saved, on }
}

/** All but the model with the key before. */
const STAY_ON = ['own', 'failover', 'model-4']

for (const id of ['openrouter', 'fireworks']) {
  const { name, variables } = provider(id)
  const ways = {
    'from the environment': h => h.run([], { [variables[0]]: SECOND }),
    'that is piped': h => h.pipe(SECOND),
  }
  for (const [way, give] of Object.entries(ways))
    test(`${name}: after a reinstall, a new key ${way} leaves the models the user added switched on`, async t => {
      const h = await reinstalled(t, id)
      const out = await give(h)
      assert.ok(h.saved(), out.stdout)
      assert.deepEqual(h.on(), STAY_ON, out.data.message)
      assert.equal(out.data.message.split('switched off').length, 2, out.data.message)
    })
}

test('Fireworks: after a no to the kept key, a new key leaves the models the user added switched on', async t => {
  const h = await reinstalled(t, 'fireworks')
  const no = await h.run(['--found-key', 'no'])
  assert.equal(no.envelope.status, 'needs_human', no.stdout)
  const out = await h.pipe(SECOND)
  assert.ok(h.saved(), out.stdout)
  assert.deepEqual(h.on(), STAY_ON, out.data.message)
})

test('after a reinstall, a key of another provider the user names still switches the others off', async t => {
  const h = await reinstalled(t, 'fireworks')
  const out = await h.pipe(SECOND, '--model-provider', 'together')
  assert.ok(h.saved(), out.stdout)
  assert.deepEqual(h.on(), ['model-4'], out.data.message)
})
