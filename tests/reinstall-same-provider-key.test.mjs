// A plain uninstall keeps the data of the Kovo server, with every AI model in it. After the reinstall, a new key for the provider that was
// in use takes the place of the key before, and the models the user has added stay on. Without any record of setup (an older Kovo, plain
// Docker Compose, `kovo up`) the server says which model it has. Hermetic: the setup harness with temp homes, and a stand-in for the
// providers; the server is a stand-in too, or its real model functions (`cli-model-server.ts`). Every key is made up.
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import test from 'node:test'
import { MODEL_PROVIDERS } from '../packages/cli/src/model-providers.mjs'
import { prepareOpenRouter } from '../packages/cli/src/openrouter-auth.mjs'
import { loadSetupState, resetKeepingAnswers } from '../packages/cli/src/setup-state.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { limitsOf, withModelServer } from './helpers/cli-model-server.ts'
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

const V1017 = 'deepseek/deepseek-v4.1-flash-1017'

/** The server of a Kovo in use, with the one model `own` (1017), and nothing on record of a setup. */
async function withoutRecord(t, first = []) {
  const h = await withModelServer(t, first)
  if (first.length === 0) await h.edit(h.own, { model: V1017 })
  rmSync(h.stateFile)
  h.events.length = 0
  const ids = () => h.on().map(({ id }) => id)
  const asked = name => h.events.filter(event => event === name).length
  return { ...h, ids, asked }
}
/** Setup went on without a question about a key. */
const goesOn = out => assert.equal(out.data.next.step, 'app', out.stdout)
const asksForKey = out => {
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  assert.equal(out.data.next.step, 'model_key', out.stdout)
}

test('without a record of setup, the model the server has already is used as it is, and setup says which one', async t => {
  const h = await withoutRecord(t)
  await h.edit(h.own, { region: 'eu', retention: 'none', providerRouting: { only: ['deepinfra'] } })
  const before = h.find(h.own)
  const out = await h.run([])
  goesOn(out)
  const said =
    'Kovo uses the OpenRouter key of the AI model "OpenRouter DeepSeek V4.1 Flash", which its server has already. ' +
    'To sign in for another key: `kovo setup --json --found-key no`.'
  assert.ok(out.data.message.startsWith(said), out.data.message)
  assert.equal(h.asked('saveModel') + h.asked('toggleModelProfile'), 0)
  assert.deepEqual([h.all().length, h.find(h.own).model, h.find(h.own).enabled], [1, V1017, true])
  assert.deepEqual(limitsOf(h.find(h.own)), limitsOf(before))
  assert.equal(h.state().steps.model_key.details.profileId, h.own)
  goesOn(await h.run([]))
})

test('a model of another provider, and a "later" for the key, count the same way', async t => {
  const h = await withoutRecord(t, ['--model-provider', 'fireworks'])
  const out = await h.run(['--skip-model-key'])
  goesOn(out)
  assert.match(out.data.message, /^Kovo uses the Fireworks key of the AI model "Fireworks /)
  assert.equal(h.state().steps.model_key.details.provider, 'fireworks')
})

test('of several models that are switched on, the first in use decides, and all stay on', async t => {
  const h = await withoutRecord(t)
  const first = await h.add(h.own, { name: 'Mine', model: 'moonshotai/kimi-k2', priority: 200 })
  const on = h.ids()
  const out = await h.run([])
  goesOn(out)
  assert.match(out.data.message, /^Kovo uses the OpenRouter key of the AI model "Mine"/)
  assert.doesNotMatch(out.data.message, /is not limited to/)
  assert.equal(h.state().steps.model_key.details.profileId, first)
  assert.deepEqual(h.ids(), on)
})

test('a refused key, a model that is off, and a server that does not say all of it: setup asks as before', async t => {
  const silent = () => assert.fail('Busy.')
  for (const spoil of [
    h => h.loseKey(h.own),
    h => h.toggle(h.own, false),
    h => (h.answers.listModels = silent),
    h => (h.answers.listProviders = silent),
  ]) {
    const h = await withoutRecord(t)
    await spoil(h)
    asksForKey(await h.run([]))
    assert.equal(h.state().keptKey, undefined)
  }
})

test('after --reset setup asks for a key, in every call until there is one', async t => {
  const h = await withoutRecord(t)
  asksForKey(await h.run(['--reset']))
  asksForKey(await h.run([]))
  goesOn(await h.pipe(SECOND))
  assert.equal(h.state().begunAnew, undefined)
})

test('a key given in this call, or a no, comes before the model the server has', async t => {
  const given = await withoutRecord(t)
  goesOn(await given.pipe(SECOND))
  assert.equal(given.all().length, 2)
  assert.ok(!given.ids().includes(given.own))

  const other = await withoutRecord(t)
  asksForKey(await other.run(['--model-key']))

  const no = await withoutRecord(t)
  asksForKey(await no.run(['--found-key', 'no']))
  asksForKey(await no.run([]))
  assert.deepEqual(no.ids(), [no.own], 'it is used until there is another')
})

test('a first setup from nothing asks the server once, and not before it runs', async t => {
  const h = harness(t)
  const asked = []
  h.setup.browserSignIn = waitingSignIn
  h.setup.listSavedModels = async () => (asked.push('models'), [])
  h.setup.listSavedKeys = async () => (asked.push('keys'), [])
  h.setup.startStack = async () => {
    assert.deepEqual(asked, [])
    return { config: { url: h.localUrl, origin: h.localUrl } }
  }
  asksForKey(await h.cli(['setup', '--json']))
  assert.deepEqual(asked, ['keys', 'models'])
})
