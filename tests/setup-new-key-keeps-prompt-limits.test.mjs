// Where the prompts may go is the user's choice on the settings page: the region, prompt storage and the hosts of a model. What counts is
// the model that the server uses now: one that `kovo setup` saves or switches on next is at least as strict, or setup says what ends
// before it saves. Hermetic: the setup harness with the real key step and save of the CLI, and the real store, list and save of the
// server behind it, without its test call; every key is made up.
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { get } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { prepareOpenRouter } from '../packages/cli/src/openrouter-auth.mjs'
import {
  browserSignIn,
  pendingKeyFile,
  readSignInState,
  runSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { resolveConnection } from '../packages/cli/src/rpc.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { modelSaveInput } from '../src/domain.ts'
import {
  deleteModelProfile,
  listModelProfiles,
  saveModelProfile,
  setModelProfileEnabled,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const key = n => `made-up-model-key-0123456789-${n}`
const NAMES = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
const HOSTS = { only: ['host-a', 'host-b'] }
const DEFAULTS = { region: 'any', retention: 'none', providerRouting: null }
const OFFLINE = { skipConnectionCheck: true }
const to = provider => ['--model-provider', provider]
const US = ['--model-region', 'us']

const limitsOf = ({ region, retention, providerRouting }) => ({
  region,
  retention,
  providerRouting,
})
const done = out => assert.equal(out.data.complete, true, out.stdout)

/** Setup is finished with a first key, and then the user gives its model `limits` on the settings page. */
async function limited(t, limits, ...first) {
  const h = harness(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-prompt-limits-'))
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  // The real ones.
  Object.assign(h.setup, { prepareOpenRouter: undefined, saveOpenRouter: undefined })
  h.setup.browserSignIn = waitingSignIn
  // The server takes the model that was changed last first, so the clock has to move.
  let at = Date.now()
  const now = () => (at += 1000)
  const save = data => saveModelProfile(modelSaveInput.parse(data), storage, OFFLINE, now)
  /** What setup prints to the terminal and what the server saves, in this order. */
  const events = []
  const answers = {
    listModels: () => listModelProfiles(storage, now),
    saveModel: data => (events.push('SAVED'), save(data)),
    toggleModelProfile: data => setModelProfileEnabled(data.profileId, data.enabled, storage, now),
  }
  const request = async (url, { body }) => {
    const { pathname, searchParams } = new URL(url)
    const name = NAMES.get(pathname.replace('/_serverFn/', ''))
    if (name === undefined) {
      const text = url.endsWith('/auth/keys') ? { key: key('signed-in') } : { data: {} }
      return { status: 200, headers: {}, text: JSON.stringify(text) }
    }
    const { data } = decodePayload(JSON.parse(body ?? searchParams.get('payload')))
    let said
    try {
      said = { result: await answers[name](data) }
    } catch (error) {
      said = { error: { message: error.message } }
    }
    return { status: 200, headers: {}, text: JSON.stringify(encodePayload(said).t) }
  }
  const run = (args, { env = {}, setup = {} } = {}) =>
    h.cli(['setup', '--json', ...args], {
      ...{ env, request, setup },
      stderr: chunk => void events.push(chunk),
    })
  const pipe = (given, ...args) => {
    const piped = (ctx, options) => prepareOpenRouter(ctx, { ...options, readStdin: () => given })
    return run(['--key-stdin', ...args], { setup: { prepareOpenRouter: piped } })
  }
  const on = () => listModelProfiles(storage, now).filter(({ enabled }) => enabled)
  /** What the settings page saves for a model that is there. */
  const edit = ({ id, providerId, name, model, priority }, change) =>
    save({ id, providerId, name, model, priority, enabled: true, ...change })
  /** What it saves for one more model. */
  const add = (endpoint, change) => save({ ...{ endpoint, protocol: 'responses' }, ...change })
  done(await pipe(key('first'), '--app-current', ...first))
  if (limits !== null) await edit(on()[0], limits)
  return { ...h, add, answers, edit, events, on, pipe, request, run, storage }
}

const regionsOn = h => h.on().map(({ region }) => region)
/** Every model that is switched on is in `region`; the one of before can be one of them. */
const stays = (h, region, out) =>
  assert.deepEqual([...new Set(regionsOn(h))], [region], `${out.stdout}\n${h.events.join('')}`)
const WILL_END = 'your limit on where prompts go will not hold: '
/** Setup said that `limit` ends, and saved or switched on nothing before that. */
function saidFirst(h, out, limit) {
  const says = text => text.includes(WILL_END) && text.includes(limit)
  assert.ok(says(out.data.message), out.data.message)
  const at = h.events.findIndex(says)
  assert.ok(at !== -1 && !h.events.slice(0, at).includes('SAVED'), h.events.join(''))
}

/** Every way in which setup gets a key that it saves. */
const WAYS = {
  piped: h => h.pipe(key('second')),
  typed: h =>
    h.run(['--key-prompt'], {
      setup: { promptKey: async () => ({ kind: 'key', key: key('second') }) },
    }),
  found: h => h.run(['--model-key'], { env: { OPENROUTER_API_KEY: key('second') } }),
  'from the browser': async h => {
    const ctx = createContext({ env: {}, stdout: () => {}, stderr: () => {}, request: h.request })
    const { url, origin } = resolveConnection(ctx, { home: h.home })
    const config = { sink: 'save', home: h.home, conn: { url, origin }, timeoutMs: 60_000 }
    const listening = runSignInListener(ctx, config)
    while (readSignInState(h.home)?.kind !== 'waiting') await new Promise(r => setImmediate(r))
    const link = new URL(readSignInState(h.home).url)
    const callback = new URL(link.searchParams.get('callback_url'))
    callback.hostname = '127.0.0.1'
    callback.searchParams.set('code', 'code-1')
    callback.searchParams.set('state', link.searchParams.get('state'))
    await new Promise((resolve, reject) => {
      get(callback, res => res.resume().on('end', resolve)).on('error', reject)
    })
    await listening
    return { stdout: JSON.stringify(readSignInState(h.home)) }
  },
}

for (const region of ['us', 'eu'])
  for (const [way, give] of Object.entries(WAYS))
    test(`a new key ${way} keeps the region ${region}`, async t => {
      const h = await limited(t, { region })
      const out = await give(h)
      assert.equal(h.on().length, 2, out.stdout)
      stays(h, region, out)
    })

for (const limits of [
  { retention: 'none', providerRouting: HOSTS },
  { retention: 'allowed' },
  { region: 'eu', retention: 'allowed', providerRouting: { ...HOSTS, allow_fallbacks: false } },
])
  test(`a new key keeps prompt storage and hosts: ${JSON.stringify(limits)}`, async t => {
    const h = await limited(t, limits)
    assert.ok(!(await h.pipe(key('second'))).stdout.includes(WILL_END))
    const expected = { ...DEFAULTS, ...limits }
    assert.deepEqual(h.on().map(limitsOf), [expected, expected])
  })

test('a first key has the limits of a new model', async t => {
  const h = await limited(t, null)
  assert.deepEqual(h.on().map(limitsOf), [DEFAULTS])
})

test('an address of OpenRouter in a region is a limit by itself', async t => {
  const h = await limited(t, null)
  const [first] = h.on()
  await h.add('https://eu.openrouter.ai/api/v1', {
    ...{ name: 'Mine', model: first.model, key: key('mine') },
  })
  setModelProfileEnabled(first.id, false, h.storage)
  await h.pipe(key('second'))
  const added = h.on().find(({ endpoint }) => endpoint === first.endpoint)
  assert.equal(added.region, 'eu')
})

test('without the list of models nothing is saved, and the key waits', async t => {
  const h = await limited(t, { region: 'eu' })
  const { listModels } = h.answers
  for (const answer of [() => assert.fail('The list is locked.'), () => 'no list']) {
    h.answers.listModels = answer
    const out = await h.pipe(key('second'))
    assert.match(out.data.message, /could not save the OpenRouter profile: /)
    assert.ok(existsSync(pendingKeyFile(h.home)))
  }
  h.answers.listModels = listModels
  assert.equal(h.on().length, 1)
  const out = await h.run([])
  assert.equal(h.on().length, 2)
  stays(h, 'eu', out)
})

test('a sign-in whose save meets no list of models keeps its key, and the next setup saves it', async t => {
  const h = await limited(t, { region: 'eu' })
  const { listModels } = h.answers
  h.answers.listModels = () => assert.fail('The list is locked.')
  await WAYS['from the browser'](h)
  assert.ok(existsSync(pendingKeyFile(h.home)), 'the key waits')
  assert.equal(h.on().length, 1)
  h.answers.listModels = listModels
  h.setup.browserSignIn = async () => assert.fail('no new sign-in')
  const out = await h.run([])
  done(out)
  assert.equal(h.on().length, 2)
  stays(h, 'eu', out)
  assert.ok(!existsSync(pendingKeyFile(h.home)))
  // What the sign-in left behind does not stand in the way of a later one.
  h.setup.browserSignIn = (ctx, home, options) =>
    browserSignIn(ctx, home, { ...options, spawnListener: () => 2 ** 30 })
  const later = await h.run(['--model-key'])
  assert.doesNotMatch(later.data.message, /Unexpected/)
})

test('a limit that would end is said as what will be: after a refused key or a failed switch the model of before is in use', async t => {
  const h = await limited(t, null, ...to('deepinfra'))
  await h.pipe(key('second'), ...to('openrouter'))
  await h.edit(h.on()[0], { region: 'eu' })
  for (const fail of [
    { toggleModelProfile: () => assert.fail('The server is busy.') },
    { saveModel: () => assert.fail('HTTP 401: the key is not valid.') },
  ]) {
    const before = { ...h.answers }
    Object.assign(h.answers, fail)
    const args = to('saveModel' in fail ? 'parasail' : 'deepinfra')
    const out = await ('saveModel' in fail ? h.pipe(key('third'), ...args) : h.run(args))
    Object.assign(h.answers, before)
    assert.match(out.data.message, /With the AI model at \w+, your limit .* will not hold/)
    assert.deepEqual(regionsOn(h), ['eu'])
  }
})

test('hosts belong to their model: those of another one, or that cannot be read, are not taken over, and setup says so', async t => {
  const other = await limited(t, { model: 'vendor/model-x', region: 'eu', providerRouting: HOSTS })
  other.events.length = 0
  saidFirst(other, await other.pipe(key('second')), 'only the hosts you chose')
  const added = other.on().find(({ model }) => model !== 'vendor/model-x')
  assert.deepEqual(limitsOf(added), { ...DEFAULTS, region: 'eu' })

  const broken = await limited(t, { region: 'eu' })
  broken.storage.modelProfileRows.update(broken.on()[0].id, { providerRouting: '{"only":7}' })
  broken.events.length = 0
  const out = await broken.pipe(key('second'))
  saidFirst(broken, out, 'only the hosts you chose')
  stays(broken, 'eu', out)
})

test('another provider: setup says what ends, and nothing at the next key there', async t => {
  const h = await limited(t, { region: 'eu', providerRouting: HOSTS })
  h.events.length = 0
  const out = await h.pipe(key('second'), ...to('deepinfra'))
  const all = 'only hosts in the EU, only hosts that store no prompts, only the hosts you chose.'
  saidFirst(h, out, all)
  assert.ok(!(await h.pipe(key('third'))).stdout.includes(WILL_END))
  // Back at OpenRouter, its model still has what the user chose.
  done(await h.run(to('openrouter')))
  assert.deepEqual(h.on().map(limitsOf), [{ ...DEFAULTS, region: 'eu', providerRouting: HOSTS }])
})

test('back at a provider with two models, the limited one is switched on, not the older one without a limit', async t => {
  const h = await limited(t, null)
  await h.pipe(key('second'))
  const [second] = h.on()
  await h.edit(second, { region: 'eu' })
  await h.pipe(key('third'), ...to('deepinfra'))
  done(await h.run(to('openrouter')))
  assert.deepEqual(
    h.on().map(({ id, region }) => [id, region]),
    [[second.id, 'eu']],
  )
})

for (const first of ['openrouter', 'together'])
  test(`a key for Together in the US that waits from an earlier Kovo is saved for the US, coming from ${first}`, async t => {
    const h = await limited(t, null, ...to(first))
    h.setup.saveOpenRouter = async () => ({
      ...{ kind: 'blocked', reason: 'No answer.', remediation: [], answered: false },
    })
    await h.pipe(key('second'), ...to('together'), ...US)
    h.setup.saveOpenRouter = undefined
    assert.match(readFileSync(pendingKeyFile(h.home), 'utf8'), /^together us\n/)
    const out = await h.run([])
    done(out)
    stays(h, 'us', out)
  })

test('the region that the user asks for in this call counts, also when the settings page has changed it', async t => {
  const h = await limited(t, { region: 'any' }, ...to('together'), ...US)
  const us = await h.run([...to('together'), ...US])
  done(us)
  stays(h, 'us', us)
  await h.edit(h.on()[0], { region: 'us' })
  const any = await h.run(['--model-region', 'any'])
  done(any)
  stays(h, 'any', any)
  await h.edit(h.on()[0], { region: 'us' })
  await h.pipe(key('second'), '--model-region', 'any')
  assert.equal(h.on()[0].region, 'any')
})

test('the region asked for goes to the model in use: no second one is switched on beside it', async t => {
  const h = await limited(t, null, ...to('together'))
  const [first] = h.on()
  await h.pipe(key('second'), ...to('together'), ...US)
  // The user goes back to the first one on the settings page.
  setModelProfileEnabled(h.on()[0].id, false, h.storage)
  setModelProfileEnabled(first.id, true, h.storage)
  done(await h.run(US))
  assert.deepEqual(
    h.on().map(({ id, region }) => [id, region]),
    [[first.id, 'us']],
  )
})

for (const [way, go] of Object.entries({
  'a new key': (h, where) => h.pipe(key('third'), ...where),
  'the saved key': (h, where) => h.run(where),
})) {
  test(`Together (any), OpenRouter set to the US, back to Together with ${way}: stays in the US`, async t => {
    const h = await limited(t, null, ...to('together'))
    await h.pipe(key('second'), ...to('openrouter'))
    await h.edit(h.on()[0], { region: 'us' })
    const out = await go(h, to('together'))
    done(out)
    stays(h, 'us', out)
  })
  test(`OpenRouter (any), Together asked for the US, back to OpenRouter with ${way}: stays in the US`, async t => {
    const h = await limited(t, null)
    await h.pipe(key('second'), ...to('together'), ...US)
    const out = await go(h, to('openrouter'))
    done(out)
    stays(h, 'us', out)
  })
  test(`the settings page went from DeepInfra to OpenRouter in the EU, then Together with ${way}: says that the EU ends`, async t => {
    const h = await limited(t, null, ...to('together'))
    await h.pipe(key('second'), ...to('deepinfra'))
    const [deepinfra] = h.on()
    const model = 'deepseek/deepseek-v4.1-flash-1017'
    const own = { name: 'EU', model, key: key('eu'), region: 'eu' }
    await h.add('https://openrouter.ai/api/v1', own)
    setModelProfileEnabled(deepinfra.id, false, h.storage)
    h.events.length = 0
    saidFirst(h, await go(h, to('together')), 'only hosts in the EU')
  })
}

test('OpenRouter in the EU, then Together asked for the US, and back: the US stays, and setup says that the EU ends', async t => {
  const h = await limited(t, { region: 'eu' })
  await h.pipe(key('second'), ...to('together'), ...US)
  h.events.length = 0
  const out = await h.run(to('openrouter'))
  saidFirst(h, out, 'only hosts in the EU')
  stays(h, 'us', out)
})

test('a model that is switched off does not count: a new key after --reset, or after a change on the settings page, stays in the US', async t => {
  const reset = await limited(t, null, ...to('together'))
  await reset.pipe(key('second'), ...to('together'), ...US)
  stays(reset, 'us', await reset.pipe(key('third'), '--reset', '--app-current', ...to('together')))

  const deleted = await limited(t, null, ...to('together'))
  const [first] = deleted.on()
  const mine = { name: 'Mine', model: first.model, region: 'us', priority: 50, key: key('mine') }
  await deleted.add(first.endpoint, { ...mine, protocol: first.protocol })
  deleteModelProfile(first.id, deleted.storage)
  stays(deleted, 'us', await deleted.pipe(key('third')))
})

test('the key step was skipped and the user added a model in the EU: going to DeepInfra says that it ends', async t => {
  const h = await limited(t, { model: 'vendor/model-x', region: 'eu' })
  rmSync(h.stateFile)
  done(await h.run(['--skip-model-key', '--app-current']))
  h.events.length = 0
  saidFirst(h, await h.pipe(key('second'), ...to('deepinfra')), 'only hosts in the EU')
})

test('before the sign-in at OpenRouter, which saves its key in the background, setup says what ends', async t => {
  const h = await limited(t, { model: 'vendor/model-x', providerRouting: HOSTS })
  rmSync(h.stateFile)
  await h.run(['--skip-model-key', '--app-current'])
  h.events.length = 0
  const asked = await h.run(['--model-key'])
  assert.ok(asked.data.signInUrl, asked.stdout)
  saidFirst(h, asked, 'only the hosts you chose')
})
