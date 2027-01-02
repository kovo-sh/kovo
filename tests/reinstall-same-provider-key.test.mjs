// A plain uninstall keeps the data of the Kovo server, with every AI model in it. After the reinstall, a new key for the provider that was
// in use takes the place of the key before, and the models the user has added stay on. Without any record of setup (an older Kovo, plain
// Docker Compose, `kovo up`) the server says which model it has. Hermetic: the setup harness with temp homes, and a stand-in for the
// providers; the server is a stand-in too, or its real model functions (`cli-model-server.ts`). Every key is made up.
import assert from 'node:assert/strict'
import fs, { existsSync, readFileSync, rmSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { join } from 'node:path'
import test from 'node:test'
import { MODEL_PROVIDERS } from '../packages/cli/src/model-providers.mjs'
import { prepareOpenRouter } from '../packages/cli/src/openrouter-auth.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import {
  initialSetupState,
  loadSetupState,
  resetKeepingAnswers,
  saveSetupState,
} from '../packages/cli/src/setup-state.mjs'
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

/** As in the home of a Kovo from before setup: no record of one, and no word about a key. */
function forgetSetup(h) {
  rmSync(h.stateFile)
  rmSync(join(h.home, 'key-word'), { force: true })
}
/** The server of a Kovo in use, with the one model `own` (1017), and nothing on record of a setup. */
async function withoutRecord(t, first = []) {
  const h = await withModelServer(t, first)
  if (first.length === 0) await h.edit(h.own, { model: V1017 })
  forgetSetup(h)
  h.events.length = 0
  const ids = () => h.on().map(({ id }) => id)
  const asked = name => h.events.filter(event => event === name).length
  return { ...h, ids, asked }
}
/** A plain uninstall, which keeps the data. */
async function uninstall(h, ...args) {
  const runner = async () => ({ code: 1, stdout: '', stderr: '' })
  const out = await h.cli(['uninstall', '--json', ...args], { runner })
  assert.equal(out.envelope.status, 'ok', out.stdout)
}
/** Setup went on without a question about a key. */
const goesOn = out => assert.equal(out.data.next?.step, 'app', out.stdout)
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

test('a model of another provider counts the same way', async t => {
  const h = await withoutRecord(t, ['--model-provider', 'fireworks'])
  const out = await h.run([])
  goesOn(out)
  assert.match(out.data.message, /^Kovo uses the Fireworks key of the AI model "Fireworks /)
  assert.equal(h.state().steps.model_key.details.provider, 'fireworks')
})

const REFUSED = async () => ({
  ...{ kind: 'needs_human', stage: 'key_check', action: 'Retry.', url: null },
  reason: 'OpenRouter rejected that key; sign in again or paste a different key.',
})
/** The user is asked for a key to type, and this is what comes of it. */
const typed = end => ({ setup: { promptKey: async () => ({ kind: end }) } })
/** All that says something about a key without giving Kovo one that works. */
const WORDS = {
  'a sign-in link that was asked for': h => h.run(['--model-key']),
  'a way to sign in': h => h.run(['--browser-signin']),
  'a no': h => h.run(['--found-key', 'no']),
  'a yes, with no key there': h => h.run(['--found-key', 'yes']),
  'another provider': h => h.run(['--model-provider', 'fireworks']),
  'a reset': h => h.run(['--reset']),
  'a typed key that is cancelled': h => h.run(['--key-prompt'], typed('cancelled')),
  'a typed key that is none': h => h.run(['--key-prompt'], typed('invalid')),
  'a typed key without a terminal': h => h.run(['--key-prompt'], typed('no_tty')),
  'a piped key that is refused': h =>
    h.run(['--key-stdin'], { setup: { prepareOpenRouter: REFUSED } }),
  'a key in the environment that is refused': h =>
    h.run([], { env: { OPENROUTER_API_KEY: SECOND }, setup: { prepareOpenRouter: REFUSED } }),
}

/** While another setup is at work. */
async function whileBusy(h, call) {
  const lock = acquireSetupLock(h.home, Date.now(), process.ppid)
  const out = await call()
  lock.release()
  return out
}
/** The ends of a call that never has its turn at setup. */
const EARLY_ENDS = {
  'another setup is at work': async (h, args, more) => {
    const out = await whileBusy(h, () => h.run(args, more))
    // A piped key that is refused is the news then.
    if (args[0] !== '--key-stdin') assert.equal(out.data.setupRun?.kind, 'already_running')
  },
  'the app folder is refused': async (h, args, more) => {
    const cwd = '\\\\wsl.localhost\\Ubuntu\\home\\me\\shop'
    const out = await h.run(args, { ...more, platform: 'win32', cwd })
    if (args[0] !== '--key-stdin') assert.equal(out.data.next?.step, 'app', out.stdout)
  },
}
/** Every option that says something about a key. */
const KEY_ARGS = [
  ['--found-key', 'no'],
  ['--found-key', 'yes'],
  ['--model-key'],
  ['--browser-signin'],
  ['--model-provider', 'fireworks'],
  ['--skip-model-key'],
  ['--reset'],
  ['--key-stdin'],
]

test('a word about a key counts in the next call, also when its own call ended before its turn at setup', async t => {
  const h = await withoutRecord(t)
  for (const [end, call] of Object.entries(EARLY_ENDS))
    for (const args of KEY_ARGS) {
      t.diagnostic(`${args.join(' ')}: ${end}`)
      await call(h, args, { setup: { prepareOpenRouter: REFUSED } })
      asksForKey(await h.run([]))
      assert.deepEqual(h.ids(), [h.own])
      forgetSetup(h)
    }
  for (const call of Object.values(EARLY_ENDS)) await call(h, [], {})
  goesOn(await h.run([]))
})

test('a no in another call, while setup asks the server for its models, still counts', async t => {
  const h = await withoutRecord(t)
  const { listModels } = h.answers
  let other
  h.answers.listModels = async () => {
    h.answers.listModels = listModels
    // To the other call the one at work is another process.
    rmSync(join(h.home, 'run', 'setup.lock'))
    other = await whileBusy(h, () => h.run(['--found-key', 'no']))
    return listModels()
  }
  const out = await h.run([])
  assert.equal(other.data.setupRun?.kind, 'already_running', other.stdout)
  asksForKey(out)
  assert.doesNotMatch(out.data.message, /Kovo uses/)
})

test('a key piped while another setup is at work is gone with an uninstall, and the older one of the server is not used', async t => {
  const h = await withoutRecord(t)
  const out = await whileBusy(h, () => h.pipe(SECOND))
  assert.match(out.data.message, /^Your OpenRouter key was received/)
  await uninstall(h)
  asksForKey(await h.run([]))
  await uninstall(h, '--purge')
  assert.ok(!existsSync(join(h.home, 'key-word')), 'a purge forgets that, too')
})

test('after any word about a key setup asks for one, also in the next call and after an uninstall that keeps the data', async t => {
  const h = await withoutRecord(t)
  for (const [word, say] of Object.entries(WORDS)) {
    t.diagnostic(word)
    assert.equal((await say(h)).envelope.status, 'needs_human')
    asksForKey(await h.run([]))
    await uninstall(h)
    asksForKey(await h.run([]))
    assert.deepEqual(h.ids(), [h.own], 'it is used until there is another')
    forgetSetup(h)
  }
  saveSetupState(h.home, initialSetupState(0))
  await uninstall(h)
  asksForKey(await h.run([]))
  forgetSetup(h)
  resetKeepingAnswers(h.home, 0, false)
  assert.ok(!existsSync(h.stateFile), 'an uninstall without a setup on record makes none')
  const runtime = { setting: 'vm', engine: 'vm' }
  saveSetupState(h.home, { ...loadSetupState(h.home, 0), runtime })
  resetKeepingAnswers(h.home, 0, true)
  assert.deepEqual(h.state().runtime, runtime)
  goesOn(await h.run([]))
})

test('a no to a key that was there holds after an uninstall, also when setup had taken that key', async t => {
  const kept = await withModelServer(t)
  await uninstall(kept)
  const taken = await withModelServer(t)
  await uninstall(taken)
  goesOn(await taken.run([]))
  const ofServer = await withoutRecord(t, ['--model-provider', 'fireworks'])
  goesOn(await ofServer.run([]))
  for (const h of [kept, taken, ofServer]) {
    const no = await h.run(['--found-key', 'no'])
    asksForKey(no)
    if (h === ofServer) assert.match(no.data.message, /Fireworks provides it/)
    await uninstall(h)
    asksForKey(await h.run([]))
    assert.ok(h.find(h.own).enabled, 'it is used until there is another')
  }
  goesOn(await taken.pipe(SECOND))
  await uninstall(taken)
  goesOn(await taken.run([]))
})

test('a yes takes back a no to the key in use, also after an uninstall', async t => {
  const fromEnvironment = { env: { OPENROUTER_API_KEY: SECOND } }
  for (const given of [{}, fromEnvironment]) {
    const h = await withModelServer(t)
    if (given === fromEnvironment) await h.run(['--reset'])
    else await uninstall(h)
    goesOn(await h.run([], given))
    asksForKey(await h.run(['--found-key', 'no'], given))
    goesOn(await h.run(['--found-key', 'yes'], given))
    await uninstall(h)
    goesOn(await h.run([]))
  }
})

test('while no key is saved yet, a yes does not make setup forget whose key was refused', async t => {
  for (const isTaken of [true, false]) {
    const h = await withModelServer(t, ['--model-provider', 'fireworks'])
    const mine = await h.add(h.own, {
      ...{ name: 'Mine', endpoint: 'https://gateway.example.com/v1' },
      key: 'made-up-model-key-0123456789-mine',
    })
    await uninstall(h)
    if (isTaken) goesOn(await h.run([]))
    asksForKey(await h.run(['--found-key', 'no']))
    if (isTaken) await uninstall(h)
    const yes = await h.run(['--found-key', 'yes'])
    // Without an uninstall since the no, the yes takes it back; the kept key is used until there is another.
    if (isTaken) asksForKey(yes)
    else goesOn(yes)
    goesOn(await h.pipe(SECOND))
    const on = h.on().map(({ id }) => id)
    assert.ok(on.includes(mine) && !on.includes(h.own), on.join(' '))
  }
})

test('a yes to the kept key after a no uses that key again, of whatever provider, and it stays after an uninstall', async t => {
  for (const first of [[], ['--model-provider', 'fireworks']]) {
    const h = await withModelServer(t, first)
    await uninstall(h)
    const { keptKey } = h.state()
    asksForKey(await h.run(['--found-key', 'no']))
    asksForKey(await h.run([]))
    goesOn(await h.run(['--found-key', 'yes']))
    const { steps, ...rest } = h.state()
    assert.deepEqual(steps.model_key.details, { ...keptKey, source: 'kept' })
    for (const field of ['keptKey', 'declinedKey', 'declinedKeyPlace', 'modelProvider'])
      assert.ok(!(field in rest), field)
    assert.deepEqual(
      h.on().map(({ id }) => id),
      [h.own],
    )
    await uninstall(h)
    goesOn(await h.run([]))
  }
})

test('a yes to a key that setup asked about after the no does not bring the kept key back', async t => {
  const h = await withModelServer(t)
  await uninstall(h)
  asksForKey(await h.run(['--found-key', 'no']))
  const given = { env: { TOGETHER_API_KEY: SECOND } }
  const asked = await h.run([], given)
  assert.match(asked.data.message, /Kovo found a Together key/)
  goesOn(await h.run(['--found-key', 'yes'], given))
  assert.equal(h.state().steps.model_key.details.provider, 'together')
  assert.ok(!h.find(h.own).enabled)
})

test('after a no and an uninstall, a new key still switches the refused model off', async t => {
  for (const isTaken of [true, false]) {
    const h = await withModelServer(t, ['--model-provider', 'fireworks'])
    await uninstall(h)
    if (isTaken) goesOn(await h.run([]))
    asksForKey(await h.run(['--found-key', 'no']))
    await uninstall(h)
    asksForKey(await h.run([]))
    goesOn(await h.pipe(SECOND))
    assert.equal(h.on().length, 1)
    assert.notEqual(h.on()[0].id, h.own)
  }
})

test('a "later" is heard: the provider the user named stays the wanted one, and the model of the server stays on', async t => {
  const h = await withoutRecord(t)
  asksForKey(await h.run(['--model-provider', 'fireworks']))
  goesOn(await h.run(['--skip-model-key']))
  assert.equal(h.state().steps.model_key.status, 'skipped')
  assert.equal(h.state().modelProvider.provider, 'fireworks')
  assert.deepEqual(h.ids(), [h.own])
})

test('a key from the environment comes before the one of the server, and a model of the user stays on', async t => {
  const env = { OPENROUTER_API_KEY: SECOND }
  const h = await withoutRecord(t)
  const mine = await h.add(h.own, { name: 'Mine', model: 'moonshotai/kimi-k2', priority: 200 })
  const other = await withoutRecord(t, ['--model-provider', 'fireworks'])
  for (const server of [h, other]) {
    const out = await server.run([], { env })
    goesOn(out)
    assert.match(out.data.message, /Kovo uses the OpenRouter key from OPENROUTER_API_KEY/)
  }
  assert.ok(h.ids().includes(mine))
})

/** What `call` answers while the disk has no space for a new `file`. */
async function withoutSpaceFor(file, call) {
  const { openSync } = fs
  let failed = 0
  fs.openSync = (path, ...rest) => {
    if (!String(path).startsWith(`${file}.`)) return openSync(path, ...rest)
    failed++
    throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' })
  }
  syncBuiltinESMExports()
  try {
    const out = await call()
    assert.equal(out.envelope.status, 'error', out.stdout)
    assert.equal(failed, 1)
    return out
  } finally {
    fs.openSync = openSync
    syncBuiltinESMExports()
  }
}

test('a reset that cannot write its new state leaves the old one as it was', async t => {
  const h = await withoutRecord(t)
  goesOn(await h.run([]))
  const before = readFileSync(h.stateFile, 'utf8')
  await withoutSpaceFor(h.stateFile, () => h.run(['--reset']))
  assert.equal(readFileSync(h.stateFile, 'utf8'), before)
  asksForKey(await h.run(['--reset']))
})

test('a word about a key that Kovo cannot note ends the call at once, with the reason', async t => {
  const h = await withoutRecord(t)
  const no = () => h.run(['--found-key', 'no'])
  const out = await withoutSpaceFor(join(h.home, 'key-word'), no)
  const said = `Kovo stopped, because it cannot write to its folder ${h.home}: ENOSPC: no space left on device`
  assert.equal(out.data.message ?? out.envelope.error?.message, said, out.stdout)
  assert.deepEqual(h.events, [])
  assert.ok(!existsSync(h.stateFile))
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

test("a first model in use at an address of the user is not setup's to judge, so setup asks; one that is off or has lost its key does not count", async t => {
  const gateway = { name: 'Gateway', endpoint: 'https://gateway.example.com/v1', key: SECOND }
  const h = await withoutRecord(t)
  const first = await h.add(h.own, { ...gateway, priority: 200 })
  assert.deepEqual(h.ids(), [first, h.own])
  asksForKey(await h.run([]))
  for (const spoil of [h.loseKey, id => h.toggle(id, false)]) {
    forgetSetup(h)
    await spoil(first)
    const out = await h.run([])
    goesOn(out)
    assert.match(out.data.message, /^Kovo uses the OpenRouter key of the AI model "OpenRouter /)
  }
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
})

test('an uninstall with nothing to keep deletes the state of setup, and the key of the server still does not count', async t => {
  for (const before of ['a reset', 'a setup of an older Kovo']) {
    const h = await withoutRecord(t)
    if (before === 'a reset') asksForKey(await h.run(['--reset']))
    else saveSetupState(h.home, initialSetupState(0))
    await uninstall(h)
    assert.ok(!existsSync(h.stateFile), before)
    asksForKey(await h.run([]))
  }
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
