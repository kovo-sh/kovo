// `kovo setup --model-provider deepinfra|fireworks|together|parasail`: a key that is typed, piped or found goes the same way into Kovo as one of
// OpenRouter, is refused in the provider's name, and nothing about OpenRouter's credit is said. A later change switches the old model
// off. Hermetic: the setup harness with temp homes, and one stand-in for the providers and the Kovo server; every key is made up.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import test from 'node:test'
import { startDetachedNode } from '../packages/cli/src/detached-process.mjs'
import { refusedCalls } from '../packages/cli/src/model-in-use.mjs'
import {
  addressOf,
  MODEL_PROVIDERS,
  OTHER_PROVIDERS,
} from '../packages/cli/src/model-providers.mjs'
import { nextRegion, offersRegion } from '../packages/cli/src/model-region.mjs'
import { promptOpenRouterKey } from '../packages/cli/src/openrouter-auth.mjs'
import { pendingKeyFile, runDir, signInStatePath } from '../packages/cli/src/openrouter-signin.mjs'
import {
  initialSetupState,
  reopenLostSandbox,
  resetKeepingAnswers,
} from '../packages/cli/src/setup-state.mjs'
import { CliError } from '../packages/cli/src/util.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import {
  DEFAULT_PROVIDER,
  hostRegions,
  isOpenRouterOrigin,
  knownProviders,
  regionsAt,
} from '../src/domain.ts'
import { withCodeSignIn } from './helpers/code-sign-in.mjs'
import {
  FIRST,
  limitsOf,
  SECOND as NEXT,
  THIRD,
  withModelServer,
} from './helpers/cli-model-server.ts'
import { harness, parkedWindows, waitingSignIn } from './helpers/cli-setup-harness.ts'

const OTHERS = MODEL_PROVIDERS.filter(({ id }) => id !== 'openrouter')
const KEY = 'made-up-model-key-0123456789-good'
const SECOND = 'made-up-model-key-0123456789-next'
const REFUSED = 'made-up-model-key-0123456789-nope'
const NO_SCOPE = 'made-up-model-key-0123456789-scop'
const NO_MONEY = 'made-up-model-key-0123456789-poor'
const KEYS = [KEY, SECOND, REFUSED, NO_SCOPE, NO_MONEY]
const SCOPE_SAYS = 'This key may not run models.'
const POOR_SAYS = 'The account has no money left.'
const NAMES = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
const CREDIT = /credit|balance|openrouter/i

/** `h` with the providers and a Kovo server behind `request`, and at the end of the test no key in any output or file but the kept one. */
function withProviders(t, h, more = {}) {
  /** @type {Record<string, any>[]} */
  const models = []
  /** What is wrong with the key of a model, by its id. @type {Map<string, { state: string, error: string }>} */
  const faults = new Map()
  /** When each was switched on or off last. */
  const changed = new Map()
  let at = 0
  const asked = []
  const printed = []
  h.setup.browserSignIn = waitingSignIn
  h.setup.prepareOpenRouter = undefined // The real ones.
  h.setup.saveOpenRouter = undefined
  h.setup.listSavedModels = undefined
  h.setup.listSavedKeys = undefined
  const save = ({ key = '', ...data }) => {
    if (key === NO_SCOPE) throw new Error(SCOPE_SAYS)
    const known = models.find(({ id }) => id === data.id)
    if (known !== undefined) return Object.assign(known, data)
    const model = { id: `model-${models.length + 1}`, providerId: `provider-${models.length + 1}` }
    models.push({ region: 'any', priority: 100, ...model, ...data, key })
    return model
  }
  const answers = {
    // As the server: of the same rank, the one changed last comes first.
    listModels: () =>
      models
        .toSorted((a, b) => (changed.get(b.id) ?? 0) - (changed.get(a.id) ?? 0))
        .map(({ key: _, ...model }) => model),
    listProviders: () =>
      models.map(({ id, providerId, name }) => ({
        ...{ id: providerId, name: name.split(' ')[0] },
        keyHealth: faults.get(id) ?? { state: 'ok' },
      })),
    saveModel: data => ({ ok: true, id: save(data).id }),
    // A key that was refused is refused again, which the server notes with a new time.
    testModel: ({ id }) => {
      const fault = faults.get(id)
      if (fault === undefined) return { ok: true }
      faults.set(id, { ...fault, at: fault.at + 1 })
      throw new Error(fault.error)
    },
    toggleModelProfile: ({ profileId, enabled }) => {
      changed.set(profileId, (at += 1))
      models.find(({ id }) => id === profileId).enabled = enabled
    },
  }
  const request = async (url, { headers, body }) => {
    const { pathname, searchParams } = new URL(url)
    const name = NAMES.get(pathname.replace('/_serverFn/', ''))
    if (name === undefined) {
      const key = headers.authorization.replace('Bearer ', '')
      asked.push(url)
      const status = key === REFUSED ? 401 : 200
      return { status, headers: {}, text: '{"data":{}}' }
    }
    const { data } = decodePayload(JSON.parse(body ?? searchParams.get('payload')))
    let said
    try {
      said = { result: answers[name](data) }
    } catch (error) {
      said = { error: { message: error.message } }
    }
    return { status: 200, headers: {}, text: JSON.stringify(encodePayload(said).t) }
  }
  const run = async (args, { env = {}, setup = {} } = {}) => {
    const out = await h.cli(args, { env: { ...more.env, ...env }, request, setup })
    printed.push(out.stdout, out.stderr)
    return out
  }
  t.after(() => {
    const files = existsSync(h.home)
      ? readdirSync(h.home, { recursive: true, withFileTypes: true })
          .filter(file => file.isFile() && file.name !== basename(pendingKeyFile(h.home)))
          .map(file => readFileSync(join(file.parentPath, file.name), 'utf8'))
      : []
    for (const text of [...printed, ...files])
      for (const key of KEYS) assert.ok(!text.includes(key), text)
  })
  const agent = (...args) => run(['setup', '--json', ...args])
  /** The user types `key` into the line that the answer `out` gave. */
  const type = (out, key) => {
    const line = out.envelope.remediation[0].command
    const args = line.slice(line.indexOf(' setup ') + 1).split(' ')
    return run(args, { setup: { promptKey: async () => ({ kind: 'key', key }) } })
  }
  const pipe = (key, ...args) => {
    const { prepareOpenRouter } = pipedInto(key)
    return run(['setup', '--json', '--key-stdin', ...args], { setup: { prepareOpenRouter } })
  }
  const status = () => run(['status', '--json'])
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  return { ...h, run, agent, type, pipe, status, state, models, faults, asked }
}

/** The real check with `key` on stdin. */
function pipedInto(key) {
  return {
    prepareOpenRouter: async (ctx, options) => {
      const auth = await import('../packages/cli/src/openrouter-auth.mjs')
      return auth.prepareOpenRouter(ctx, { ...options, readStdin: async () => key })
    },
  }
}

const wentOn = out => assert.equal(out.data.next.step, 'app', out.stdout)
const inUse = h => h.models.filter(({ enabled }) => enabled).map(({ endpoint }) => endpoint)

test('the providers of the CLI are those of the server, with the same address, model and key page', () => {
  assert.deepEqual(
    MODEL_PROVIDERS.map(({ variables: _, ...known }) => known),
    knownProviders.map(({ id, name, endpoint, protocol, keysUrl, serving, testedWithAccount }) => ({
      ...{ id, name, endpoint, protocol, keysUrl },
      model: serving.kind === 'own' ? serving.anywhere.model : serving.model,
      // OpenRouter's choice of region is on the dashboard only.
      usEndpoint: serving.kind === 'own' && serving.us !== null ? serving.us.endpoint : null,
      tested: testedWithAccount !== null,
    })),
  )
  assert.equal(MODEL_PROVIDERS[0].model, DEFAULT_PROVIDER.model)
  for (const { id: provider, endpoint } of MODEL_PROVIDERS)
    assert.deepEqual(
      hostRegions.filter(region => offersRegion({ provider, region: 'any' }, region)),
      regionsAt(endpoint),
    )
  for (const [origin, fixed] of [
    ['https://openrouter.ai', null],
    ['https://eu.openrouter.ai', 'eu'],
    ['https://us.openrouter.ai', 'us'],
    ['https://openrouter.ai:8443', undefined],
    ['https://eu.openrouter.ai:8443', undefined],
    ['http://eu.openrouter.ai', undefined],
    ['https://eu-openrouter.ai', undefined],
    ['https://openrouter.ai.example.test', undefined],
  ]) {
    const at = addressOf(`${origin}/api/v1`)
    assert.equal(at?.known.id === 'openrouter', isOpenRouterOrigin(origin), origin)
    assert.equal(at?.fixed, fixed, origin)
  }
  assert.equal(
    OTHER_PROVIDERS,
    'Kovo also works with DeepInfra, Fireworks, Together or Parasail: say so if you prefer one.',
  )
})

for (const { id, name, endpoint, model, keysUrl } of OTHERS)
  test(`${name}: the user gets the page and the line, types the key, and only the untested provider is mentioned`, async t => {
    const h = withProviders(t, harness(t))
    const out = await h.agent('--model-provider', id)
    assert.equal(out.envelope.status, 'needs_human')
    const [line] = out.envelope.remediation
    assert.equal(line.command, `~/.kovo/bin/kovo setup --model-provider ${id} --key-prompt`)
    for (const text of [keysUrl, line.command, `your own ${name} account`])
      assert.ok(out.data.message.includes(text), out.data.message)
    assert.equal(out.data.next.command, 'kovo wait --json')
    assert.equal(out.data.remote, undefined)
    assert.match(out.data.overview, / > Connecting the AI model +waits for you/)
    assert.doesNotMatch(out.stdout, CREDIT)
    // The next plain call still asks for the same key.
    assert.equal((await h.agent()).envelope.remediation[0].command, line.command)

    const wrong = await h.type(out, REFUSED)
    assert.ok(wrong.stderr.includes(`${name} did not accept that key.`), wrong.stderr)
    assert.ok(wrong.stderr.includes(line.command))
    const why = await h.status()
    assert.ok(why.data.message.startsWith(`The ${name} key is not in Kovo: ${name} rejected`))
    assert.doesNotMatch(why.stdout, CREDIT)

    const typed = await h.type(out, KEY)
    assert.ok(typed.stdout.includes(`${name} key saved.`), typed.stdout)
    const told = out =>
      `${out.stdout}${out.stderr}`.split('Nobody has tested Kovo with a real').length - 1
    assert.ok(typed.stdout.includes(`Nobody has tested Kovo with a real ${name} account yet`))
    assert.equal(told(typed), 1, 'once in one terminal')
    assert.deepEqual(h.asked, [`${endpoint}/models`, `${endpoint}/models`])
    const [{ key, region, enabled, ...saved }] = h.models
    assert.deepEqual([h.models.length, key, region, enabled], [1, KEY, 'any', true])
    assert.deepEqual([saved.endpoint, saved.model], [endpoint, model])
    const next = await h.agent()
    wentOn(next)
    assert.deepEqual(next.envelope.warnings, [])
    assert.match(next.data.overview, /✓ Connecting the AI model/)
    assert.doesNotMatch(next.stdout, CREDIT)
  })

for (const { id, name, variables } of OTHERS)
  test(`${name}: a key is piped, or taken from ${variables.join(' or ')}; one without money is saved`, async t => {
    const piped = withProviders(t, harness(t))
    const refused = await piped.pipe(REFUSED, '--model-provider', id)
    assert.ok(refused.data.message.startsWith(`${name} rejected that key`), refused.data.message)
    assert.doesNotMatch(refused.stdout, CREDIT)
    // The choice is kept, so the next call need not repeat it.
    const poor = await piped.pipe(NO_MONEY)
    wentOn(poor)
    assert.deepEqual(poor.envelope.warnings, [])
    assert.doesNotMatch(poor.stdout, CREDIT)
    assert.equal(piped.models[0].key, NO_MONEY)

    for (const variable of variables) {
      const h = withProviders(t, harness(t), { env: { [variable]: KEY } })
      const used = await h.agent('--model-provider', id)
      wentOn(used)
      const said = `Kovo uses the ${name} key from ${variable} (ends in …good). To give Kovo another key:`
      assert.ok(used.data.message.startsWith(said), used.data.message)
      assert.ok(used.data.message.includes(`Nobody has tested Kovo with a real ${name} account`))
      assert.equal(h.models[0].key, KEY)
    }
  })

test('a found key that its provider refuses is named once, also when only the test call of the server shows it', async t => {
  for (const [key, said] of [
    [REFUSED, 'DeepInfra refused the key from DEEPINFRA_API_KEY (ends in …nope)'],
    [
      NO_SCOPE,
      `Kovo could not save the DeepInfra profile: ${SCOPE_SAYS} So Kovo does not use the key`,
    ],
  ]) {
    const h = withProviders(t, harness(t), { env: { DEEPINFRA_API_KEY: key } })
    const out = await h.agent('--model-provider', 'deepinfra')
    assert.ok(out.data.message.startsWith(said), out.data.message)
    assert.match(out.envelope.remediation[0].command, /--model-provider deepinfra --key-prompt$/)
    assert.ok(!(await h.agent()).data.message.includes('…'))
    assert.deepEqual(h.models, [])
  }
  const typed = withProviders(t, harness(t))
  const out = await typed.agent('--model-provider', 'deepinfra')
  assert.ok((await typed.type(out, NO_SCOPE)).stderr.includes(SCOPE_SAYS))
  assert.ok(!existsSync(pendingKeyFile(typed.home)), 'a key the server refuses is not kept')
})

test('a key of one other provider is asked about, once; an OpenRouter key comes first, and of two Kovo picks none', async t => {
  const env = { TOGETHER_API_KEY: KEY }
  const h = withProviders(t, harness(t), { env })
  const question =
    'Kovo found a Together key from TOGETHER_API_KEY (ends in …good). Use it for Kovo?'
  const asked = await h.agent()
  assert.equal(asked.data.message, question)
  assert.deepEqual(
    asked.envelope.remediation.map(({ message, command }) => [message, command]),
    [
      ['Yes: use that Together key', 'kovo setup --json --found-key yes'],
      ['No: sign in to OpenRouter for another key', 'kovo setup --json --found-key no'],
    ],
  )
  assert.deepEqual([h.asked, h.models], [[], []], 'nothing is sent before the answer')
  wentOn(await h.agent('--found-key', 'yes'))
  assert.equal(h.models[0].endpoint, 'https://api.together.ai/v1')

  const no = withProviders(t, harness(t), { env })
  await no.agent()
  for (const more of [['--found-key', 'no'], []])
    assert.ok((await no.agent(...more)).data.signInUrl.startsWith('https://openrouter.ai/'))

  const two = withProviders(t, harness(t), { env: { ...env, FIREWORKS_API_KEY: SECOND } })
  assert.ok((await two.agent()).data.signInUrl)
  const both = withProviders(t, harness(t), { env: { ...env, OPENROUTER_API_KEY: SECOND } })
  wentOn(await both.agent())
  assert.deepEqual(inUse(both), ['https://openrouter.ai/api/v1'])
})

test('Windows is asked for the variables of the user, too', async t => {
  const h = withProviders(t, harness(t, 'win32'))
  h.setup.windowsUserKey = async (_ctx, variable) => (variable === 'DEEPINFRA_TOKEN' ? KEY : '')
  assert.match((await h.agent()).data.message, /^Kovo found a DeepInfra key from DEEPINFRA_TOKEN /)
})

test('OpenRouter stays the first offer, with one sentence about the others, also over SSH', async t => {
  const h = withProviders(t, harness(t))
  withCodeSignIn(t, h)
  const env = { SSH_TTY: '/dev/pts/1' }
  const out = await h.run(['setup', '--json', '--full'], { env })
  assert.match(out.data.message, /https:\/\/openrouter\.ai\/settings\/keys/)
  assert.equal(out.data.message.split(OTHER_PROVIDERS).length, 2, 'said once')
  const other = await h.run(['setup', '--json', '--model-provider', 'fireworks'], { env })
  assert.equal(other.data.remote, true)
  assert.match(other.envelope.remediation[0].command, /--model-provider fireworks --key-prompt$/)
  assert.ok(!other.stdout.includes('--browser-signin'))
})

test('a key typed before a Windows restart is saved after it, for the same provider and region', async t => {
  const parked = parkedWindows(t)
  const h = withProviders(t, parked)
  const asked = await h.agent(
    '--app-current',
    '--model-provider',
    'together',
    '--model-region',
    'us',
  )
  assert.match(asked.data.message, /--model-provider together --model-region us --key-prompt/)
  assert.match(asked.data.message, /Windows needs to restart/)
  const typed = await h.run(
    ['setup', '--model-provider', 'together', '--model-region', 'us', '--key-prompt'],
    { setup: { promptKey: async () => ({ kind: 'key', key: KEY }) } },
  )
  assert.ok(typed.stdout.startsWith('Your Together key was received;'), typed.stdout)
  const received = await h.status()
  assert.equal(received.data.modelKey.kind, 'received')
  assert.ok(received.data.message.startsWith('Your Together key was received;'))
  assert.ok(!readFileSync(pendingKeyFile(h.home), 'utf8').includes(KEY))
  assert.deepEqual(h.state().modelProvider, { provider: 'together', region: 'us' })
  parked.state.rebooted = true
  const done = await h.agent()
  assert.equal(done.data.complete, true, done.stdout)
  assert.match(done.data.message, /^Nobody has tested Kovo with a real Together account yet/)
  assert.deepEqual(
    h.models.map(({ endpoint, region, key }) => [endpoint, region, key]),
    [['https://api.together.ai/v1', 'us', KEY]],
  )
})

test('without the key before a Windows restart, the window sends the user back to the chat for the line', async t => {
  const parked = parkedWindows(t)
  const h = withProviders(t, parked)
  await h.agent('--app-current', '--model-provider', 'deepinfra')
  parked.state.rebooted = true
  const env = { KOVO_SETUP_WINDOW: '1' }
  const window = (await h.run(['setup', '--resume'], { env })).stderr.replace(/\s+/g, ' ')
  assert.match(window, /The DeepInfra key is next\. Go back to your coding agent/)
  assert.match((await h.agent()).envelope.remediation[0].command, /deepinfra --key-prompt$/)
})

test('a yes to a found key before a Windows restart chooses its provider', async t => {
  const parked = parkedWindows(t)
  const h = withProviders(t, parked, { env: { TOGETHER_API_KEY: KEY } })
  const yes = await h.agent('--app-current', '--found-key', 'yes')
  assert.equal(yes.data.modelKey.kind, 'received')
  assert.match(yes.data.overview, /Connecting the AI model/)
  parked.state.rebooted = true
  assert.equal((await h.agent()).data.complete, true)
  assert.deepEqual(inUse(h), ['https://api.together.ai/v1'])
})

test('a no before a Windows restart removes the found key of another provider, too', async t => {
  const parked = parkedWindows(t)
  const h = withProviders(t, parked, { env: { TOGETHER_API_KEY: KEY } })
  await h.agent('--app-current', '--model-provider', 'together')
  assert.ok(existsSync(pendingKeyFile(h.home)))
  const no = await h.agent('--found-key', 'no')
  assert.match(no.data.message, /--model-provider together --key-prompt/)
  assert.ok(!existsSync(pendingKeyFile(h.home)))
  parked.state.rebooted = true
  assert.match((await h.agent()).envelope.remediation[0].command, /together --key-prompt$/)
  assert.deepEqual(h.models, [])
})

test('the question about a found key of another provider does not stand under the name of OpenRouter', async t => {
  const h = withProviders(t, harness(t), { env: { TOGETHER_API_KEY: KEY } })
  const asked = await h.agent()
  assert.match(asked.data.message, /^Kovo found a Together key /)
  assert.match(asked.data.overview, /> Connecting the AI model +waits for you/)
  const person = await h.run(['setup'], { setup: { ask: async () => '' } })
  assert.doesNotMatch(person.stderr, /Connecting OpenRouter/)
})

test('`--model-key` takes a new key of the provider in use from the environment, once', async t => {
  const h = withProviders(t, harness(t))
  const keys = () => h.models.map(({ key }) => key)
  const setup = (key, ...more) =>
    h.run(['setup', '--json', ...more], { env: { TOGETHER_API_KEY: key } })
  const first = await setup(KEY, '--model-provider', 'together')
  wentOn(first)
  assert.match(first.data.message, /Nobody has tested/)
  for (const [key, saved] of [
    [KEY, [KEY]],
    [SECOND, [KEY, SECOND]],
    [SECOND, [KEY, SECOND]],
  ]) {
    const next = await setup(key, '--model-key')
    wentOn(next)
    assert.doesNotMatch(next.data.message, /Nobody has tested/, 'the provider is the same')
    assert.deepEqual(keys(), saved)
  }
})

test('a change to OpenRouter goes through its sign-in, and is taken up by the next plain call', async t => {
  const h = withProviders(t, harness(t))
  await h.pipe(KEY, '--app-current', '--model-provider', 'deepinfra')
  const link = await h.agent('--model-provider', 'openrouter')
  assert.ok(link.data.signInUrl.startsWith('https://openrouter.ai/'), link.stdout)
  assert.deepEqual(inUse(h), ['https://api.deepinfra.com/v1/openai'])
  // The listener has saved the key.
  const { name, endpoint, model } = MODEL_PROVIDERS[0]
  h.models.push({ id: 'signed-in', providerId: 'p', name, endpoint, model, enabled: true })
  const profile = { source: 'oauth', profileId: 'signed-in', profileName: name, model }
  mkdirSync(runDir(h.home), { recursive: true })
  writeFileSync(
    join(runDir(h.home), 'openrouter-signin.json'),
    JSON.stringify({
      ...{ kind: 'saved', pid: 2 ** 30, sink: 'save' },
      profile: { ...profile, credit: { kind: 'ok', balanceUsd: 40 } },
    }),
  )
  h.setup.browserSignIn = undefined
  const done = await h.agent()
  assert.match(
    done.data.message,
    /Kovo uses OpenRouter now\. "DeepInfra DeepSeek V4\.1 Flash" stays/,
  )
  assert.deepEqual(inUse(h), [endpoint])
})

test('a key passed over before counts again once the user names its provider', async t => {
  const h = withProviders(t, harness(t), { env: { FIREWORKS_API_KEY: KEY } })
  await h.agent('--found-key', 'no')
  wentOn(await h.agent('--model-provider', 'fireworks'))
  assert.equal(h.models[0].key, KEY)
})

test('after setup another provider takes over, the old one stays switched off, and going back needs no key', async t => {
  const h = withProviders(t, harness(t))
  const first = await h.pipe(KEY, '--app-current')
  assert.equal(first.data.complete, true, first.stdout)
  const asked = await h.agent('--model-provider', 'fireworks')
  assert.equal(asked.envelope.status, 'needs_human')
  assert.equal(asked.data.complete, false)
  assert.deepEqual(inUse(h), ['https://openrouter.ai/api/v1'], 'until then the old one is used')
  assert.equal((await h.agent()).data.complete, true)

  const typed = await h.type(asked, SECOND)
  assert.match(typed.stdout, /Kovo uses Fireworks now\./)
  const off = '"OpenRouter DeepSeek V4.1 Flash" stays in Kovo with the key, switched off.'
  assert.ok(typed.stdout.includes(off), typed.stdout)
  assert.deepEqual(inUse(h), ['https://api.fireworks.ai/inference/v1'])

  const us = await h.agent('--model-region', 'us')
  assert.equal(us.data.complete, true, us.stdout)
  assert.match(us.data.message, /Kovo uses Fireworks in the United States now\./)
  assert.equal(h.models[1].region, 'us')

  const back = await h.agent('--model-provider', 'openrouter')
  assert.equal(back.data.complete, true, back.stdout)
  assert.match(
    back.data.message,
    /Kovo uses OpenRouter now\. "Fireworks DeepSeek V4\.1 Flash" stays/,
  )
  assert.deepEqual(inUse(h), ['https://openrouter.ai/api/v1'])
  assert.equal(h.models.length, 2)
  assert.equal(h.asked.filter(url => url.includes('fireworks')).length, 1)
  // The same wish once more changes nothing.
  const same = await h.agent('--model-provider', 'openrouter')
  assert.doesNotMatch(same.data.message, /now\.|switched off/)
})

for (const { id, name, endpoint, model } of MODEL_PROVIDERS)
  test(`${name}: a new key for the provider in use takes the place of the one before, and leaves what the user added`, async t => {
    const h = withProviders(t, harness(t))
    const first = await h.pipe(KEY, '--app-current', '--model-provider', id)
    assert.equal(first.data.complete, true, first.stdout)
    // Added in the dashboard: one at an address setup does not know, for one role, and one of another provider.
    const other = MODEL_PROVIDERS.find(provider => provider.id !== id)
    const own = { name: 'My model', endpoint: 'https://models.example.test/v1', model: 'mine' }
    h.models.push({
      id: 'own',
      providerId: 'p-own',
      roleAffinity: 'verifier',
      region: 'any',
      enabled: true,
      ...own,
    })
    const { name: label, endpoint: address, model: theirs } = other
    const failover = { name: label, endpoint: address, model: theirs, region: 'any' }
    h.models.push({ id: 'failover', providerId: 'p-failover', enabled: true, ...failover })

    const out = await h.pipe(SECOND)
    assert.equal(out.data.complete, true, out.stdout)
    assert.equal(out.data.message.split('switched off').length, 2, out.data.message)
    const isNewest = id === 'openrouter'
    const added = isNewest ? model.replace(/1017$/, '1214') : model
    assert.ok(h.models.some(saved => saved.key === SECOND && saved.model === added))
    assert.deepEqual(inUse(h), [own.endpoint, address, endpoint])
    assert.equal(h.models.find(saved => saved.key === KEY).enabled, false)

    // Another provider and back: the last key counts, not the one it took the place of.
    await h.pipe(KEY, '--model-provider', other.id)
    await h.agent('--model-provider', id)
    assert.deepEqual(
      h.models.filter(({ enabled }) => enabled).map(({ key }) => key),
      [SECOND],
    )
  })

test('after `kovo setup --reset` a new key takes the place of the one before, and the answer says so', async t => {
  const h = withProviders(t, harness(t))
  const first = await h.pipe(KEY, '--app-current')
  assert.equal(first.data.complete, true, first.stdout)
  assert.doesNotMatch(first.stdout, /switched off|takes the place/)
  await h.agent('--reset')
  const out = await h.pipe(SECOND)
  assert.match(
    out.data.message,
    /The new OpenRouter key takes the place of the one before\. "OpenRouter DeepSeek V4\.1 Flash" stays in Kovo with the key, switched off\./,
  )
  assert.deepEqual(
    h.models.map(({ key, enabled }) => [key, enabled]),
    [
      [KEY, false],
      [SECOND, true],
    ],
  )
})

test('a provider named after "later" is asked for, and an install after an uninstall finds its key', async t => {
  const h = withProviders(t, harness(t))
  wentOn(await h.agent('--skip-model-key'))
  const asked = await h.agent('--model-provider', 'deepinfra')
  assert.match(asked.envelope.remediation[0].command, /--model-provider deepinfra --key-prompt$/)
  await h.type(asked, KEY)
  assert.deepEqual(inUse(h), ['https://api.deepinfra.com/v1/openai'])

  resetKeepingAnswers(h.home, Date.now(), false)
  const again = await h.agent()
  wentOn(again)
  assert.match(again.data.message, /^Kovo uses the DeepInfra key that an earlier install saved\./)
  assert.equal(h.models.length, 1)
})

test('an unknown provider, a region it does not have, and a "later" beside it are refused', async t => {
  const h = withProviders(t, harness(t))
  for (const [args, said] of [
    [['--model-provider', 'nobody'], /openrouter, deepinfra, fireworks, together, parasail/],
    [['--model-provider', 'deepinfra', '--model-region', 'us'], /fireworks or together/],
    [['--model-provider', 'together', '--model-region', 'eu'], /us or any/],
    [['--model-region', 'us'], /fireworks or together/],
    [['--model-provider', 'together', '--skip-model-key'], /--skip-model-key/],
  ]) {
    const out = await h.agent(...args)
    assert.equal(out.envelope.status, 'usage')
    assert.match(out.data.message, said)
  }
  assert.ok(!existsSync(h.stateFile))
})

test('a scan says what the provider in use answered when the money is gone, and nothing of one switched off', async () => {
  const health = error => ({ keyHealth: { state: 'no_credit', error, at: 1 } })
  const said = {
    listModels: [
      { providerId: 'a', enabled: true },
      { providerId: 'b', enabled: false },
      { providerId: 'c', enabled: true },
    ],
    listProviders: [
      { id: 'a', name: 'DeepInfra', ...health(POOR_SAYS) },
      { id: 'b', name: 'OpenRouter', ...health('Old.') },
      { id: 'c', name: 'Together', keyHealth: { state: 'ok' } },
    ],
  }
  const request = async url => {
    const result = said[NAMES.get(new URL(url).pathname.replace('/_serverFn/', ''))]
    return { status: 200, headers: {}, text: JSON.stringify(encodePayload({ result }).t) }
  }
  const at = 'http://127.0.0.1:8000'
  const conn = { url: at, origin: at, token: 'b'.repeat(64) }
  const ctx = { env: {}, err: () => {}, request }
  assert.equal(
    await refusedCalls(ctx, conn),
    `DeepInfra refused Kovo's last call to the AI model: ${POOR_SAYS}`,
  )
  said.listProviders[0].keyHealth = { state: 'unreadable', error: 'The saved key is gone.' }
  assert.equal(await refusedCalls(ctx, conn), 'DeepInfra: The saved key is gone.')
  const older = { ...ctx, request: async () => ({ status: 404, headers: {}, text: 'no' }) }
  assert.equal(await refusedCalls(older, conn), '')
})

const GONE = {
  state: 'unreadable',
  error: 'The saved API key is gone, as after a power cut. Enter it again in Settings > Providers.',
}
const NOT_TAKEN = { state: 'rejected', error: 'HTTP 401: no such key', at: 1 }
const commandsOf = ({ envelope }) => envelope.remediation.map(({ command }) => command)
const warned = ({ envelope }) =>
  envelope.warnings.filter(({ code }) => code === 'model_key_lost').map(({ message }) => message)

/** Setup is finished with one key, or two, and the server says `fault` of the first. */
async function finishedWith(t, fault, more = {}) {
  const h = withProviders(t, harness(t), more)
  const done = await h.pipe(KEY, '--app-current')
  assert.equal(done.data.complete, true, done.stdout)
  h.faults.set(h.models[0].id, fault)
  return h
}

for (const [what, fault, said, stays] of [
  ['gone', GONE, `OpenRouter: ${GONE.error}`, 'stays in Kovo, switched off.'],
  [
    'refused',
    NOT_TAKEN,
    `OpenRouter refused Kovo's last call to the AI model: ${NOT_TAKEN.error}.`,
    'stays in Kovo with the key, switched off. You can switch it on again',
  ],
])
  test(`a key that is ${what}: status names it, setup asks for a new one by itself, and says what became of the old model`, async t => {
    const h = await finishedWith(t, fault)
    const status = await h.status()
    assert.equal(status.data.complete, false, status.stdout)
    assert.ok(status.data.message.startsWith(`Setup is not complete. ${said} `), status.stdout)
    assert.deepEqual(status.data.next, {
      ...{ kind: 'run', step: 'model_key' },
      command: 'kovo setup --json',
    })
    assert.deepEqual(status.data.modelKey, { kind: 'missing' })
    const [signIn, typed] = commandsOf(status)
    assert.equal(signIn, 'kovo setup --json')
    assert.match(typed, /kovo setup --key-prompt$/)
    assert.deepEqual(warned(status), [])

    const asked = await h.agent()
    assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
    assert.ok(asked.data.message.includes(said), asked.stdout)
    assert.deepEqual([asked.data.complete, asked.data.next.step], [false, 'model_key'])
    assert.equal(asked.data.modelKey.kind, 'missing')

    const done = await h.pipe(SECOND)
    assert.equal(done.data.complete, true, done.stdout)
    assert.ok(done.data.message.includes(`"OpenRouter DeepSeek V4.1 Flash" ${stays}`), done.stdout)
    assert.equal(done.data.message.includes('You can switch'), fault !== GONE)
    assert.deepEqual(
      h.models.map(({ enabled }) => enabled),
      [false, true],
    )
    for (const out of [await h.status(), await h.agent()]) {
      assert.equal(out.data.complete, true, out.stdout)
      assert.ok(
        !out.stdout.includes(fault.error),
        'of a model that is switched off nothing is said',
      )
    }
  })

test('a lost key: a person reads how to type a new one, "later" is heard, and one in the environment is taken again', async t => {
  const h = await finishedWith(t, GONE)
  const read = (await h.run(['status'])).stdout
  assert.match(read, /\(kovo setup --json\)\n {2}Or the user .*kovo setup --key-prompt\)/)
  const later = await h.agent('--skip-model-key')
  assert.equal(later.data.complete, true, later.stdout)
  for (const out of [later, await h.status()]) {
    assert.equal(out.data.complete, true, out.stdout)
    assert.match(warned(out)[0], /is gone.* For a new key: `kovo setup --json --model-key`\.$/)
  }

  const env = { OPENROUTER_API_KEY: KEY }
  for (const [fault, count] of [
    [GONE, 2],
    [NOT_TAKEN, 1],
  ]) {
    const own = withProviders(t, harness(t), { env })
    assert.equal((await own.agent('--app-current')).data.complete, true)
    own.faults.set(own.models[0].id, fault)
    assert.equal((await own.agent()).data.complete, count === 2)
    assert.equal(own.models.length, count)
  }
})

test('one of two keys is lost: while the other is in use setup stays complete, and only a model that is switched on is named', async t => {
  for (const fault of [GONE, NOT_TAKEN]) {
    const h = await finishedWith(t, fault)
    const other = { name: 'Mine', endpoint: 'https://models.example.test/v1', model: 'mine' }
    h.models.push({ id: 'own', providerId: 'p-own', enabled: true, ...other })
    for (const out of [await h.status(), await h.agent()]) {
      assert.equal(out.data.complete, true, out.stdout)
      const [named, ...more] = warned(out)
      assert.match(named, /^OpenRouter.* Kovo goes on with its other AI model\. For a new key: `/)
      assert.deepEqual([out.data.modelKey.kind, more], ['saved', []])
    }
    assert.equal((await h.agent('--model-key')).envelope.status, 'needs_human')

    // The other way round: the one that the user added. Only the dashboard can change that.
    h.faults.clear()
    h.faults.set('own', fault)
    assert.match(
      warned(await h.status())[0],
      /^Mine.* in the dashboard, under Settings, Providers\.$/,
    )
    h.models.at(-1).enabled = false
    assert.deepEqual(warned(await h.status()), [])
  }
})

test('a browser sign-in after a lost key is taken up by the next plain call, which switches the old model off', async t => {
  const h = await finishedWith(t, GONE)
  const { profileName: name, model } = h.model
  const endpoint = 'https://openrouter.ai/api/v1'
  h.models.push({ id: 'profile', providerId: 'p-new', name, model, endpoint, enabled: true })
  const { kind: _, ...profile } = h.model
  const report = { kind: 'saved', pid: process.pid, sink: 'save', profile }
  mkdirSync(runDir(h.home), { recursive: true })
  writeFileSync(join(runDir(h.home), 'openrouter-signin.json'), JSON.stringify(report))
  h.setup.browserSignIn = async () => h.model
  const out = await h.agent()
  assert.equal(out.data.complete, true, out.stdout)
  assert.match(out.data.message, /stays in Kovo, switched off\./)
  assert.deepEqual(warned(out), [])
  assert.deepEqual(
    h.models.map(({ enabled }) => enabled),
    [false, true],
  )
})

test('no money left, and a server that does not say how its keys are, leave status and setup as they were', async t => {
  const h = await finishedWith(t, { state: 'no_credit', error: POOR_SAYS, at: 1 })
  const silent = async () => {
    throw new CliError('Cannot reach Kovo.')
  }
  const complete = async () => {
    for (const out of [await h.status(), await h.agent()]) {
      assert.equal(out.data.complete, true, out.stdout)
      assert.deepEqual([warned(out), out.data.modelKey.kind], [[], 'saved'])
      assert.ok(!out.stdout.includes(POOR_SAYS))
    }
  }
  await complete()
  h.faults.set(h.models[0].id, GONE)
  h.setup.listSavedKeys = silent
  await complete()
})

test('a key of before that is lost is not gone back to, after a reinstall or a change of provider', async t => {
  const h = await finishedWith(t, GONE)
  await h.pipe(SECOND, '--model-provider', 'deepinfra')
  const back = await h.agent('--model-provider', 'openrouter')
  assert.equal(back.envelope.status, 'needs_human', back.stdout)
  assert.deepEqual(inUse(h), ['https://api.deepinfra.com/v1/openai'])

  const again = await finishedWith(t, GONE)
  resetKeepingAnswers(again.home, Date.now(), false)
  const asked = await again.agent()
  assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
  assert.doesNotMatch(asked.data.message, /Kovo uses the OpenRouter key/)
})

test('the hidden prompt names the provider, and no background process gets a key', async () => {
  const written = []
  const input = {
    isTTY: true,
    setRawMode: () => {},
    pause: () => {},
    removeListener: () => {},
    on: (_event, listen) => queueMicrotask(() => listen(`${KEY}\r`)),
    resume: () => {},
  }
  const output = { write: text => void written.push(text) }
  const place = { provider: 'together', region: 'any' }
  assert.deepEqual(await promptOpenRouterKey({ input, output, place }), { kind: 'key', key: KEY })
  assert.equal(written[0], 'Together key: ')

  const variables = MODEL_PROVIDERS.flatMap(provider => provider.variables)
  const env = { ...Object.fromEntries(variables.map(variable => [variable, KEY])), PATH: '/bin' }
  let child
  const spawn = (_program, _args, options) => {
    child = options.env
    return { pid: 7, unref: () => {} }
  }
  const ports = { platform: 'linux', execPath: 'node', cwd: () => '/', spawn, spawnSync: spawn }
  startDetachedNode({ entry: 'x.mjs', payload: {}, env }, ports)
  assert.deepEqual(child, { PATH: '/bin' })
})

// What the user has set for the hosts of a saved model, with the real model functions of the server behind setup.

const ROUTING = { order: ['host-b', 'host-a'], only: ['host-a', 'host-b'], allow_fallbacks: false }
const DEFAULTS = { region: 'any', retention: 'none', providerRouting: null }
/** What the user has set, each once. */
const SET = {
  'hosts in the US': { ...DEFAULTS, region: 'us' },
  'hosts in the EU': { ...DEFAULTS, region: 'eu' },
  'prompt storage': { ...DEFAULTS, retention: 'allowed' },
  'single hosts': { ...DEFAULTS, providerRouting: ROUTING },
  everything: { region: 'eu', retention: 'allowed', providerRouting: ROUTING },
}
/** The ways of a second key into Kovo, one for each caller of `saveOpenRouter`. */
const WAYS = {
  'that is typed or piped': h => h.pipe(NEXT),
  'from the environment': h => h.run(['--model-key'], { env: { OPENROUTER_API_KEY: NEXT } }),
  'from the browser sign-in': async h => {
    assert.equal((await h.signIn()).kind, 'saved')
    return h.run([])
  },
}
const LOST = /so what you set for the AI model does not hold there/
const done = out => assert.equal(out.data.complete, true, out.stdout)
const away = async (h, ...args) =>
  done(await h.pipe(THIRD, '--model-provider', 'deepinfra', ...args))
const regionsOn = h => h.on().map(({ region }) => region)

for (const [what, limits] of Object.entries(SET))
  for (const [way, give] of Object.entries(WAYS))
    test(`${what}: a second OpenRouter key ${way} keeps what the user has set`, async t => {
      const h = await withModelServer(t)
      // The model of the profile does not matter, either, except for the choice of its hosts.
      await h.edit(
        h.own,
        limits.providerRouting ? limits : { ...limits, model: 'moonshotai/kimi-k2' },
      )
      const out = await give(h)
      assert.equal(h.all().length, 2, out.stdout)
      const saved = h.all().find(({ id }) => id !== h.own)
      assert.deepEqual([saved.enabled, limitsOf(saved)], [true, limits])
      assert.doesNotMatch(out.stdout, LOST)
      if (way !== 'from the browser sign-in') {
        done(out)
        assert.deepEqual(
          h.on(),
          [saved].map(({ id }) => h.find(id)),
        )
      }
    })

for (const [what, limits] of Object.entries(SET))
  for (const [way, back] of Object.entries({
    'a new key': h => h.pipe(NEXT, '--model-provider', 'openrouter'),
    'the browser sign-in': async h => {
      await h.run(['--model-provider', 'openrouter'])
      await h.signIn()
      h.setup.browserSignIn = undefined
      return h.run([])
    },
    'no new key': h => h.run(['--model-provider', 'openrouter']),
  }))
    test(`${what}: away to another provider, and back with ${way}, keeps what the user has set`, async t => {
      const h = await withModelServer(t)
      await h.edit(h.own, limits)
      // Three more there, with other limits: unused ones, one that is renamed while away, and one added as off then.
      const other = { region: limits.region === 'us' ? 'eu' : 'us' }
      const unused = await h.add(h.own, { name: 'Unused', enabled: false, ...other })
      await away(h)
      await h.edit(unused, { name: 'Renamed' })
      await h.add(h.own, { name: 'Added while away', enabled: false, priority: 900, ...other })
      const out = await back(h)
      done(out)
      assert.deepEqual(h.on().map(limitsOf), [limits], out.stdout)
      assert.equal(h.on()[0].id === h.own, way === 'no new key')
      assert.doesNotMatch(out.stdout, LOST)
    })

test('away and back, both ways: the model the user had put in the place of that of setup counts', async t => {
  for (const give of [
    h => h.pipe(NEXT, '--model-provider', 'openrouter'),
    h => h.run(['--model-provider', 'openrouter']),
  ]) {
    const h = await withModelServer(t)
    const mine = await h.add(h.own, { name: 'Mine', region: 'eu' })
    h.toggle(h.own, false)
    await away(h)
    assert.deepEqual(h.state().usedModels, { openrouter: mine })
    // The one of setup was changed last.
    await h.edit(h.own, { name: 'Renamed' })
    done(await give(h))
    assert.deepEqual(regionsOn(h), ['eu'])
  }
})

test('away and back without a note of the model, or when it was deleted: the one of setup counts', async t => {
  for (const forget of [
    h => {
      const { usedModels: _, ...older } = h.state()
      writeFileSync(h.stateFile, JSON.stringify(older))
    },
    (h, id) => h.store.modelProfileRows.delete(id),
  ]) {
    const h = await withModelServer(t)
    await h.edit(h.own, { region: 'eu' })
    const mine = await h.add(h.own, { name: 'Mine', model: 'mine/model', region: 'us' })
    h.toggle(h.own, false)
    await away(h)
    forget(h, mine)
    done(await h.pipe(NEXT, '--model-provider', 'openrouter'))
    assert.deepEqual(regionsOn(h), ['eu'])
  }
})

test('a model that the user added and ranked first is not the one a second key replaces, and stays on', async t => {
  const h = await withModelServer(t)
  await h.edit(h.own, { region: 'eu' })
  const other = { model: 'moonshotai/kimi-k2', region: 'us', priority: 900 }
  const mine = await h.add(h.own, { name: 'Mine', ...other })
  const out = await h.pipe(NEXT)
  done(out)
  assert.deepEqual(regionsOn(h), ['us', 'eu'], out.stdout)
  assert.deepEqual([h.find(mine).enabled, h.find(h.own).enabled], [true, false])
})

const FLASH = 'deepseek/deepseek-v4.1-flash-'
const DEEPINFRA = ['--model-provider', 'deepinfra']
const modelsOn = h => h.on().map(({ model }) => model)
const pricesOf = ({ inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok }) => [
  inputCostPerMtok,
  cachedInputCostPerMtok,
  outputCostPerMtok,
]

test('a new Kovo gets the newest model at OpenRouter with its prices, and the one of always at another provider', async t => {
  const h = await withModelServer(t)
  assert.deepEqual(modelsOn(h), [`${FLASH}1214`])
  const { contextWindow } = h.find(h.own)
  assert.deepEqual([...pricesOf(h.find(h.own)), contextWindow], [0.15, 0.003, 0.6, 1_048_576])
  assert.equal(h.state().steps.model_key.details.model, `${FLASH}1214`)

  const other = await withModelServer(t, DEEPINFRA)
  assert.deepEqual(modelsOn(other), ['deepseek-ai/DeepSeek-V4.1-Flash-1017'])
})

test('a second key keeps the newest model for whoever was set up with it, and 1017 for everybody else', async t => {
  for (const [way, give] of Object.entries(WAYS)) {
    const h = await withModelServer(t)
    await give(h)
    const added = h.all().find(({ id }) => id !== h.own)
    assert.deepEqual([added.model, added.enabled], [`${FLASH}1214`, true], way)
    assert.deepEqual(pricesOf(added), [0.15, 0.003, 0.6])

    // As a Kovo of before had set it up, and a newest one that the user has added.
    const older = await withModelServer(t)
    await older.edit(older.own, { model: `${FLASH}1017` })
    const mine = await older.add(older.own, { name: 'Mine', model: `${FLASH}1214`, enabled: false })
    await give(older)
    const next = older.all().find(({ id }) => id !== older.own && id !== mine)
    assert.deepEqual([next.model, older.find(mine).enabled], [`${FLASH}1017`, false], way)
  }
})

test('away to another provider and back without a new key: the newest model again, as the user left it', async t => {
  const h = await withModelServer(t)
  await h.edit(h.own, { name: 'Renamed', region: 'us' })
  done(await h.pipe(THIRD, ...DEEPINFRA))
  // The one gap: there it is the model of always, and setup names it.
  assert.deepEqual(modelsOn(h), ['deepseek-ai/DeepSeek-V4.1-Flash-1017'])
  done(await h.run(['--model-provider', 'openrouter']))
  const [back, ...more] = h.on()
  assert.deepEqual([back.id, back.name, back.region, more], [h.own, 'Renamed', 'us', []])
  assert.deepEqual(pricesOf(back), [0.15, 0.003, 0.6])
  // A new region takes no prices away.
  await h.edit(h.own, { region: 'eu' })
  assert.deepEqual(pricesOf(h.find(h.own)), [0.15, 0.003, 0.6])
})

const KIMI = { name: 'Mine', model: 'moonshotai/kimi-k2' }
const added = (h, ...known) => h.all().find(({ id }) => !known.includes(id))

test('--reset and a new key, without a model of the user', async t => {
  const h = await withModelServer(t)
  const { model } = h.find(h.own)
  await h.edit(h.own, { region: 'eu' })
  await h.run(['--reset', '--app-current'])
  done(await h.pipe(NEXT))
  const next = added(h, h.own)
  assert.deepEqual([h.find(h.own).enabled, next.model, next.region], [false, model, 'eu'])
})

test('--reset and a new key, with one model of the user: the old key is switched off', async t => {
  const h = await withModelServer(t)
  const mine = await h.add(h.own, KIMI)
  await h.run(['--reset', '--app-current'])
  const out = await h.pipe(NEXT)
  done(out)
  assert.equal(h.find(h.own).enabled, false, out.data.message)
  assert.equal(h.find(mine).enabled, true)
})

test('--reset and a new key, with one model of the user: the AI model stays the same', async t => {
  const h = await withModelServer(t)
  const { model } = h.find(h.own)
  const mine = await h.add(h.own, KIMI)
  await h.run(['--reset', '--app-current'])
  done(await h.pipe(NEXT))
  assert.equal(added(h, h.own, mine).model, model)
})

test('--reset and a new key, with a model of the user ranked first: the limit to the EU holds', async t => {
  const h = await withModelServer(t)
  await h.edit(h.own, { region: 'eu' })
  const mine = await h.add(h.own, { ...KIMI, priority: 900 })
  await h.run(['--reset', '--app-current'])
  const out = await h.pipe(NEXT)
  done(out)
  assert.equal(added(h, h.own, mine).region, 'eu', out.data.message)
})

test('--reset, another provider and back without a key: the model of setup, not the one of the user', async t => {
  const h = await withModelServer(t)
  await h.add(h.own, { ...KIMI, priority: 900 })
  await h.run(['--reset', '--app-current'])
  done(await h.pipe(THIRD, ...DEEPINFRA))
  done(await h.run(['--model-provider', 'openrouter']))
  assert.deepEqual(
    h.on().map(({ id }) => id),
    [h.own],
  )
})

test('reinstall while the key is refused and a model of the user works: the next key switches the refused one off', async t => {
  const h = await withModelServer(t)
  const mine = await h.add(h.own, { ...KIMI, key: THIRD })
  h.loseKey(h.own)
  resetKeepingAnswers(h.home, Date.now(), false)
  done(await h.run(['--app-current']))
  assert.equal(h.state().steps.model_key.details.profileId, mine)
  const out = await h.pipe(NEXT)
  assert.equal(h.find(h.own).enabled, false, out.data.message)
})

test('the user has gone over to 1017 in the dashboard: a new key keeps that, and takes its place', async t => {
  const h = await withModelServer(t)
  const model = 'deepseek/deepseek-v4.1-flash-1017'
  const mine = await h.add(h.own, { name: 'Mine', model })
  h.toggle(h.own, false)
  done(await h.pipe(NEXT))
  assert.deepEqual(
    h.on().map(one => one.model),
    [model],
  )
  assert.equal(h.find(mine).enabled, false)
})

test('the user deletes the model of setup and adds the same one again: the next key keeps it, and takes its place', async t => {
  const h = await withModelServer(t)
  const { model } = h.find(h.own)
  await h.add(h.own, KIMI)
  const again = await h.add(h.own, { name: 'Again' })
  h.remove(h.own)
  done(await h.pipe(NEXT))
  const [next] = h.on().filter(one => one.model !== KIMI.model)
  assert.deepEqual([next.model, h.find(again).enabled], [model, false])
})

test('set up by an older Kovo, with the newest model added by the user: a new key changes nothing but the key of 1017', async t => {
  for (const isOff of [false, true]) {
    const h = await withModelServer(t)
    await h.edit(h.own, { model: `${FLASH}1017`, region: 'eu' })
    const mine = await h.add(h.own, { name: 'Mine', model: `${FLASH}1214`, priority: 900 })
    // Then the one in use sets the region.
    if (isOff) h.toggle(h.own, false)
    const before = h.find(mine)
    done(await h.pipe(NEXT))
    const next = added(h, h.own, mine)
    assert.deepEqual(
      [next.model, next.region, next.enabled],
      [`${FLASH}1017`, isOff ? 'any' : 'eu', true],
    )
    assert.deepEqual([h.find(mine), h.find(h.own).enabled], [before, false])
  }
})

/** Kovo as an older one has set it up (1017), and a 1214 with a key of its own that the user has added in the dashboard. */
async function setUpByOlder(t, limits, mineIs) {
  const h = await withModelServer(t)
  await h.edit(h.own, { model: `${FLASH}1017`, ...limits })
  const state = h.state()
  state.steps.model_key.details.model = `${FLASH}1017`
  writeFileSync(h.stateFile, JSON.stringify(state))
  assert.equal(h.state().steps.model_key.details.model, `${FLASH}1017`)
  const mine = await h.add(h.own, { name: 'Mine', model: `${FLASH}1214`, key: THIRD, ...mineIs })
  return { h, mine }
}

test('set up by an older Kovo, a 1214 of the user ranked first, --reset: the new 1017 does not take prompt storage from the 1214', async t => {
  const { h, mine } = await setUpByOlder(t, {}, { priority: 900, retention: 'allowed' })
  await h.run(['--reset', '--app-current'])
  done(await h.pipe(NEXT))
  const next = added(h, h.own, mine)
  assert.deepEqual([next.model, next.retention], [`${FLASH}1017`, 'none'])
})

test('set up by an older Kovo, --reset, another provider and back without a key: the 1017 limited to the EU, not the 1214', async t => {
  const { h } = await setUpByOlder(t, { region: 'eu' }, { priority: 900 })
  await h.run(['--reset', '--app-current'])
  done(await h.pipe(THIRD, ...DEEPINFRA))
  done(await h.run(['--model-provider', 'openrouter']))
  assert.deepEqual(
    h.on().map(({ id, region }) => [id, region]),
    [[h.own, 'eu']],
  )
})

test('set up by an older Kovo, another provider, --reset and back with a new key: the limit to the EU holds', async t => {
  const { h, mine } = await setUpByOlder(t, { region: 'eu' }, { priority: 900 })
  done(await h.pipe(THIRD, ...DEEPINFRA))
  await h.run(['--reset', '--app-current'])
  done(await h.pipe(NEXT, '--model-provider', 'openrouter'))
  const next = h.on().find(({ id }) => id !== mine)
  assert.deepEqual([next.model, next.region], [`${FLASH}1017`, 'eu'])
})

test('set up by an older Kovo, the 1017 switched off for the 1214 of the user, --reset and a new key: the 1214 stays on', async t => {
  const { h, mine } = await setUpByOlder(t, {}, {})
  h.toggle(h.own, false)
  await h.run(['--reset', '--app-current'])
  done(await h.pipe(NEXT))
  assert.deepEqual([h.find(mine).enabled, added(h, h.own, mine).model], [true, `${FLASH}1017`])
})

test('after a reinstall, and after a no to the kept key, a new key keeps the region of the model before', async t => {
  for (const no of [false, true]) {
    const h = await withModelServer(t)
    await h.edit(h.own, { region: 'eu', model: 'moonshotai/kimi-k2' })
    resetKeepingAnswers(h.home, Date.now(), false)
    if (no) await h.run(['--found-key', 'no'])
    const out = await h.pipe(NEXT)
    assert.deepEqual(regionsOn(h), ['eu'], out.stdout)
    assert.equal(h.find(h.own).enabled, false)
  }
})

test('a new key in place of one that the provider refuses keeps region, storage and hosts, at once and after a change', async t => {
  for (const isAway of [false, true]) {
    const h = await withModelServer(t)
    await h.edit(h.own, SET.everything)
    // One that works, with other hosts: without the key of the one in use a new key is asked for, all the same.
    await h.add(h.own, { name: 'Other', region: 'us', enabled: false, key: THIRD })
    if (isAway) await away(h)
    h.loseKey(h.own)
    const asked = await h.run(isAway ? ['--model-provider', 'openrouter'] : [])
    assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
    if (!isAway) assert.match(asked.data.message, /openrouter\.ai refused Kovo's last call/)
    done(await h.pipe(NEXT))
    assert.deepEqual(h.on().map(limitsOf), [SET.everything])
  }
})

for (const [what, limits, to, said, region] of [
  ['the EU', { region: 'eu' }, 'deepinfra', 'DeepInfra has no choice of hosts in the EU,', 'any'],
  ['the EU', { region: 'eu' }, 'fireworks', 'Fireworks has no choice of hosts in the EU,', 'any'],
  [
    'the US',
    { region: 'us' },
    'parasail',
    'Parasail has no choice of hosts in the United States,',
    'any',
  ],
  ['the US', { region: 'us' }, 'together', null, 'us'],
  [
    'single hosts',
    { providerRouting: ROUTING },
    'together',
    'Together has no choice of single hosts,',
    'any',
  ],
  [
    'both',
    SET.everything,
    'deepinfra',
    'DeepInfra has no choice of hosts in the EU or of single hosts,',
    'any',
  ],
  ['nothing', {}, 'deepinfra', null, 'any'],
])
  test(`from OpenRouter with a limit to ${what} to ${to}: ${said ?? 'nothing is lost'}`, async t => {
    const h = await withModelServer(t)
    await h.edit(h.own, limits)
    const check = (out, change) => {
      done(out)
      assert.deepEqual(regionsOn(h), [region])
      assert.equal(out.data.message.split(LOST).length, said === null ? 1 : 2, out.data.message)
      if (said === null) return
      assert.ok(out.data.message.includes(said), out.data.message)
      const at = h.events.findIndex(event => event.includes(said))
      assert.ok(at !== -1 && at < h.events.indexOf(change), 'said before anything changes')
    }
    h.events.length = 0
    check(await h.pipe(NEXT, '--model-provider', to), 'saveModel')
    // The next key there has nothing more to lose.
    assert.doesNotMatch((await h.pipe(THIRD)).stdout, LOST)

    done(await h.run(['--model-provider', 'openrouter']))
    h.events.length = 0
    check(await h.run(['--model-provider', to]), 'toggleModelProfile')
  })

test('a region the user asks for now comes before the saved one, in this call and in the line for the key', async t => {
  const together = ['--model-provider', 'together']
  const h = await withModelServer(t, [...together, '--model-region', 'us'])
  assert.deepEqual(regionsOn(h), ['us'])
  done(await h.pipe(NEXT))
  assert.deepEqual(regionsOn(h), ['us'])
  done(await h.pipe(THIRD, '--model-region', 'any'))
  assert.deepEqual(regionsOn(h), ['any'])
  done(await h.pipe(NEXT, '--model-region', 'us'))
  assert.deepEqual(regionsOn(h), ['us'])

  await away(h)
  const asked = await h.run([...together, '--model-region', 'any', '--model-key'])
  assert.match(
    asked.envelope.remediation[0].command,
    /--model-provider together --model-region any --key-prompt$/,
  )
  done(await h.pipe(THIRD, ...together))
  assert.deepEqual(regionsOn(h), ['us'], 'without a word the saved one stays')
  await away(h)
  done(await h.pipe(THIRD, ...together, '--model-region', 'any'))
  assert.deepEqual(regionsOn(h), ['any'])
})

test('a region changed in the dashboard is kept, also on the way back, and is no change of provider', async t => {
  const h = await withModelServer(t, ['--model-provider', 'together'])
  await h.edit(h.own, { region: 'us' })
  const mine = await h.add(h.own, { name: 'Mine', model: 'mine' })
  const out = await h.pipe(NEXT)
  done(out)
  assert.deepEqual(regionsOn(h), ['us', 'any'])
  assert.ok(h.find(mine).enabled, out.data.message)
  assert.doesNotMatch(out.data.message, /Kovo uses Together/)
  assert.equal(h.state().steps.model_key.details.region, 'us')

  await away(h)
  const back = await h.run(['--model-provider', 'together'])
  assert.match(back.data.message, /Kovo uses Together in the United States now\./)
  assert.deepEqual(regionsOn(h), ['us'])
})

test('a server that does not say in which region a model may run gets no key, and the key is kept for the next call', async t => {
  const { listModels } = (await withModelServer(t)).answers
  assert.equal(listModels().length, 1)
  for (const older of [
    models => models.map(({ region: _, ...model }) => model),
    () => assert.fail('Unknown function.'),
    () => null,
  ]) {
    const h = await withModelServer(t)
    await h.edit(h.own, { region: 'eu' })
    const { listModels: now } = h.answers
    h.answers.listModels = () => older(now())
    h.events.length = 0
    const out = await h.pipe(NEXT)
    assert.equal(out.envelope.status, 'error', out.stdout)
    assert.ok(!h.events.includes('saveModel'))
    assert.ok(existsSync(pendingKeyFile(h.home)))
    h.answers.listModels = now
    done(await h.run([]))
    assert.deepEqual(regionsOn(h), ['eu'])
  }
})

// No region widens without a word: whichever way setup goes over to another key or model.

const TOGETHER = ['--model-provider', 'together']
const OPENROUTER = ['--model-provider', 'openrouter']
/** The sentence `said` was there before the server changed anything. */
const saidFirst = (h, said) => {
  const changes = h.events.findIndex(event => ['saveModel', 'toggleModelProfile'].includes(event))
  const at = h.events.findIndex(event => said.test(event))
  assert.ok(at !== -1 && at < changes, `${said}: ${h.events.join(' | ')}`)
}

test('the region of the next model, for each region before, at its provider, offered and asked', () => {
  const [US, NO_REGION] = ['together', 'deepinfra']
  // In use | at the new provider | also switched off | new provider | expected; `!`: and setup says what is lost.
  // EU, US, SG: the address fixes that region, and the model itself says `any`.
  const rows = `
    any - - openrouter any | any - - together any | any - - deepinfra any
    any any - openrouter any | any any - together any | any any - deepinfra any
    any us - openrouter us | any us - together us | any eu - openrouter eu
    us - - openrouter us | us - - together us | us - - deepinfra any!
    us any - openrouter us | us any - together us | us any - deepinfra any!
    us us - openrouter us | us us - together us | us eu - openrouter us
    eu - - openrouter eu | eu - - together any! | eu - - deepinfra any!
    eu any - openrouter eu | eu any - together any! | eu any - deepinfra any!
    eu us - openrouter eu | eu us - together us! | eu eu - openrouter eu
    any - us openrouter us | any - us together us | any - us deepinfra any!
    any - eu openrouter eu | any - eu together any! | any - eu deepinfra any!
    us - eu openrouter us | us - eu together us | us - eu deepinfra any!
    eu - us openrouter eu | eu - us together us! | eu - us deepinfra any!
    any us eu openrouter us | any any eu openrouter eu | any any us together us
    EU - - openrouter eu | EU - - together any! | EU - - deepinfra any! | EU us - together us!
    US - - openrouter us | US - - together us | US - - deepinfra any! | SG - - openrouter any!
    any EU - openrouter eu | us EU - openrouter us | any US - together us | any - EU openrouter eu`
    .split(/[\n|]/)
    .filter(row => row.trim() !== '')
    .map(row => row.trim().split(' '))
  assert.equal(rows.length, 54)
  for (const [used, there, other, provider, expected] of rows) {
    const { endpoint, model } = MODEL_PROVIDERS.find(({ id }) => id === provider)
    const at = (region, address) =>
      region === region.toLowerCase()
        ? { endpoint: address, region }
        : {
            endpoint:
              address === 'https://api.together.ai/v1'
                ? 'https://us-api.together.ai/v1'
                : `https://${region.toLowerCase()}.openrouter.ai/api/v1`,
            region: 'any',
          }
    const elsewhere = 'https://models.example.test/v1'
    const saved = { id: 'there', model, enabled: false, ...at(there, endpoint) }
    const models = [
      { id: 'used', model: 'mine', enabled: true, ...at(used, elsewhere) },
      ...(there === '-' ? [] : [saved]),
      ...(other === '-'
        ? []
        : [{ id: 'other', model: 'mine', enabled: true, ...at(other, elsewhere) }]),
    ]
    const next = (region, asked) => {
      const place = { provider, region, ...asked }
      const state = { ...initialSetupState(0), modelProvider: place }
      return nextRegion(models, there === '-' ? undefined : saved, place, state)
    }
    const what = `${used} ${there} ${other} ${provider}`
    const { region, said } = next('any')
    assert.equal(`${region}${said === null ? '' : '!'}`, expected, what)
    assert.ok(
      used === 'any' || region === used.toLowerCase() || said !== null,
      `${what}: wider in silence`,
    )
    if (provider === NO_REGION) continue
    const wide = next('any', { isAsked: true })
    assert.equal(wide.region, 'any', what)
    const isLimited = [used, there, other].some(region => !['any', '-'].includes(region))
    assert.deepEqual([wide.said, wide.lifted !== null], [null, isLimited], what)
    if (isLimited)
      assert.match(
        wide.lifted,
        /^The AI model is not limited to hosts in the .+ any more, as you asked\.$/,
      )
    if (provider === US)
      assert.deepEqual(
        next('us', { isAsked: true }),
        { region: 'us', said: null, lifted: null },
        what,
      )
  }
})

for (const [way, go] of Object.entries({
  'a new key': (h, to) => h.pipe(THIRD, ...to),
  'no new key': (h, to) => h.run(to),
})) {
  test(`to an older model with ${way}: the region limit of the model in use goes with it`, async t => {
    const h = await withModelServer(t, TOGETHER)
    done(await h.pipe(NEXT, ...OPENROUTER))
    await h.edit(h.on()[0].id, { region: 'us' })
    const out = await go(h, TOGETHER)
    done(out)
    assert.deepEqual(regionsOn(h), ['us'])
    assert.match(out.data.message, /Kovo uses Together in the United States now\./)
    assert.equal(h.state().steps.model_key.details.region, 'us')
  })

  test(`to an older model with ${way}: a region the user had asked for goes with it`, async t => {
    const h = await withModelServer(t)
    done(await h.pipe(NEXT, ...TOGETHER, '--model-region', 'us'))
    done(await go(h, OPENROUTER))
    assert.deepEqual(regionsOn(h), ['us'])
  })

  test(`with ${way} after a switch in the dashboard: the model that is on counts, not the one setup has noted`, async t => {
    const h = await withModelServer(t, TOGETHER)
    done(await h.pipe(NEXT, '--model-provider', 'deepinfra'))
    const [{ id: deepinfra }] = h.on()
    const { endpoint, model, protocol } = MODEL_PROVIDERS[0]
    const like = { endpoint, model, protocol, key: FIRST }
    await h.add(h.own, { name: 'EU', ...like, region: 'eu' })
    h.toggle(deepinfra, false)
    h.events.length = 0
    const out = await go(h, TOGETHER)
    done(out)
    assert.deepEqual(regionsOn(h), ['any'])
    assert.match(out.data.message, /Together has no choice of hosts in the EU,/)
    saidFirst(h, /hosts in the EU/)
  })
}

test('after `--reset` the model that is on gives a new key its limits, not an older one there', async t => {
  const h = await withModelServer(t, TOGETHER)
  await h.edit(h.own, { retention: 'allowed' })
  done(await h.pipe(NEXT, ...TOGETHER, '--model-region', 'us'))
  await h.edit(h.on()[0].id, { retention: 'none' })
  await h.pipe(THIRD, '--reset', '--app-current', ...TOGETHER)
  assert.equal(h.all().length, 3)
  assert.deepEqual(h.on().map(limitsOf), [{ ...DEFAULTS, region: 'us' }])
})

test('the model of setup is deleted: a new key keeps the region of the one the user added', async t => {
  const h = await withModelServer(t, TOGETHER)
  const mine = await h.add(h.own, { name: 'Mine', region: 'us' })
  h.remove(h.own)
  done(await h.pipe(THIRD))
  assert.deepEqual(regionsOn(h), ['us'])
  assert.equal(h.find(mine).enabled, false)
})

for (const [what, change] of [
  ['deleted', () => {}],
  ['deleted before a reinstall', h => resetKeepingAnswers(h.home, Date.now(), false)],
])
  test(`the model in the US is ${what}, and an unused one without a limit is left: the next key stays in the US`, async t => {
    for (const to of [[], OPENROUTER]) {
      const h = await withModelServer(t, TOGETHER)
      done(await h.pipe(SECOND, '--model-region', 'us'))
      h.remove(h.on()[0].id)
      change(h)
      const out = await h.pipe(THIRD, ...to)
      assert.equal(out.data.modelKey.kind, 'saved', out.stdout)
      assert.deepEqual(regionsOn(h), ['us'])
    }
    const h = await withModelServer(t, TOGETHER)
    done(await h.pipe(SECOND, '--model-region', 'us'))
    h.remove(h.on()[0].id)
    change(h)
    h.events.length = 0
    const out = await h.pipe(THIRD, '--model-provider', 'deepinfra')
    assert.equal(out.data.modelKey.kind, 'saved', out.stdout)
    assert.match(
      `${out.data.message} ${h.events.join(' ')}`,
      /DeepInfra has no choice of hosts in the United States,/,
    )
    saidFirst(h, /hosts in the United States/)
  })

for (const [what, change] of [
  ['is deleted', h => h.remove(h.own)],
  [
    'is deleted before a reinstall',
    h => {
      h.remove(h.own)
      resetKeepingAnswers(h.home, Date.now(), false)
    },
  ],
  ['has a refused key', h => h.loseKey(h.own)],
])
  test(`the user lifts the limit, the model ${what}, and the key comes in a later call: the limit stays lifted`, async t => {
    for (const give of [
      h => h.pipe(THIRD),
      h => h.run(['--model-key'], { env: { TOGETHER_API_KEY: THIRD } }),
    ]) {
      const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
      change(h)
      const asked = await h.run([...TOGETHER, '--model-region', 'any'])
      assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
      const out = await give(h)
      assert.deepEqual(regionsOn(h), ['any'], out.stdout)
    }
  })

test('another provider and back without a word about the region is no wish to lift the limit', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  h.remove(h.own)
  await h.run(['--model-provider', 'deepinfra'])
  await h.run(TOGETHER)
  await h.pipe(THIRD)
  assert.deepEqual(regionsOn(h), ['us'])
})

for (const [what, port] of [
  ['does not list its models', 'listModels'],
  ['does not answer the save', 'saveModel'],
])
  test(`the server ${what} once when a browser sign-in ends: the key is kept, and the next call saves it`, async t => {
    const h = await withModelServer(t)
    await h.edit(h.own, { region: 'eu' })
    h.loseKey(h.own)
    assert.equal((await h.run([])).envelope.status, 'needs_human')
    const answer = h.answers[port]
    h.answers[port] = () => assert.fail('socket hang up')
    const state = await h.signIn()
    h.answers[port] = answer
    assert.equal(state.kind, 'staged')
    h.setup.browserSignIn = undefined
    done(await h.run([]))
    assert.deepEqual([regionsOn(h), h.find(h.own).enabled], [['eu'], false])
    assert.equal(existsSync(pendingKeyFile(h.home)), false)
  })

test('a new key that is not saved, and a switch that fails: no word that Kovo uses the other provider now', async t => {
  const h = await withModelServer(t, ['--model-provider', 'deepinfra'])
  done(await h.pipe(SECOND, ...OPENROUTER))
  await h.edit(h.on()[0].id, { region: 'eu' })
  h.answers.toggleModelProfile = () => assert.fail('The server is busy.')
  const back = await h.run(['--model-provider', 'deepinfra'])
  h.answers.saveModel = () => assert.fail('HTTP 401: no such key')
  const refused = await h.pipe(THIRD, ...TOGETHER)
  for (const out of [back, refused]) {
    assert.deepEqual([out.data.complete, regionsOn(h)], [false, ['eu']], out.stdout)
    assert.doesNotMatch(out.data.message, /Kovo uses|from now on/)
  }
  assert.match(back.data.message, /Nothing was changed/)
  assert.match(refused.data.message, /could not save/)
})

test('the region the user asks for cannot be compared while the server does not list its models: no silent success', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  const { listModels } = h.answers
  for (const region of ['us', 'any']) {
    await h.edit(h.own, { region })
    h.answers.listModels = () => assert.fail('Busy.')
    const out = await h.run(['--model-region', 'us'])
    h.answers.listModels = listModels
    assert.equal(out.envelope.status, 'error', out.stdout)
    assert.equal(
      out.envelope.remediation[0].command,
      'kovo setup --model-region us --json',
      out.stdout,
    )
  }
  done(await h.run(['--model-region', 'us']))
  assert.deepEqual(regionsOn(h), ['us'])
})

test('the US model is deleted, and the sign-in page of an older Kovo saves a key without a limit: setup says so', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  h.remove(h.own)
  assert.equal((await h.run(OPENROUTER)).envelope.status, 'needs_human')
  const { saveModel } = h.answers
  h.answers.saveModel = ({ region: _, ...data }) => saveModel(data)
  const { said: _, ...older } = await h.signIn()
  h.answers.saveModel = saveModel
  writeFileSync(signInStatePath(h.home), JSON.stringify(older))
  h.setup.browserSignIn = undefined
  const out = await h.run([])
  done(out)
  assert.match(out.stdout, /is not limited to hosts in the United States,/)
})

test('a key that the sign-in page of an older Kovo saved without the limit in use: setup says so', async t => {
  const h = await withModelServer(t)
  await h.edit(h.own, { region: 'eu' })
  h.loseKey(h.own)
  assert.equal((await h.run([])).envelope.status, 'needs_human')
  const { saveModel } = h.answers
  h.answers.saveModel = ({ region: _, retention: __, providerRouting: ___, ...data }) =>
    saveModel(data)
  const { said: _, ...older } = await h.signIn()
  h.answers.saveModel = saveModel
  writeFileSync(signInStatePath(h.home), JSON.stringify(older))
  h.setup.browserSignIn = undefined
  const out = await h.run([])
  done(out)
  assert.deepEqual([h.find(h.own).enabled, regionsOn(h)], [false, ['any']])
  assert.match(`${out.data.message} ${h.events.join(' ')}`, /is not limited to hosts in the EU,/)
})

test('no model of setup yet, and the user added one in the EU: going to a provider without that choice says so', async t => {
  const h = await withModelServer(t)
  await h.add(h.own, { name: 'Mine', model: 'moonshotai/kimi-k2', region: 'eu' })
  h.remove(h.own)
  rmSync(h.stateFile)
  done(await h.run(['--skip-model-key', '--app-current']))
  h.events.length = 0
  done(await h.pipe(NEXT, '--model-provider', 'deepinfra'))
  saidFirst(h, /DeepInfra has no choice of hosts in the EU,/)
})

test('`--model-region` is compared with the model in use, which the dashboard has moved since', async t => {
  for (const [asked, moved] of [
    ['us', 'any'],
    ['any', 'us'],
  ]) {
    const h = await withModelServer(t, [...TOGETHER, '--model-region', asked])
    const mine = await h.add(h.own, { name: 'Mine', model: 'mine' })
    await h.edit(h.own, { region: moved })
    const out = await h.run(['--model-region', asked])
    done(out)
    assert.equal(h.find(h.own).region, asked)
    assert.ok(h.find(mine).enabled, 'no change of provider')
    assert.doesNotMatch(out.data.message, LOST)
    // Asked again, there is nothing to change.
    h.events.length = 0
    done(await h.run(['--model-region', asked]))
    assert.ok(!h.events.includes('saveModel'))
  }
})

for (const [what, first] of [
  ['OpenRouter', []],
  ['Together', TOGETHER],
])
  test(`from ${what}, a key for Together that waits: \`us\` of an older Kovo was asked for, \`any\` was not`, async t => {
    for (const [wish, line, moved] of [
      [['--model-region', 'us'], 'together us', 'any'],
      [[], 'together any', 'us'],
    ]) {
      const h = await withModelServer(t, first)
      await h.edit(h.own, { region: moved })
      const { saveOpenRouter: save } = h.setup
      // An outage while the key comes in.
      const outage = { kind: 'blocked', reason: 'No answer.', remediation: [], answered: false }
      h.setup.saveOpenRouter = async () => outage
      await h.pipe(NEXT, ...TOGETHER, ...wish)
      h.setup.saveOpenRouter = save
      const file = pendingKeyFile(h.home)
      const record = readFileSync(file, 'utf8')
      const head = record.split('\n', 1)[0]
      assert.equal(head, `${line} ${wish.length === 0 ? 'noted' : 'asked'}`)
      writeFileSync(file, record.replace(head, line))
      done(await h.run([]))
      assert.deepEqual(regionsOn(h), ['us'])
    }
  })

test('a region setup has only noted is no wish when the key waits: the one set in the dashboard since counts', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  await h.edit(h.own, { region: 'any' })
  done(await h.pipe(NEXT))
  assert.deepEqual(regionsOn(h), ['any'])
})

test('a key saved by the sign-in, or whose save got no answer, does not stay on beside the next one', async t => {
  const signedIn = await withModelServer(t)
  assert.equal((await signedIn.signIn()).kind, 'saved')
  done(await signedIn.pipe(THIRD))

  const cutOff = await withModelServer(t)
  const { saveModel: save } = cutOff.answers
  cutOff.answers.saveModel = async data => {
    await save(data)
    throw new Error('socket hang up')
  }
  await cutOff.pipe(NEXT)
  assert.equal(cutOff.on().length, 2)
  cutOff.answers.saveModel = save
  done(await cutOff.run([]))

  for (const h of [signedIn, cutOff]) assert.deepEqual([h.all().length, h.on().length], [3, 1])
})

for (const [way, give] of Object.entries({
  ...WAYS,
  'from the browser sign-in': async h => {
    await away(h)
    await h.run([...OPENROUTER, '--model-key'])
    await h.signIn()
    h.setup.browserSignIn = undefined
    return h.run([])
  },
}))
  test(`hosts chosen for another AI model are not used with a second key ${way}, and setup says so`, async t => {
    const h = await withModelServer(t)
    await h.edit(h.own, { ...SET.everything, model: 'moonshotai/kimi-k2' })
    h.events.length = 0
    const out = await give(h)
    done(out)
    assert.deepEqual(h.on().map(limitsOf), [{ ...SET.everything, providerRouting: null }])
    const said = /The single hosts you chose for moonshotai\/kimi-k2 are not used with the new key,/
    assert.match(out.data.message, said)
    // The sign-in saves in the background, so there the next call is the first that can say it.
    if (way !== 'from the browser sign-in') saidFirst(h, said)
  })

test('after a reinstall without the key of before, setup says that the other saved model has no region limit', async t => {
  for (const [region, isSaid] of [
    ['any', true],
    ['eu', false],
  ]) {
    const h = await withModelServer(t)
    await h.edit(h.own, { region: 'eu' })
    await h.add(h.own, { name: 'Other', key: THIRD, region })
    h.loseKey(h.own)
    resetKeepingAnswers(h.home, Date.now(), false)
    const out = await h.run([])
    assert.match(out.data.message, /Kovo uses the OpenRouter key that an earlier install saved/)
    assert.equal(/"Other" is not limited to hosts in the EU,/.test(out.data.message), isSaid)
  }
})

/** What the dashboard sends when the user changes the address of a model, with its key. */
const moveAddress = (h, endpoint) => {
  const { name, model, priority, protocol } = h.find(h.own)
  const at = { endpoint, protocol, key: FIRST }
  return h.answers.saveModel({ id: h.own, name, model, priority, enabled: true, ...at })
}

for (const [first, endpoint, region] of [
  [[], 'https://eu.openrouter.ai/api/v1', 'eu'],
  [TOGETHER, 'https://us-api.together.ai/v1', 'us'],
])
  test(`the user has set the address ${endpoint}: a new key keeps its region, also away and back`, async t => {
    const back = first.length === 0 ? OPENROUTER : first
    const h = await withModelServer(t, first)
    await moveAddress(h, endpoint)
    done(await h.pipe(NEXT))
    assert.deepEqual(regionsOn(h), [region])
    assert.equal(h.find(h.own).enabled, false)

    const without = await withModelServer(t, first)
    await moveAddress(without, endpoint)
    without.events.length = 0
    await away(without)
    saidFirst(without, /DeepInfra has no choice of hosts in the/)
    done(await without.run(back))
    assert.deepEqual(
      without.on().map(model => [model.id, model.endpoint]),
      [[without.own, endpoint]],
    )
  })

test('a saved model whose address fixes another region is not gone back to: a new key is needed', async t => {
  const h = await withModelServer(t)
  await moveAddress(h, 'https://eu.openrouter.ai/api/v1')
  done(await h.pipe(THIRD, ...TOGETHER, '--model-region', 'us'))
  const out = await h.run(OPENROUTER)
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  assert.deepEqual(regionsOn(h), ['us'], 'nothing has changed')
  done(await h.pipe(NEXT))
  assert.deepEqual(regionsOn(h), ['us'])
})

test('the region the user asked for is in the command to try again', async t => {
  for (const [asked, now] of [
    ['us', 'any'],
    ['any', 'us'],
  ]) {
    const h = await withModelServer(t, TOGETHER)
    await h.edit(h.own, { region: now })
    await away(h)
    const { saveModel: save } = h.answers
    h.answers.saveModel = () => assert.fail('Busy.')
    const out = await h.run([...TOGETHER, '--model-region', asked])
    assert.match(out.data.message, /Kovo could not go over to Together: .*Nothing was changed\./)
    const [{ command }] = out.envelope.remediation
    assert.equal(command, `kovo setup --json --model-provider together --model-region ${asked}`)
    h.answers.saveModel = save
    done(await h.run(command.split(' ').slice(3)))
    assert.deepEqual(regionsOn(h), [asked])
  }
})

for (const [asked, moved] of [
  ['us', 'any'],
  ['any', 'us'],
]) {
  for (const [how, give] of [
    ['piped', h => h.pipe(THIRD)],
    ['from the environment', h => h.run(['--model-key'], { env: { TOGETHER_API_KEY: THIRD } })],
  ]) {
    test(`setup noted ${asked}, the dashboard says ${moved}, the key is refused, the user asks for ${asked}: the key ${how} in the next call runs there`, async t => {
      const h = await withModelServer(t, [...TOGETHER, '--model-region', asked])
      await h.edit(h.own, { region: moved })
      h.loseKey(h.own)
      const asks = await h.run([...TOGETHER, '--model-region', asked])
      assert.equal(asks.envelope.status, 'needs_human', asks.stdout)
      const out = await give(h)
      assert.equal(out.data.modelKey.kind, 'saved', out.stdout)
      assert.deepEqual(regionsOn(h), [asked], out.data.message)
      assert.equal(h.state().modelProvider, undefined)
    })
  }
}

test('a region asked for while no key worked is no wish any more once the key works again', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'any'])
  const { listProviders } = h.answers
  h.loseKey(h.own)
  await h.run([...TOGETHER, '--model-region', 'any'])
  assert.equal(h.state().modelProvider.isAsked, true)
  h.answers.listProviders = data => listProviders(data).map(({ keyHealth: _, ...rest }) => rest)
  done(await h.run([]))
  assert.equal(h.state().modelProvider, undefined)
})

for (const [asked, moved] of [
  ['us', 'any'],
  ['any', 'us'],
]) {
  /** Setup noted `asked`, the dashboard moved the model, its key is refused, and the user asks for `asked` again. */
  const waitsForKey = async t => {
    const h = await withModelServer(t, [...TOGETHER, '--model-region', asked])
    await h.edit(h.own, { region: moved })
    h.loseKey(h.own)
    const asks = await h.run([...TOGETHER, '--model-region', asked])
    assert.equal(asks.envelope.status, 'needs_human', asks.stdout)
    return h
  }
  const worksAgain = h => {
    const { listProviders } = h.answers
    h.answers.listProviders = data => listProviders(data).map(({ keyHealth: _, ...rest }) => rest)
  }
  const waits = ({ envelope }) =>
    envelope.warnings.find(({ code }) => code === 'model_region_waits')

  test(`${asked} was asked for and the old key works again: setup says that it does not hold yet, and its command makes it hold`, async t => {
    const h = await waitsForKey(t)
    worksAgain(h)
    const plain = await h.run([])
    done(plain)
    assert.deepEqual(regionsOn(h), [moved])
    const command = `kovo setup --model-provider together --model-region ${asked}`
    assert.ok(waits(plain)?.message.includes(`\`${command}\``), plain.stdout)
    const moves = await h.run([...TOGETHER, '--model-region', asked])
    done(moves)
    assert.deepEqual(regionsOn(h), [asked])
    assert.equal(h.state().modelProvider, undefined)
    assert.equal(waits(await h.run([])), undefined)
  })

  test(`${asked} was asked for, and the dashboard has moved the model there: nothing waits any more`, async t => {
    const h = await waitsForKey(t)
    worksAgain(h)
    await h.edit(h.own, { region: asked })
    const plain = await h.run([])
    done(plain)
    assert.equal(waits(plain), undefined)
    assert.equal(h.state().modelProvider, undefined)
  })

  for (const mute of ['testModel', 'listModels'])
    test(`${asked} was asked for, and ${mute} gives no answer in a plain call: the next key still runs there`, async t => {
      const h = await waitsForKey(t)
      const real = h.answers[mute]
      h.answers[mute] = () => assert.fail('HTTP 503: try later')
      await h.run([])
      h.answers[mute] = real
      const out = await h.pipe(THIRD)
      assert.equal(out.data.modelKey.kind, 'saved', out.stdout)
      assert.deepEqual(regionsOn(h), [asked], out.data.message)
      assert.equal(h.state().modelProvider, undefined)
      const says = out.data.message.includes('not limited to hosts in the United States any more')
      assert.equal(says, asked === 'any', out.data.message)
    })
}

test('any region was asked for, the key put off, and a US model added in the dashboard: finishing the key step keeps the limit', async t => {
  const h = await withModelServer(t)
  h.remove(h.own)
  await h.run(['--reset', '--app-current', ...TOGETHER, '--model-region', 'any'])
  await h.run(['--skip-model-key'])
  assert.equal(h.state().steps.model_key.status, 'skipped')
  await h.answers.saveModel({
    ...{ endpoint: 'https://api.together.ai/v1', protocol: 'chat-completions', enabled: true },
    ...{ name: 'Mine', model: 'deepseek-ai/DeepSeek-V4.1-Flash-1017', key: SECOND, region: 'us' },
  })
  await h.run(['--model-key'])
  assert.deepEqual(regionsOn(h), ['us'])
})

test('the server refuses the session of the command line: `--model-region` names the sign-in, not the same call again', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  const request = async () => ({ status: 401, headers: {}, text: '' })
  const out = await h.cli(['setup', '--json', '--model-region', 'us'], { request })
  assert.equal(out.envelope.status, 'error', out.stdout)
  assert.match(out.envelope.remediation[0].message, /kovo login/)
})

const ENDS = /not limited to hosts in the United States any more/
const regionWarnings = out =>
  (out.envelope.warnings ?? []).filter(({ code }) => code === 'model_region_waits')

for (const [noted, asked] of [
  ['us', 'any'],
  ['any', 'us'],
]) {
  /** Setup noted `noted`; the key is refused, the user asks for `asked`, the key works again, the dashboard moves the model there. */
  const metInDashboard = async t => {
    const h = await withModelServer(t, [...TOGETHER, '--model-region', noted])
    h.loseKey(h.own)
    const asks = await h.run([...TOGETHER, '--model-region', asked])
    assert.equal(asks.envelope.status, 'needs_human', asks.stdout)
    const { listProviders } = h.answers
    h.answers.listProviders = data => listProviders(data).map(({ keyHealth: _, ...rest }) => rest)
    await h.edit(h.own, { region: asked })
    const plain = await h.run([])
    done(plain)
    assert.deepEqual(regionWarnings(plain), [])
    return h
  }

  test(`noted ${noted}, asked ${asked}, met in the dashboard: the wish ends`, async t => {
    const h = await metInDashboard(t)
    assert.equal(h.state().modelProvider, undefined)
  })

  for (const lost of ['its model is deleted', 'the sandbox is gone with its data'])
    test(`noted ${noted}, asked ${asked}, met in the dashboard, then ${lost}: the next key runs in ${asked}`, async t => {
      const h = await metInDashboard(t)
      h.remove(h.own)
      if (lost !== 'its model is deleted')
        writeFileSync(h.stateFile, JSON.stringify(reopenLostSandbox(h.state(), 'linux')))
      const out = await h.pipe(THIRD)
      assert.deepEqual(regionsOn(h), [asked], out.stdout)
    })

  for (const gone of ['deleted', 'switched off'])
    for (const plain of ['a plain setup', 'no call'])
      test(`noted ${noted}, asked ${asked}, met by a second model, ${plain}, then that one is ${gone}: the next key runs in ${asked}`, async t => {
        const h = await withModelServer(t, [...TOGETHER, '--model-region', noted])
        h.loseKey(h.own)
        await h.run([...TOGETHER, '--model-region', asked])
        const second = await h.add(h.own, { name: 'Second', key: NEXT, region: asked })
        h.toggle(h.own, false)
        if (plain === 'a plain setup') done(await h.run([]))
        if (gone === 'deleted') h.remove(second)
        else h.toggle(second, false)
        const out = await h.pipe(THIRD)
        done(out)
        assert.deepEqual(regionsOn(h), [asked], out.data.message)
      })

  test(`noted ${noted}, asked ${asked}, met, a plain setup, then the dashboard says ${noted}: the next key keeps ${noted}`, async t => {
    const h = await metInDashboard(t)
    await h.edit(h.own, { region: noted })
    const out = await h.pipe(THIRD)
    done(out)
    assert.deepEqual(regionsOn(h), [noted], out.data.message)
  })

  test(`noted ${noted}, asked ${asked}, met, a plain setup, then the dashboard says ${noted}: no warning about the old wish`, async t => {
    const h = await metInDashboard(t)
    await h.edit(h.own, { region: noted })
    assert.deepEqual(regionWarnings(await h.run([])), [])
  })

  for (const first of ['a start that is still at work', 'no call before'])
    test(`reinstalled with a kept ${noted} model, ${asked} asked for, ${first}: the call that moves it does not say it waits`, async t => {
      const h = await withModelServer(t, [...TOGETHER, '--model-region', noted])
      // What `kovo uninstall` without `--purge` does to the setup state.
      resetKeepingAnswers(h.home, Date.now(), false)
      const wish = [...TOGETHER, '--model-region', asked]
      let args = [...wish, '--app-current']
      if (first !== 'no call before') {
        // The background job goes on after the first call has answered, and the server runs when the second one comes.
        const { spawnJob } = h.setup
        /** @type {(() => Promise<number>) | null} */
        let goOn = null
        let isHeld = true
        h.setup.spawnJob =
          (...ctx) =>
          async (...job) => {
            const work = () => spawnJob(...ctx)(...job)
            if (!isHeld) return work()
            goOn = work
            return process.pid
          }
        const { listModels } = h.answers
        h.answers.listModels = () => assert.fail('The server does not run yet.')
        let at = Date.now()
        const clock = { now: () => at, sleep: async ms => void (at += ms) }
        const starts = await h.run(args, clock)
        assert.equal(starts.data.next.kind, 'running', starts.stdout)
        assert.deepEqual(regionWarnings(starts), [])
        h.answers.listModels = listModels
        isHeld = false
        await goOn()
        args = []
      }
      const out = await h.run(args)
      done(out)
      assert.deepEqual(regionsOn(h), [asked], out.stdout)
      assert.equal(h.state().modelProvider, undefined)
      assert.deepEqual(regionWarnings(out), [])
    })
}

test('the move to any region fails: no word that the limit has ended', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  h.answers.saveModel = () => assert.fail('HTTP 503: try later')
  const out = await h.run([...TOGETHER, '--model-region', 'any'])
  assert.deepEqual([out.data.complete, regionsOn(h)], [false, ['us']], out.stdout)
  assert.match(out.data.message, /Nothing was changed/)
  assert.doesNotMatch(out.data.message, ENDS)
})

test('the new key is refused: no word that the limit has ended', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  h.answers.saveModel = () => assert.fail('HTTP 401: no such key')
  const out = await h.pipe(THIRD, ...TOGETHER, '--model-region', 'any')
  assert.deepEqual([out.data.complete, regionsOn(h)], [false, ['us']], out.stdout)
  assert.doesNotMatch(out.data.message, ENDS)
})

test('a key from the environment is refused by the server: no word that the limit has ended', async t => {
  const h = await withModelServer(t, [...TOGETHER, '--model-region', 'us'])
  h.loseKey(h.own)
  h.answers.saveModel = () => assert.fail('HTTP 401: no such key')
  const env = { TOGETHER_API_KEY: THIRD }
  const out = await h.run([...TOGETHER, '--model-region', 'any', '--model-key'], { env })
  assert.deepEqual([out.data.complete, regionsOn(h)], [false, ['us']], out.stdout)
  assert.match(out.data.message, /does not use the key/)
  assert.doesNotMatch(out.data.message, ENDS)
})
