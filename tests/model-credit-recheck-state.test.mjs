// The re-check of a key without credit asks the server, which takes a while. What another command saved meanwhile has to stay, and
// a warning about a model that Kovo no longer uses has to end. Hermetic: the setup harness with a temp home.
import assert from 'node:assert/strict'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { finishedWithRealModels, KEY, NO_SCOPE, OTHER, refusal } from './helpers/cli-real-models.ts'
import { keyLine } from '../packages/cli/src/key-line.mjs'
import { recheckModelCredit } from '../packages/cli/src/model-credit.mjs'
import { runDir } from '../packages/cli/src/openrouter-signin.mjs'
import { keyStanding } from '../packages/cli/src/setup-kept-key.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { CliError } from '../packages/cli/src/util.mjs'
import { listModelProviders } from '../src/server/runtime/llm/model-providers.ts'
import {
  checkModelConnection,
  listModelProfiles,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const LOW = { kind: 'low', cause: 'balance', amountUsd: 0 }
const noCredit = async () => {
  throw new Error('402 insufficient credits')
}

/** Setup has saved a key without credit. */
async function withLowKey(t) {
  const h = harness(t)
  h.model.credit = LOW
  await h.cli(['setup', '--json'])
  const state = () => loadSetupState(h.home, 0)
  const id = state().steps.model_key.details.profileId
  const ctx = { env: {}, homedir: h.home, platform: 'linux', now: () => 0 }
  const recheck = ports =>
    recheckModelCredit(ctx, h.home, state(), {
      testModel: async () => ({ ok: true }),
      listSavedModels: async () => [],
      ...ports,
    })
  const changeKey = details => {
    const now = state()
    const key = now.steps.model_key
    saveSetupState(h.home, {
      ...now,
      steps: { ...now.steps, model_key: { ...key, details: { ...key.details, ...details } } },
    })
  }
  return { h, id, state, recheck, changeKey }
}

test('a check that passes clears the warning and keeps what was saved meanwhile', async t => {
  const { h, state, recheck } = await withLowKey(t)
  const testModel = async () => saveSetupState(h.home, { ...state(), restartPending: true })
  const { check, state: after } = await recheck({ testModel })
  assert.equal(check.kind, 'cleared')
  assert.equal(after.restartPending, true)
  assert.equal(state().restartPending, true)
  assert.equal(state().steps.model_key.details.credit.kind, 'ok')
})

test('a check of the key before says nothing of a key that was saved meanwhile', async t => {
  const { state, recheck, changeKey } = await withLowKey(t)
  const { check } = await recheck({ testModel: async () => changeKey({ profileId: 'another' }) })
  assert.equal(check.kind, 'none')
  assert.equal(state().steps.model_key.details.profileId, 'another')
  assert.equal(state().steps.model_key.details.credit.kind, 'low')
})

test('the warning ends once another model is in use instead', async t => {
  const { id, state, recheck } = await withLowKey(t)
  const listSavedModels = async () => [
    { id, enabled: false },
    { id: 'another', enabled: true },
  ]
  assert.equal((await recheck({ testModel: noCredit, listSavedModels })).check.kind, 'cleared')
  assert.equal(state().steps.model_key.details.credit.kind, 'ok')
})

test('the warning stays while the model is in use, and when no model is', async t => {
  const { id, state, recheck } = await withLowKey(t)
  for (const models of [
    [
      { id, enabled: true },
      { id: 'another', enabled: true },
    ],
    [{ id, enabled: false }],
    [],
  ]) {
    const { check } = await recheck({ testModel: noCredit, listSavedModels: async () => models })
    assert.equal(check.kind, 'still_low')
    assert.equal(state().steps.model_key.details.credit.kind, 'low')
  }
})

// A key that its provider has refused. Here the server's model functions, its store and its way out are the real ones.
const codes = out => out.envelope.warnings.map(({ code }) => code)
const warningOf = (out, wanted) =>
  out.envelope.warnings.find(({ code }) => code === wanted)?.message ?? ''

test('the same key, repaired at its provider and given again: status and setup take it', async t => {
  const { id, pipe, run, refuse, works } = await finishedWithRealModels(t)
  await refuse(id, NO_SCOPE)
  works(KEY)
  const again = await pipe(KEY)
  for (const out of [again, await run(['status']), await run(['setup'])])
    assert.deepEqual([out.data.complete, codes(out)], [true, []], out.stdout)
})

test('a refused key that works again: status only names it, one test call of setup ends it', async t => {
  const { h, id, storage, run, refuse, works, tests, calls, healthOf } =
    await finishedWithRealModels(t)
  await refuse(id, NO_SCOPE)
  const before = calls()
  const waited = await run(['wait'])
  assert.equal(waited.data.complete, false, waited.stdout)
  assert.equal(calls(), before)
  // Setup has asked for another key, and the user has the line for it.
  const asked = await run(['setup'])
  assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
  assert.notEqual(keyLine(h.home), null)
  works(KEY)

  const status = await run(['status'])
  assert.equal(status.data.next.command, 'kovo setup --json')
  const ctx = { env: {}, homedir: h.home, platform: 'linux', now: () => 0 }
  const standing = await keyStanding(ctx, null, loadSetupState(h.home, 0), {
    listSavedModels: async () => listModelProfiles(storage),
    listSavedKeys: async () => listModelProviders(storage),
  })
  assert.equal(standing.kind, 'open', 'what `kovo doctor` names')
  assert.deepEqual([calls(), tests], [before + 1, [id]], 'only setup has tested it')

  const setup = await run(['setup'])
  assert.deepEqual([setup.data.complete, codes(setup)], [true, []], setup.stdout)
  assert.deepEqual([calls(), tests], [before + 2, [id, id]])
  assert.deepEqual([healthOf(id), keyLine(h.home)], ['ok', null])
  // A scan uses the model again at once.
  assert.equal(listModelProfiles(storage)[0].healthState, 'closed')
  await run(['setup'])
  assert.equal(calls(), before + 2, 'a key that works is not tested')
})

test('a key that is refused again: the key step opens, with what the provider says now', async t => {
  const { id, run, refuse, refusals, tests } = await finishedWithRealModels(t)
  await refuse(id, NO_SCOPE)
  refusals[KEY] = refusal(401, 'no such key')
  const asked = await run(['setup'])
  assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
  assert.deepEqual([asked.data.next.step, asked.data.modelKey.kind], ['model_key', 'missing'])
  assert.match(asked.data.message, /^api\.deepinfra\.com refused Kovo's last call/)
  assert.deepEqual([tests, codes(asked)], [[id], []])
})

for (const [what, how, health] of [
  ['an outage', refusal(503, 'down'), 'rejected'],
  ['too many calls', refusal(429, 'slow down'), 'rejected'],
  ['no money left', refusal(402, 'pay first'), 'no_credit'],
])
  test(`a test call that ends in ${what} asks for no other key, and setup says what it does not know`, async t => {
    const { id, run, refuse, refusals, tests, healthOf } = await finishedWithRealModels(t)
    await refuse(id, NO_SCOPE)
    refusals[KEY] = how
    const out = await run(['setup'])
    assert.deepEqual([out.envelope.status, out.data.complete], ['ok', true], out.stdout)
    assert.match(
      warningOf(out, 'model_key_not_checked'),
      /^The DeepInfra key was refused before, and Kovo could not check whether it works again: \S/,
    )
    assert.deepEqual([tests, healthOf(id)], [[id], health])
    // What is noted stays named, with the command for another key.
    const named = warningOf(out, 'model_key_lost')
    if (health === 'no_credit') assert.equal(named, '')
    else assert.match(named, /For a new key: `kovo setup --json --model-key`\.$/)
    assert.equal((await run(['status'])).data.complete, health === 'no_credit')
  })

test('a lost key is not tested, and neither is a refused one when the user asks for another', async t => {
  const { id, storage, run, refuse, tests } = await finishedWithRealModels(t)
  await refuse(id, NO_SCOPE)
  const other = await run(['setup', '--model-key'])
  assert.equal(other.envelope.status, 'needs_human', other.stdout)
  const [{ credentialId }] = storage.modelProviderRows.list()
  rmSync(join(storage.directory, 'credentials', credentialId))
  const lost = await run(['setup'])
  assert.equal(lost.envelope.status, 'needs_human', lost.stdout)
  assert.deepEqual(tests, [])
})

test('of two refused keys only that of the model of setup is tested, and the other one is still named', async t => {
  const { id, storage, run, refuse, works, tests, healthOf } = await finishedWithRealModels(t)
  const own = { name: 'Mine', endpoint: 'https://api.together.ai/v1', protocol: 'chat-completions' }
  const model = { model: 'my/model', key: OTHER, contextWindow: 128_000 }
  const { id: mine } = await saveModelProfile({ ...own, ...model }, storage)
  await refuse(mine, refusal(401, 'no such key'))
  const named = await run(['setup'])
  assert.deepEqual([named.data.complete, tests], [true, []], named.stdout)
  assert.match(warningOf(named, 'model_key_lost'), /^api\.together\.ai refused/)

  await refuse(id, NO_SCOPE)
  works(KEY)
  works(OTHER)
  const out = await run(['setup'])
  assert.deepEqual([out.data.complete, tests], [true, [id]], out.stdout)
  assert.match(warningOf(out, 'model_key_lost'), /^api\.together\.ai refused/)
  assert.deepEqual([healthOf(id), healthOf(mine)], ['ok', 'rejected'])
})

test('a refused key that also had too little credit is tested once for both', async t => {
  const { h, id, run, refuse, works, tests } = await finishedWithRealModels(t)
  await refuse(id, NO_SCOPE)
  works(KEY)
  const now = loadSetupState(h.home, 0)
  const key = now.steps.model_key
  const low = { ...key, details: { ...key.details, credit: LOW } }
  saveSetupState(h.home, { ...now, steps: { ...now.steps, model_key: low } })
  const out = await run(['setup'])
  assert.deepEqual([out.data.complete, codes(out), tests], [true, [], [id]], out.stdout)
})

for (const [what, how] of [
  ['nobody can check', refusal(503, 'down')],
  ['has no money left', refusal(402, 'pay first')],
])
  test(`a refused key that ${what}, and the user has left for another provider: setup still asks for that key`, async t => {
    const { id, run, refuse, refusals, works } = await finishedWithRealModels(t)
    await refuse(id, NO_SCOPE)
    refusals[KEY] = how
    const asked = await run(['setup', '--model-provider', 'together'])
    assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
    const still = await run(['setup'])
    assert.equal(still.envelope.status, 'needs_human', still.stdout)
    assert.match(still.data.message, /Together/)
    works(KEY)
    const done = await run(['setup'])
    assert.deepEqual([done.data.complete, codes(done)], [true, []], done.stdout)
  })

for (const [what, answer, after] of [
  ['works again', async () => ({ ok: true }), { state: 'ok' }],
  [
    'has no money left',
    () => Promise.reject(new CliError('402 pay first')),
    { state: 'no_credit', error: 'No money left.', at: 2 },
  ],
])
  test(`a browser sign-in that ends while setup tests the refused key, which ${what}, is taken up, and the old model goes off`, async t => {
    const h = harness(t)
    const at = { endpoint: 'https://openrouter.ai/api/v1', model: h.model.model, region: 'any' }
    const models = [{ ...at, id: 'profile', providerId: 'old', name: 'OpenRouter', enabled: true }]
    const health = { old: { state: 'ok' }, new: { state: 'ok' } }
    const signedIn = { ...h.model, profileId: 'signed' }
    const { kind: _, ...profile } = signedIn
    const report = { kind: 'saved', pid: process.pid, sink: 'save', profile }
    let tested = 0
    const setup = {
      listSavedModels: async () => models,
      listSavedKeys: async () =>
        ['old', 'new'].map(id => ({ id, name: 'openrouter.ai', keyHealth: health[id] })),
      enableModel: async (_ctx, _conn, id, enabled) =>
        void (models.find(one => one.id === id).enabled = enabled),
      // The listener of the sign-in saves the key in the server and writes its report while the test call runs.
      testModel: async () => {
        tested += 1
        models.push({
          ...at,
          id: 'signed',
          providerId: 'new',
          name: 'OpenRouter (2)',
          enabled: true,
        })
        mkdirSync(runDir(h.home), { recursive: true })
        writeFileSync(join(runDir(h.home), 'openrouter-signin.json'), JSON.stringify(report))
        health.old = after
        return answer()
      },
      browserSignIn: async () => (tested > 0 ? signedIn : waitingSignIn()),
    }
    await h.cli(['setup', '--json', '--app-current'])
    health.old = { state: 'rejected', error: 'The provider rejected the API key.', at: 1 }
    await h.cli(['setup', '--json'], { setup })
    assert.equal(tested, 1)
    assert.equal(loadSetupState(h.home, 0).steps.model_key.details.profileId, 'signed')
    assert.deepEqual(
      models.filter(({ enabled }) => enabled).map(({ id }) => id),
      ['signed'],
    )
  })

test('a sign-in for a provider the user has come back from ends during the test of a key that works again: setup asks for no key', async t => {
  const { h, id, storage, run, refuse, works } = await finishedWithRealModels(t)
  await refuse(id, NO_SCOPE)
  works(KEY)
  const { kind: _, ...signedIn } = h.model
  const testModel = async (_ctx, _conn, data) => {
    const { id: profileId } = await saveModelProfile(
      {
        ...{ name: 'OpenRouter', endpoint: 'https://openrouter.ai/api/v1', protocol: 'responses' },
        ...{ model: signedIn.model, key: OTHER, contextWindow: 128_000 },
      },
      storage,
      { skipConnectionCheck: true },
    )
    const profile = { ...signedIn, profileId }
    mkdirSync(runDir(h.home), { recursive: true })
    writeFileSync(
      join(runDir(h.home), 'openrouter-signin.json'),
      JSON.stringify({ kind: 'saved', pid: process.pid, sink: 'save', profile }),
    )
    return checkModelConnection(data, storage)
  }
  const out = await run(['setup'], { testModel })
  assert.deepEqual([out.envelope.status, out.data.complete], ['ok', true], out.stdout)
  assert.equal(loadSetupState(h.home, 0).steps.model_key.details.profileId, id)
})

test('a browser sign-in that has saved another key is taken up, without a test of the refused one', async t => {
  const { h, id, storage, run, refuse, tests } = await finishedWithRealModels(t)
  await refuse(id, NO_SCOPE)
  const { kind: _, ...signedIn } = h.model
  const { id: profileId } = await saveModelProfile(
    {
      ...{ name: 'OpenRouter', endpoint: 'https://openrouter.ai/api/v1', protocol: 'responses' },
      ...{ model: signedIn.model, key: OTHER, contextWindow: 128_000 },
    },
    storage,
    { skipConnectionCheck: true },
  )
  const report = {
    kind: 'saved',
    pid: process.pid,
    sink: 'save',
    profile: { ...signedIn, profileId },
  }
  mkdirSync(runDir(h.home), { recursive: true })
  writeFileSync(join(runDir(h.home), 'openrouter-signin.json'), JSON.stringify(report))
  await run(['setup'])
  assert.deepEqual(tests, [])
})
