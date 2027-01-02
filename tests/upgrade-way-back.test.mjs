// @no-compile-cache: copies of the CLI, each at a path of its own, would leave 11,000 entries per run
/**
 * The way back from one update: whoever follows the lines that a failed `kovo upgrade` names keeps all work, and `kovo upgrade --back`
 * says what is lost, which key has to be given again and how much room it needs, also when it is cut off before any of its steps.
 *
 * The computer, its fake Docker and the real database are those of helpers/upgrade-computer.mjs.
 */
import assert from 'node:assert/strict'
import fs, {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { inspect } from 'node:util'
import { rotateModelProviderKey } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { lookAtStore } from '../src/server/storage/store-before-migration.ts'
import {
  openSqliteDatabase,
  SchemaDowngradeError,
  STORE_SCHEMA_VERSION,
} from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { publishedVersions } from './helpers/published-kovo.ts'
import {
  commands,
  EARLIER,
  logOf,
  LONG_AGO,
  olderCopy,
  updated,
  wordsOf,
} from './helpers/upgrade-computer.mjs'

test('whoever follows each line that a failed update names, word for word, keeps all work from before the update', async t => {
  const pc = await updated(t)
  const [home, data] = [pc.home, pc.docker.data]
  const form = STORE_SCHEMA_VERSION - 1
  const backLine = `kovo upgrade --back --dir ${home}`
  /** `--back`, and the line of its question after a yes. What it names then is the version before. */
  const goesBack = async () => {
    let answer = await pc.json({ back: true })
    if (answer.status === 'needs_human') {
      assert.deepEqual(commands(answer), [`kovo upgrade --back --yes --dir ${home} --json`])
      answer = await pc.json({ back: true, yes: true })
      assert.equal(answer.status, 'ok', answer.data.message)
    }
    assert.ok(answer.data.message.includes(EARLIER), answer.data.message)
  }
  const change = () => new Store(data).close()
  // The look before the update still worked.
  const lookBreaks = { onStart: () => void (pc.docker.lookFails = true) }
  /** What goes wrong in the update, and what the server that nobody stopped does after the answer. */
  const failures = {
    'it did not touch the database': {},
    'it changed the database': { changes: true },
    'it cannot be stopped': { stopFails: true },
    'it cannot be stopped, and changes the database later': { stopFails: true, later: change },
    'it changed the database and cannot be stopped': { changes: true, stopFails: true },
    'it changes the database right before it ends': { onStop: change },
    'Docker does not say how it is': { silent: true },
    'Docker does not say how it is, and it changes the database later': {
      ...{ silent: true, later: change },
    },
    'nobody can look at the database': lookBreaks,
    'nobody can look at the database, which it changed': { ...lookBreaks, changes: true },
    'the wait was cut off': { cutOff: true, hangsUp: true },
    'the wait was cut off, and it changed the database': { cutOff: true, changes: true },
  }
  const well = { sick: false, changes: false, stopFails: false, silent: false, lookFails: false }
  const calm = { ...well, hangsUp: false, onStart: () => {}, onStop: () => {}, on: false, log: [] }
  const keep = [home, data].map(folder => [folder, `${folder}-kept`])
  t.after(() => keep.forEach(([, kept]) => rmSync(kept, { recursive: true, force: true })))
  for (const hasOlder of [false, true]) {
    if (hasOlder) olderCopy(t, pc, form)
    else pc.sql("UPDATE workspaces SET name = 'work of 0.0.8'")
    for (const [from, to] of keep) cpSync(from, to, { recursive: true, preserveTimestamps: true })
    for (const [why, { later, cutOff = false, ...failure }] of Object.entries(failures)) {
      const about = `${why}${hasOlder ? ', and there is a copy from the update before' : ''}`
      Object.assign(pc.docker, calm, { sick: true }, failure)
      if (cutOff) Object.assign(pc.docker, { after: Infinity })
      const answer = await pc.json(cutOff ? { wait: false } : {})
      const { message } = answer.data
      const named = cutOff ? [backLine] : commands(answer).map(line => line.replace(/ --json$/, ''))
      later?.()
      // Docker is well again, and the server as it was.
      Object.assign(pc.docker, { stopFails: false, silent: false, lookFails: false })
      if (named[0] === backLine) await goesBack()
      else assert.deepEqual(named, [EARLIER, `kovo up --dir ${home}`], about)
      if (lookAtStore(data, form).refusal !== null) {
        assert.ok(message.includes(`cannot open the database, run \`${backLine}\``), about)
        await goesBack()
      }
      assert.equal(lookAtStore(data, form).refusal, null, `the version before opens it: ${about}`)
      assert.equal(pc.name(), 'work of 0.0.8', about)
      for (const [to, from] of keep) {
        rmSync(to, { recursive: true, force: true })
        cpSync(from, to, { recursive: true, preserveTimestamps: true })
      }
      Object.assign(pc.docker, { after: 0 })
    }
  }
})

test('--back names the time of a copy from before the last update, what is lost, and the version that needs no copy', async t => {
  const pc = await updated(t)
  olderCopy(t, pc, STORE_SCHEMA_VERSION)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const question = await pc.json({ back: true })
  assert.equal(question.status, 'needs_human')
  assert.match(
    question.data.message,
    /as it was on 2026-01-02 03:04 UTC, .* is lost .* Kovo v0\.0\.8 can open the database as it is, with nothing lost\./,
  )
  assert.equal(pc.name(), 'work of 0.0.8')
  const back = await pc.json({ back: true, yes: true })
  assert.match(back.data.message, /is as it was on 2026-01-02 03:04 UTC, before the update/)
})

/** This version signed an account in: its session has a field that the version before refuses. */
function signedInHere({ docker }) {
  const folder = join(docker.data, 'credentials')
  mkdirSync(folder, { recursive: true, mode: 0o700 })
  const path = join(folder, 'persona-0.v3.session')
  const session = { headers: {}, signedInAs: { issuer: 'https://idp.test', subject: 'ada' } }
  writeFileSync(path, JSON.stringify({ v: 3, session }), { mode: 0o600 })
  return () => 'signedInAs' in JSON.parse(readFileSync(path, 'utf8')).session
}

test('an update that changed the database and signed an account in again leaves both as the version before reads them', async t => {
  const pc = await updated(t)
  const isNewer = signedInHere(pc)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const question = await pc.json({ back: true })
  assert.deepEqual([question.status, isNewer()], ['needs_human', true])
  assert.equal((await pc.json({ back: true, yes: true })).status, 'ok')
  assert.deepEqual([pc.name(), isNewer()], ['before', false])
})

test('--back says before the yes that the key of the AI model has to be given again, and opens that step of setup', async t => {
  const key = { requestId: 'r', name: 'x', endpoint: 'https://llm.test/v1', protocol: 'responses' }
  const model = { ...key, model: 'm', priority: 100, enabled: true }
  /** A key that this version got first; one that it replaced; one that is as it was. */
  for (const [before, since] of [
    [null, 'key-since'],
    ['key-before', 'key-since'],
    ['key-before', null],
  ]) {
    const pc = await updated(t)
    const withStore = async action => {
      const store = new Store(pc.docker.data)
      await action(store)
      store.close()
    }
    const save = (store, key) =>
      saveModelProfile({ ...model, key }, store, { skipConnectionCheck: true })
    const rotate = (store, key) => {
      const [{ id }] = store.modelProviderRows.list()
      rotateModelProviderKey({ requestId: 'r', providerId: id, key }, store)
    }
    if (before) {
      await withStore(store => save(store, before))
      pc.sql(`PRAGMA user_version = ${STORE_SCHEMA_VERSION - 1}`)
      const copy = `kovo.sqlite.form-${STORE_SCHEMA_VERSION - 1}`
      rmSync(join(pc.docker.data, copy), { force: true })
    }
    assert.equal((await pc.json()).data.kind, 'upgraded')
    if (since) await withStore(store => (before ? rotate : save)(store, since))
    const state = await pc.load('setup-state.mjs')
    const at = '2026-12-31T00:00:00.000Z'
    const fresh = state.initialSetupState(0)
    const steps = state.SETUP_STEPS.map(step => [step, { status: 'done', at, details: {} }])
    const app = { kind: 'repo', path: '/apps/a' }
    state.saveSetupState(pc.home, { ...fresh, app, steps: Object.fromEntries(steps) })
    const next = () => state.nextStep(state.loadSetupState(pc.home, 0))

    const isGone = since !== null
    const question = await pc.json({ back: true })
    assert.equal(question.status, 'needs_human')
    const again = /You will have to give Kovo the key of your AI model again/
    assert.equal(again.test(question.data.message), isGone, question.data.message)
    assert.equal(next(), null, 'nothing is changed before the yes')
    const back = await pc.json({ back: true, yes: true })
    const setup = 'kovo setup --json'
    assert.deepEqual([back.status, next()], ['ok', isGone ? 'model_key' : null])
    assert.deepEqual(commands(back).slice(2), isGone ? [setup] : [], back.data.message)
    const notes = state.loadSetupState(pc.home, 0)
    assert.deepEqual([notes.app, notes.labBootedAt], [app, isGone ? at : undefined])
    assert.doesNotMatch(JSON.stringify([question, back]), /key-(before|since)/)
  }
})

const MODEL = {
  ...{ requestId: 'r', name: 'x', endpoint: 'https://llm.test/v1', protocol: 'responses' },
  ...{ model: 'm', priority: 100, enabled: true },
}
const AT = '2026-12-31T00:00:00.000Z'
const COPY = `kovo.sqlite.form-${STORE_SCHEMA_VERSION - 1}`
const AGAIN = /give Kovo the key of your AI model again/
const [FIRST] = publishedVersions()

async function withStore({ docker }, action) {
  const store = new Store(docker.data)
  await action(store)
  store.close()
}
const saveKey = (pc, key, more = {}) =>
  withStore(pc, store =>
    saveModelProfile({ ...MODEL, key, ...more }, store, { skipConnectionCheck: true }),
  )
/** The version before has its database as it is now, and no copy of it. */
function asBefore(pc) {
  pc.sql(`PRAGMA user_version = ${STORE_SCHEMA_VERSION - 1}`)
  rmSync(join(pc.docker.data, COPY), { force: true })
}
/** Setup is done, but for `more` of its notes. Gives what reads them. */
async function setUp(pc, { model_key, ...more } = {}) {
  const state = await pc.load('setup-state.mjs')
  const done = state.SETUP_STEPS.map(step => [step, { status: 'done', at: AT, details: {} }])
  const steps = { ...Object.fromEntries(done), ...(model_key ? { model_key } : {}) }
  const app = { kind: 'repo', path: '/apps/a' }
  state.saveSetupState(pc.home, { ...state.initialSetupState(0), app, steps, ...more })
  return () => state.loadSetupState(pc.home, 0)
}

/**
 * `action` is cut off right before its step number `at`: a command of Docker, a file that Kovo replaces in its home, or its answer. No
 * later step gets there either. False when it ended before that one.
 */
async function cutOffAt({ home, docker }, at, action) {
  let steps = 0
  let isCut = false
  const step = () => {
    steps += isCut ? 0 : 1
    isCut ||= steps === at
    if (isCut) throw new Error('cut off')
  }
  const { renameSync } = fs
  fs.renameSync = (from, to) => {
    if (String(to).startsWith(home)) step()
    renameSync(from, to)
  }
  syncBuiltinESMExports()
  Object.assign(docker, { onCall: step, onAnswer: step })
  try {
    await action().catch(error => assert.ok(isCut, error))
  } finally {
    fs.renameSync = renameSync
    syncBuiltinESMExports()
    Object.assign(docker, { onCall: () => {}, onAnswer: () => {} })
  }
  return isCut
}

/** Everything that the way back leaves and says, without what differs between two computers and two times. */
function leftBy({ home, homedir, docker }, answer) {
  const { updatedAt: _at, ...state } = JSON.parse(readFileSync(join(home, 'kovo-cli.json'), 'utf8'))
  const { telemetry: _took, ...said } = answer
  const credentials = join(docker.data, 'credentials')
  const session = readFileSync(join(credentials, 'persona-0.v3.session'), 'utf8')
  const notes = JSON.parse(readFileSync(join(home, 'setup-state.json'), 'utf8'))
  const data = [readdirSync(docker.data).toSorted(), readdirSync(credentials).length]
  const text = JSON.stringify({ said, state, session, notes, data }, null, 2)
  return text.replaceAll(homedir, '~').replace(/(newer-form-\d+)\.[\dTZ.-]+Z/g, '$1.at')
}

const EARLIER_ONE = `kovo.sqlite.newer-form-${STORE_SCHEMA_VERSION}.2099-01-01T00-00-00.000Z`
/** The same answer from a call that found the database back already: it does not know which one it took the place of. */
function withoutNewer(answer) {
  const message = answer.data.message
    .replace(' on 2026-01-02 03:04 UTC, before', ' before')
    .replace(/ The newer database stays .*, while Kovo runs: `[^`]+`\./, '')
    .replace(
      'This version would update the database again, so do not start it',
      'Do not start this version',
    )
  assert.doesNotMatch(message, /newer-form|newer database|\brm\b/)
  return { ...answer, data: { ...answer.data, message, kept: null } }
}

/**
 * The key of the AI model before the update and since. `says`: where the answer sends the user to give it again; null: nowhere. `isSecond`:
 * the copy of an earlier update is there too.
 */
const WAYS_BACK = {
  'a key from before the update': { earlier: 'key-before', says: null, isSecond: true },
  'a key that setup got since': { since: 'key-since', says: 'setup' },
  'a key that only the dashboard got since': {
    ...{ since: 'key-since', says: 'dashboard', isSecond: true },
    notes: {
      model_key: { status: 'skipped', at: AT, reason: 'later', command: 'kovo setup' },
      modelKeyChoice: 'skip',
    },
  },
  'a key whose file is lost': { since: 'key-since', isLost: true, says: 'setup' },
}
for (const [about, way] of Object.entries(WAYS_BACK))
  test(`--back is cut off before any of its steps, with ${about}: once more, it leaves and says the same, and names only its own newer database`, async t => {
    const { earlier, since, notes, isLost, says, isSecond = false } = way
    const form = STORE_SCHEMA_VERSION - 1
    const pc = await updated(t)
    if (earlier) await saveKey(pc, earlier)
    if (isSecond) {
      olderCopy(t, pc, form)
      const byForm = { [form - 1]: { kind: 'release', tag: 'v0.0.7' } }
      pc.writeState(pc.home, { formerServers: { from: null, byForm } })
    }
    pc.sql("UPDATE workspaces SET name = 'before'")
    asBefore(pc)
    assert.equal((await pc.json()).data.kind, 'upgraded')
    if (since) await saveKey(pc, since)
    const credentials = join(pc.docker.data, 'credentials')
    for (const name of isLost ? readdirSync(credentials) : [])
      if (/^model-[0-9a-f-]+$/.test(name)) rmSync(join(credentials, name))
    signedInHere(pc)
    utimesSync(join(pc.docker.data, COPY), LONG_AGO, LONG_AGO)
    // One that an earlier way back left, when the clock was ahead.
    cpSync(join(pc.docker.data, 'kovo.sqlite'), join(pc.docker.data, EARLIER_ONE))
    const signInFailure = { stage: 'key_check', reason: 'no', at: AT, provider: 'deepinfra' }
    await setUp(pc, { signInFailure, ...notes })
    const before = mkdtempSync(join(tmpdir(), 'kovo-before-back-'))
    t.after(() => rmSync(before, { recursive: true, force: true }))
    const copyAll = (from, to) => cpSync(from, to, { recursive: true, preserveTimestamps: true })
    const folders = { home: pc.home, data: pc.docker.data }
    for (const [name, folder] of Object.entries(folders)) copyAll(folder, join(before, name))
    const asUpdated = () => {
      for (const [name, folder] of Object.entries(folders)) {
        rmSync(folder, { recursive: true })
        copyAll(join(before, name), folder)
      }
      pc.docker.on = true
    }
    const back = () => pc.json({ back: true, yes: true })
    const { loadSetupState } = await FIRST.load('packages/cli/src/setup-state.mjs')
    assert.throws(() => loadSetupState(pc.home, 0), /signInFailure/, 'else this tests nothing')
    const answer = await back()
    const left = leftBy(pc, answer)
    const { message } = answer.data
    assert.equal(answer.status, 'ok', message)
    assert.match(message, /as it was on 2026-01-02 03:04 UTC, .* The newer/)
    assert.notEqual(answer.data.kept, EARLIER_ONE)
    assert.ok(message.includes(answer.data.kept), message)
    assert.equal(AGAIN.test(message), says !== null, message)
    assert.equal(/`kovo setup` asks for it/.test(message), says === 'setup', message)
    assert.equal(/in the dashboard, under/.test(message), says === 'dashboard', message)
    assert.equal(commands(answer).includes('kovo setup --json'), says === 'setup')
    assert.equal(/once more: it asks first/.test(message), isSecond, message)

    const unnamed = leftBy(pc, withoutNewer(answer))
    const cuts = { before: 0, after: 0 }
    for (let at = 1; ; at += 1) {
      asUpdated()
      if (!(await cutOffAt(pc, at, back))) break
      const isBack = lookAtStore(pc.docker.data).form === form
      cuts[isBack ? 'after' : 'before'] += 1
      assert.equal(leftBy(pc, await back()), isBack ? unnamed : left, `cut off before step ${at}`)
      assert.equal(pc.name(), 'before', `cut off before step ${at}`)
      loadSetupState(pc.home, 0)
    }
    assert.ok(cuts.before > 3 && cuts.after > 3, inspect(cuts))
  })

test('Docker does not list the labs, so --back is asked for once more: that answer too says that the key is needed', async t => {
  const pc = await updated(t)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  await saveKey(pc, 'key-since')
  const notes = await setUp(pc)
  const isOpen = () => notes().steps.model_key.status === 'pending'
  pc.docker.onCall = () => (pc.docker.psFails = isOpen())
  const first = await pc.json({ back: true, yes: true })
  assert.equal(first.status, 'error')
  assert.match(first.data.message, /Go back once more/)
  assert.deepEqual([pc.name(), isOpen()], ['before', true])
  Object.assign(pc.docker, { onCall: () => {}, psFails: false })
  const again = await pc.json({ back: true, yes: true })
  assert.equal(again.status, 'ok', again.data.message)
  assert.match(again.data.message, AGAIN)
  assert.ok(commands(again).includes('kovo setup --json'), commands(again).join(' ; '))
})

test('a model that is switched off has its key all the same: --back does not say that it is gone', async t => {
  for (const isOnSince of [false, true]) {
    const pc = await updated(t)
    await saveKey(pc, 'key-before', { enabled: false })
    asBefore(pc)
    assert.equal((await pc.json()).data.kind, 'upgraded')
    if (isOnSince)
      await withStore(pc, store => {
        const [{ id }] = store.modelProfileRows.list()
        return saveModelProfile({ ...MODEL, key: '', id }, store, { skipConnectionCheck: true })
      })
    const notes = await setUp(pc)
    const question = await pc.json({ back: true })
    const back = await pc.json({ back: true, yes: true })
    assert.deepEqual([question.status, back.status], ['needs_human', 'ok'])
    for (const { data } of [question, back]) assert.doesNotMatch(data.message, AGAIN)
    assert.equal(notes().steps.model_key.status, 'done')
  }
})

test('the key of a model that is on was replaced: --back says so, whether the other model with a key is on or off', async t => {
  for (const enabled of [false, true]) {
    const pc = await updated(t)
    await saveKey(pc, 'key-of-on')
    await saveKey(pc, 'key-of-other', { name: 'y', endpoint: 'https://other.test/v1', enabled })
    asBefore(pc)
    assert.equal((await pc.json()).data.kind, 'upgraded')
    await withStore(pc, store => {
      const { id } = store.modelProviderRows.list().find(row => row.endpoint === MODEL.endpoint)
      rotateModelProviderKey({ requestId: 'r', providerId: id, key: 'key-since' }, store)
    })
    const notes = await setUp(pc)
    const question = await pc.json({ back: true })
    const back = await pc.json({ back: true, yes: true })
    assert.deepEqual([question.status, back.status], ['needs_human', 'ok'])
    for (const { data } of [question, back]) assert.match(data.message, AGAIN)
    assert.equal(notes().steps.model_key.status, 'pending')
  }
})

/** One model of setup's own and one that the user added in the dashboard, both on; `whose` key was replaced since the update. */
async function twoModels(t, whose) {
  const pc = await updated(t)
  const other = { name: 'mine', endpoint: 'https://other.test/v1' }
  await saveKey(pc, 'key-of-setup')
  await saveKey(pc, 'key-of-dashboard', other)
  asBefore(pc)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  let profileId
  await withStore(pc, store => {
    for (const { id, endpoint } of store.modelProviderRows.list()) {
      const isOwn = endpoint === MODEL.endpoint
      if (isOwn) profileId = store.modelProfileRows.list().find(row => row.providerId === id).id
      if (whose === 'both' || isOwn === (whose === 'setup'))
        rotateModelProviderKey({ requestId: 'r', providerId: id, key: 'key-since' }, store)
    }
  })
  return { pc, profileId }
}
const IN_DASHBOARD = /in the dashboard, under Settings > Providers/

for (const whose of ['dashboard', 'setup'])
  test(`of two models only the key of the one from ${whose} was replaced: --back keeps setup's step while its key is there, also when it is cut off before any step`, async t => {
    const isOwnThere = whose === 'dashboard'
    const { pc, profileId } = await twoModels(t, whose)
    const details = { source: 'oauth', profileId }
    const step = { status: 'done', at: AT, details }
    const notes = await setUp(pc, { model_key: step })
    const question = await pc.json({ back: true })
    assert.equal(question.status, 'needs_human')
    assert.match(question.data.message, AGAIN)
    assert.equal(IN_DASHBOARD.test(question.data.message), isOwnThere, question.data.message)
    signedInHere(pc)
    const before = mkdtempSync(join(tmpdir(), 'kovo-before-back-'))
    t.after(() => rmSync(before, { recursive: true, force: true }))
    const folders = { home: pc.home, data: pc.docker.data }
    const copyAll = (from, to) => cpSync(from, to, { recursive: true, preserveTimestamps: true })
    for (const [name, folder] of Object.entries(folders)) copyAll(folder, join(before, name))
    const asUpdated = () => {
      for (const [name, folder] of Object.entries(folders)) {
        rmSync(folder, { recursive: true })
        copyAll(join(before, name), folder)
      }
      pc.docker.on = true
    }
    const back = () => pc.json({ back: true, yes: true })
    const ofKey = ({ data }) => data.message.slice(data.message.indexOf('Then give'))
    const whole = ofKey(await back())
    assert.match(whole, AGAIN)
    assert.match(whole, IN_DASHBOARD)
    assert.equal(/`kovo setup` asks for it/.test(whole), !isOwnThere, whole)
    let at = 1
    for (; ; at += 1) {
      asUpdated()
      if (!(await cutOffAt(pc, at, back))) break
      const answer = await back()
      assert.equal(answer.status, 'ok', answer.data.message)
      assert.equal(ofKey(answer), whole, `cut off before step ${at}`)
      assert.equal(commands(answer).includes('kovo setup --json'), !isOwnThere)
      assert.deepEqual(notes().steps.model_key, isOwnThere ? step : { status: 'pending' })
    }
    assert.ok(at > 8, `${at} steps`)
  })

test("setup's own key was replaced, or nothing tells whose key it saved: setup asks for one, and the answer names the dashboard for another model", async t => {
  for (const [whose, isKnown] of [
    ['setup', true],
    ['both', true],
    ['dashboard', false],
  ]) {
    const { pc, profileId } = await twoModels(t, whose)
    const details = isKnown ? { profileId } : {}
    const notes = await setUp(pc, { model_key: { status: 'done', at: AT, details } })
    const question = await pc.json({ back: true })
    const back = await pc.json({ back: true, yes: true })
    assert.deepEqual([question.status, back.status], ['needs_human', 'ok'])
    for (const { data } of [question, back]) assert.match(data.message, AGAIN)
    assert.match(back.data.message, /once that version runs, `kovo setup` asks for it/)
    assert.equal(IN_DASHBOARD.test(back.data.message), whose !== 'both', back.data.message)
    assert.ok(commands(back).includes('kovo setup --json'))
    assert.equal(notes().steps.model_key.status, 'pending')
  }
})

/** Every file below `folder` with its bytes, its rights and the time of its last write. */
const bytesIn = folder =>
  Object.fromEntries(
    readdirSync(folder, { recursive: true })
      .filter(name => statSync(join(folder, name)).isFile())
      .toSorted()
      .map(name => {
        const { mode, mtimeMs } = statSync(join(folder, name))
        return [name, [readFileSync(join(folder, name)).toString('base64'), mode, mtimeMs]]
      }),
  )

/** From here on the disk of `folder` has room for so many bytes of new files. One that takes the place of another frees nothing. */
function withRoom(t, folder, bytes) {
  const { writeFileSync: write } = fs
  const room = { bytes }
  const undo = () => {
    fs.writeFileSync = write
    syncBuiltinESMExports()
  }
  fs.writeFileSync = (file, data, ...more) => {
    // Only the files that are made with a descriptor: those are written for good.
    if (typeof file === 'number') {
      const size = Buffer.byteLength(data)
      if (size > room.bytes) {
        write(file, String(data).slice(0, room.bytes), ...more)
        throw Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' })
      }
      room.bytes -= size
    }
    return write(file, data, ...more)
  }
  syncBuiltinESMExports()
  t.after(undo)
  return { room, undo }
}

test('the disk is too full for the files of the accounts: --back says how much room it needs and that nothing was changed, and goes back once there is room', async t => {
  const pc = await updated(t)
  const isNewer = signedInHere(pc)
  const credentials = join(pc.docker.data, 'credentials')
  // Two more accounts, with what their apps keep in the browser.
  const sizes = [2_500_000, 1_200_000]
  for (const [i, size] of sizes.entries()) {
    const origins = [{ localStorage: { notes: 'x'.repeat(size) } }]
    const session = { headers: {}, origins, signedInAs: { issuer: 'i', subject: 's' } }
    const path = join(credentials, `persona-${i + 1}.v3.session`)
    writeFileSync(path, JSON.stringify({ v: 3, session }), { mode: 0o600 })
  }
  assert.equal((await pc.json()).data.kind, 'upgraded')
  pc.sql("UPDATE workspaces SET name = 'since'")
  const before = bytesIn(pc.docker.data)
  // The first files fit, and the last one does not.
  const { room, undo } = withRoom(t, pc.docker.data, 3_000_000)
  const refused = await pc.json({ back: true, yes: true })
  assert.equal(refused.status, 'error')
  const { message } = refused.data
  const start = `kovo up --dir ${pc.home}`
  assert.match(message, /^Kovo did not go back: The disk with Kovo's data is too full/)
  assert.match(message, /Nothing was changed: the database and the files are as before\./)
  assert.ok(
    message.includes(`The server is stopped, and \`${start}\` starts this version`),
    message,
  )
  assert.equal(pc.docker.on, false)
  assert.deepEqual(bytesIn(pc.docker.data), before)
  const named = Number(/needs about ([\d.]+) MB of free space/.exec(message)?.[1]) * 1e6
  const needed = sizes.reduce((sum, size) => sum + size, 0)
  assert.ok(named > needed && named < needed * 1.2, message)

  room.bytes = named
  const back = await pc.json({ back: true, yes: true })
  undo()
  assert.equal(back.status, 'ok', back.data.message)
  assert.deepEqual([pc.name(), isNewer()], ['before', false])
})

test('nobody ever gave Kovo a key: neither the question of --back nor its answer speaks of one, also on a second try', async t => {
  const pc = await updated(t)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const open = Object.fromEntries(
    ['model_key', 'app', 'lab_boot', 'ready'].map(step => [step, { status: 'pending' }]),
  )
  const state = await pc.load('setup-state.mjs')
  const notes = (await setUp(pc))()
  state.saveSetupState(pc.home, { ...notes, steps: { ...notes.steps, ...open } })
  const question = await pc.json({ back: true })
  assert.equal(question.status, 'needs_human')
  // Cut off right after the database is back.
  pc.docker.onCall = () => (pc.docker.psFails = pc.name() === 'before' && !pc.docker.on)
  pc.sql("UPDATE workspaces SET name = 'since'")
  const first = await pc.json({ back: true, yes: true })
  assert.match(first.data.message, /Go back once more/)
  Object.assign(pc.docker, { onCall: () => {}, psFails: false })
  const back = await pc.json({ back: true, yes: true })
  assert.equal(back.status, 'ok', back.data.message)
  for (const { data } of [question, first, back])
    assert.doesNotMatch(data.message, /key of your AI/)
  assert.ok(!commands(back).includes('kovo setup --json'))
})

test('the clock was ahead at an earlier way back: the answer names the newer database of this one', async t => {
  const pc = await updated(t)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const ahead = `kovo.sqlite.newer-form-${STORE_SCHEMA_VERSION}.2099-01-01T00-00-00.000Z`
  cpSync(join(pc.docker.data, 'kovo.sqlite'), join(pc.docker.data, ahead))
  pc.sql("UPDATE workspaces SET name = 'this time'")
  const back = await pc.json({ back: true, yes: true })
  assert.equal(back.status, 'ok', back.data.message)
  const kept = openSqliteDatabase(join(pc.docker.data, back.data.kept))
  const [{ name }] = kept.prepare('SELECT name FROM workspaces').all()
  kept.close()
  assert.equal(name, 'this time', back.data.message)
  assert.ok(!back.data.message.includes(ahead))
})

test('a changed database without a copy for the version before: nobody is sent to --back, and --back says why', async t => {
  const pc = await updated(t)
  Object.assign(pc.docker, { sick: true, changes: true })
  pc.docker.onStop = () => {
    const copy = join(pc.docker.data, `kovo.sqlite.form-${STORE_SCHEMA_VERSION - 1}`)
    if (existsSync(copy)) rmSync(copy)
  }
  const failed = await pc.json()
  const back = await pc.json({ back: true })
  for (const { status: how, data } of [failed, back]) {
    assert.equal(how, 'error')
    assert.match(data.message, /cannot open it, and there is no copy from before the update/)
    assert.doesNotMatch(data.message, /--back|To install|as it is/)
  }
  assert.deepEqual(commands(failed), [])
})

test('--back after an update that was cut off in its wait, with a server that hangs, names the version before', async t => {
  const pc = await updated(t)
  Object.assign(pc.docker, { sick: true, changes: false, after: Infinity, hangsUp: true })
  // As after Ctrl-C in the wait: the server was started, and nobody saw it healthy.
  await pc.json({ wait: false })
  const answer = await pc.json({ back: true })
  assert.match(answer.data.message, /The version before can open the database as it is/)
  assert.ok(answer.data.message.includes(EARLIER))
})

test('--back does not say that it changed nothing once it has stopped the server', async t => {
  const pc = await updated(t)
  const says = { stdout: '', stderr: wordsOf(t).slice(0, 2).join('') }
  Object.assign(pc.docker, { sick: true, changes: false, after: Infinity, says })
  await pc.json({ wait: false })
  // The change is done between the look and the stop.
  pc.docker.onStop = () => new Store(pc.docker.data).close()
  const said = await pc.upgrade({ back: true }, { interactive: true, ask: async () => 'no' }).then(
    ({ stdout }) => stdout,
    error => error.message,
  )
  assert.ok(pc.docker.on || !/changed nothing/.test(said), `server stopped, and it says: ${said}`)
  assert.match(said, /^Kovo stopped its server, which had changed the database by then\. To start/)
})

test('a start from before this command, which Docker still repeats, is not taken for the new one', async t => {
  const pc = await updated(t)
  const { watchRefusal } = await pc.load('server-refusal.mjs')
  const says = logOf(new SchemaDowngradeError(9, 8))
  const asked = []
  let state = { Running: true, Restarting: true, StartedAt: '2026-12-31T00:00:01Z' }
  const runner = async (_command, args) => {
    asked.push(args)
    return {
      code: 0,
      stdout: args[0] === 'logs' ? '' : JSON.stringify(state),
      stderr: args[0] === 'logs' ? says.stderr : '',
    }
  }
  const stackRuntime = {
    engine: 'docker',
    dockerHost: null,
    dockerArgv: args => ['docker', ...args],
  }
  const refused = await watchRefusal(
    { runner, env: {}, stackRuntime },
    { home: pc.home, project: 'kovo' },
  )
  assert.equal(await refused(), null)
  state = { ...state, Restarting: false, StartedAt: '2026-12-31T00:01:01Z' }
  assert.equal(await refused(), null, 'the new start is still at work')
  assert.ok(
    asked.every(([word]) => word === 'inspect'),
    'and nobody reads its log',
  )
  // Docker has begun the next one already.
  state = { ...state, StartedAt: '2026-12-31T00:01:09Z' }
  assert.match(await refused(), /^A newer Kovo changed this database/)
  assert.deepEqual(asked.at(-1), ['logs', '--since', '2026-12-31T00:01:01Z', 'kovo-kovo-1'])
})
