// The sign-in listener is known by more than its process number. After a restart within the 15 minutes of the link, that number can be
// another program's: its link has ended then, a code for it gets an answer, and no command ends that program.
import assert from 'node:assert/strict'
import fs, {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { join } from 'node:path'
import test from 'node:test'
import {
  isSameProcess,
  isSurelySameProcess,
  processMark,
  processesOf,
} from '../packages/cli/src/process-identity.mjs'
import {
  giveSignInCode,
  pendingKeyFile,
  readSignInState,
  readStagedModel,
  runSignInListener,
  runDir,
  signInNow,
  signInStatePath,
  stageModel,
  stopSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { submitSignInCode } from '../packages/cli/src/signin-code.mjs'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { decodePayload, encodePayload, serverFnId } from '../packages/cli/src/wire.mjs'
import { stopBackgroundProcesses } from '../packages/cli/src/uninstall.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { withCodeSignIn } from './helpers/code-sign-in.mjs'
import { spawnDisposable } from './helpers/disposable.ts'

const MINUTE = 60_000
const LINK = 'https://openrouter.ai/auth?link=dead'

/** A harmless program of the user. `ended`: it was sent a signal, or is gone. */
function program(t) {
  const { child } = spawnDisposable(t, 'sleep', ['60'], { stdio: 'ignore' })
  const isEnded = async () => {
    // A signal that was sent arrives within this.
    await new Promise(done => setTimeout(done, 20))
    return child.exitCode !== null || child.signalCode !== null
  }
  return { pid: child.pid, isEnded }
}

/** The record of a listener that is gone, whose number `pid` has now. */
const RECORDS = {
  // `ps` counts in whole seconds.
  'of today': () => {
    const { identity, processStart } = processMark(process.pid)
    return { identity, processStart: processStart && processStart - MINUTE }
  },
  'of an older Kovo': () => ({}),
}
function leaveLink(home, pid, mark) {
  mkdirSync(runDir(home), { recursive: true })
  const expiresAt = Date.now() + 10 * MINUTE
  const state = { kind: 'waiting', pid, ...mark, sink: 'stage', way: 'code', url: LINK, expiresAt }
  writeFileSync(signInStatePath(home), JSON.stringify(state))
  const written = new Date(Date.now() - 5 * MINUTE)
  utimesSync(signInStatePath(home), written, written)
}

for (const [name, mark] of Object.entries(RECORDS))
  test(`the number of a listener belongs to another program (a record ${name}): a new link, an answer to a code, and it lives`, async t => {
    const other = program(t)
    const h = harness(t)
    withCodeSignIn(t, h)
    // The real stop, as in production.
    h.setup.stopSignInListener = home => stopSignInListener(home)
    const leave = () => leaveLink(h.home, other.pid, mark())

    leave()
    assert.equal(signInNow(h.home, Date.now()).stage, 'link_ended')
    const waited = await h.cli(['wait', '--json'])
    assert.match(waited.data.message, /The OpenRouter sign-in link ended before it was used\./)

    leave()
    const coded = await h.cli([
      'setup',
      '--json',
      '--full',
      '--app-current',
      '--signin-code',
      'c-1',
    ])
    assert.match(coded.data.message, /^Kovo did not use that code: no sign-in waits for one\./)
    assert.match(coded.data.message, /This is a fresh link: the earlier one has ended\./)
    assert.ok(coded.data.signInUrl)
    assert.notEqual(coded.data.signInUrl, LINK)
    assert.equal(await other.isEnded(), false, 'after a new sign-in')

    leave()
    await h.cli(['setup', '--json', '--full', '--skip-model-key'])
    assert.equal(existsSync(signInStatePath(h.home)), false)
    assert.equal(await other.isEnded(), false, 'after --skip-model-key')

    leave()
    assert.equal(stopBackgroundProcesses(h.home).kind, 'skipped')
    assert.equal(await other.isEnded(), false, 'after an uninstall')
  })

test('the listener itself is still ended, by a record of either form', async t => {
  for (const mark of [processMark, () => ({})]) {
    const h = harness(t)
    const listener = program(t)
    leaveLink(h.home, listener.pid, mark(listener.pid))
    // It wrote its record after it started.
    utimesSync(signInStatePath(h.home), new Date(), new Date())
    assert.equal(signInNow(h.home, Date.now()).kind, 'waiting')
    assert.match(stopBackgroundProcesses(h.home).detail, /the OpenRouter sign-in listener/)
    assert.equal(await listener.isEnded(), true)
  }
})

test('the record of a listener says which process it is', async t => {
  const h = harness(t)
  withCodeSignIn(t, h)
  await h.cli(['setup', '--json', '--full', '--signin-code'])
  const { pid, identity, processStart } = JSON.parse(readFileSync(signInStatePath(h.home), 'utf8'))
  assert.deepEqual({ identity, processStart }, { processStart: undefined, ...processMark(pid) })
})

test('the wait for what became of a code ends when the link does, also while its listener lives', async t => {
  const h = harness(t)
  leaveLink(h.home, process.pid, processMark(process.pid))
  const { expiresAt } = readSignInState(h.home)
  let now = Date.now()
  const sleep = async ms => {
    assert.ok(now < expiresAt, 'it no longer waits')
    now += Math.max(ms, MINUTE)
  }
  const end = await submitSignInCode({ now: () => now, sleep }, h.home, 'c-1')
  assert.deepEqual(end, { kind: 'none_waits' })
  assert.ok(now >= expiresAt)
})

/** A listener whose link ends after `timeoutMs`. */
const configOf = (home, madeAt, timeoutMs) => ({
  ...{ home, sink: 'stage', way: 'callback', conn: null, madeAt, timeoutMs },
})
const silent = () => createContext({ env: {}, stdout: () => {}, stderr: () => {} })
const fileOf = home => readFileSync(signInStatePath(home), 'utf8')

/** The record of a newer listener, process `pid`, whose link is open. */
const newerRecord = pid => ({
  ...{ kind: 'waiting', pid, ...processMark(pid), madeAt: 2_000, sink: 'stage', way: 'callback' },
  ...{ url: LINK, expiresAt: Date.now() + MINUTE },
})

test('a listener whose place is taken writes nothing any more, also when it only gets to its link then', async t => {
  const other = program(t)
  for (const [what, take] of Object.entries({
    'a newer link': home =>
      writeFileSync(signInStatePath(home), JSON.stringify(newerRecord(other.pid))),
    'no link: the user skips the key': home =>
      stopSignInListener(home, { kill: () => {}, isAlive: () => false }),
  })) {
    const { home } = harness(t)
    const old = runSignInListener(silent(), configOf(home, 1_000, 150))
    while (readSignInState(home)?.kind !== 'waiting') await new Promise(setImmediate)
    take(home)
    const after = existsSync(signInStatePath(home)) ? fileOf(home) : null
    await old
    assert.equal(existsSync(signInStatePath(home)) ? fileOf(home) : null, after, what)
    if (after === null) continue
    // Slow to start, it finds the newer link there.
    await runSignInListener(silent(), configOf(home, 1_000, 10))
    assert.equal(fileOf(home), after)
    // And it leaves the code that the user brings for the newer link.
    const code = giveSignInCode(home, other.pid, 'c-1')
    await runSignInListener(silent(), { ...configOf(home, 1_000, 10), way: 'code' })
    assert.equal(readFileSync(join(runDir(home), 'openrouter-signin-code'), 'utf8'), code)
    // The newest one takes the place.
    await runSignInListener(silent(), configOf(home, 3_000, 10))
    assert.equal(readSignInState(home).stage, 'link_ended')
  }
})

const source = name => JSON.stringify(new URL(`../packages/cli/src/${name}.mjs`, import.meta.url))
const IMPORTS = `const { runSignInListener, stageModel } = await import(${source('openrouter-signin')})
const { createContext } = await import(${source('util')})
`
/**
 * Another process runs `script` at the moment this one is about to put a file in the place `isPlace`, and this one goes on once that
 * process waits for its turn, or `isDone`.
 */
function atTheWrite(t, home, script, isPlace, isDone) {
  const rename = fs.renameSync
  const other = { child: null }
  const isThere = () =>
    isDone(other.child) ||
    readdirSync(runDir(home)).some(name => name.startsWith('openrouter-signin.claim.'))
  t.after(() => {
    fs.renameSync = rename
    syncBuiltinESMExports()
  })
  fs.renameSync = (from, to) => {
    if (other.child === null && isPlace(from, to)) {
      other.child = spawnDisposable(
        t,
        process.execPath,
        ['--input-type=module', '-e', `${IMPORTS}${script}`],
        { stdio: 'ignore' },
      ).child
      const cell = new Int32Array(new SharedArrayBuffer(4))
      while (!isThere()) Atomics.wait(cell, 0, 0, 2)
    }
    return rename(from, to)
  }
  syncBuiltinESMExports()
  return other
}

test('a listener that ends at the moment a newer one shows its link does not overwrite that link', async t => {
  const { home } = harness(t)
  const script = `await runSignInListener(createContext({ env: {} }), ${JSON.stringify(configOf(home, 2_000, MINUTE))})`
  const isNewer = child => readSignInState(home)?.pid === child.pid
  // The old one has looked whose file it is, and is about to write its end.
  const isEnd = (from, to) =>
    to === signInStatePath(home) && !readFileSync(from, 'utf8').includes('"waiting"')
  const newer = atTheWrite(t, home, script, isEnd, isNewer)
  await runSignInListener(silent(), configOf(home, 1_000, 10))
  const until = Date.now() + 5_000
  while (!isNewer(newer.child) && Date.now() < until) await new Promise(done => setTimeout(done, 5))
  const { pid, kind } = readSignInState(home)
  assert.deepEqual([pid, kind], [newer.child.pid, 'waiting'])
})

const OLDER = 'sk-or-v1-of-the-old-link'
const NEWER = 'sk-or-v1-of-the-newer-link'
const SERVER = 'http://127.0.0.1:8000'
const modelOf = key => ({ key, source: 'oauth', credit: { kind: 'ok', balanceUsd: null } })

/**
 * A sign-in helper whose link is open; `approve` lets it have the key `OLDER` and ends with what the browser shows (nothing for a code).
 * `keys`: what has reached the server, or the kept key. `at`: what happens while the helper checks its key, or while the server saves it.
 */
async function openHelper(t, sink, way, at = {}) {
  const { home } = harness(t)
  const saved = []
  const request = async (url, { body } = {}) => {
    if (url.startsWith(SERVER)) {
      // The server has no model yet.
      if (url.includes(serverFnId('listModels')))
        return {
          status: 200,
          headers: {},
          text: JSON.stringify(encodePayload({ result: [] }).t),
        }
      saved.push(decodePayload(JSON.parse(body)).data.key)
      await at.save?.()
      const text = JSON.stringify(encodePayload({ result: { ok: true, id: 'p-1' } }).t)
      return { status: 200, headers: {}, text }
    }
    if (url.endsWith('/credits')) await at.check?.()
    const answer = url.endsWith('/auth/keys') ? { key: OLDER } : { data: {} }
    return { status: 200, headers: {}, text: JSON.stringify(answer) }
  }
  const ctx = Object.assign(silent(), {
    request,
    sleep: () => new Promise(setImmediate),
    ...at.ctx,
  })
  const conn = sink === 'save' ? { url: SERVER, origin: SERVER } : null
  if (conn !== null) writeSession(home, { ...conn, token: 'c'.repeat(64) })
  const ended = runSignInListener(ctx, { ...configOf(home, 1_000, MINUTE), sink, way, conn })
  while (readSignInState(home)?.kind !== 'waiting') await new Promise(setImmediate)
  const { url } = readSignInState(home)
  const approve = async () => {
    let page = ''
    if (way === 'code') giveSignInCode(home, process.pid, 'c-1')
    else {
      const link = new URL(url).searchParams
      const back = new URL(link.get('callback_url'))
      back.hostname = '127.0.0.1'
      back.search = new URLSearchParams({ code: 'c-1', state: link.get('state') }).toString()
      page = await (await fetch(back)).text()
    }
    await ended
    return page
  }
  const keep = key => stageModel(silent(), home, modelOf(key))
  const keys = async () => {
    if (sink === 'save') return saved
    return existsSync(pendingKeyFile(home)) ? [(await readStagedModel(silent(), home)).key] : []
  }
  return { home, approve, keys, bring: key => (sink === 'save' ? saved.push(key) : keep(key)) }
}

/** What the browser shows after the old link was used. */
function assertSaysReplaced(page, way) {
  if (way === 'code') return
  assert.match(page, /A newer sign-in .*took the place of this link/)
  assert.match(page, /key from it was not saved/)
  assert.doesNotMatch(page, /failed|Connected/)
}

for (const sink of ['stage', 'save'])
  for (const way of ['callback', 'code'])
    test(`an old helper gets its approval after another took its place, and saves no key (${sink}, ${way})`, async t => {
      const other = program(t)
      const record = JSON.stringify(newerRecord(other.pid))

      // Setup could not read the file, so it did not end the helper.
      const old = await openHelper(t, sink, way)
      writeFileSync(signInStatePath(old.home), '{"kind":"wai')
      writeFileSync(signInStatePath(old.home), record)
      await old.bring(NEWER)
      if (way === 'code') {
        // The code for the newer one is not the old one's to take.
        giveSignInCode(old.home, other.pid, 'c-2')
        for (let looks = 0; looks < 5; looks++) await new Promise(setImmediate)
        assert.ok(existsSync(join(runDir(old.home), 'openrouter-signin-code')))
      }
      assertSaysReplaced(await old.approve(), way)
      assert.deepEqual(await old.keys(), [NEWER])
      assert.equal(fileOf(old.home), record)

      // At the last moment: the key is there and is being checked.
      const late = await openHelper(t, sink, way, {
        check: () => {
          writeFileSync(signInStatePath(late.home), record)
          return late.bring(NEWER)
        },
      })
      assertSaysReplaced(await late.approve(), way)
      assert.deepEqual(await late.keys(), [NEWER])
      assert.equal(fileOf(late.home), record)

      // The file is gone, or nobody can read it: it is not the helper's own either.
      for (const spoil of [fs.rmSync, file => writeFileSync(file, '{"kind":"wai')]) {
        const lost = await openHelper(t, sink, way)
        spoil(signInStatePath(lost.home))
        assertSaysReplaced(await lost.approve(), way)
        assert.deepEqual(await lost.keys(), [])
      }

      const own = await openHelper(t, sink, way)
      const page = await own.approve()
      if (way === 'callback') assert.match(page, /Connected/)
      assert.deepEqual(await own.keys(), [OLDER])
    })

test('a newer sign-in that comes while the server saves the key of the old one stays', async t => {
  const other = program(t)
  const record = JSON.stringify(newerRecord(other.pid))
  const old = await openHelper(t, 'save', 'callback', {
    save: () => writeFileSync(signInStatePath(old.home), record),
  })
  await old.approve()
  old.bring(NEWER)
  assert.equal(fileOf(old.home), record)
  assert.deepEqual(await old.keys(), [OLDER, NEWER])
})

test('a newer sign-in that comes while Windows encrypts the key of the old one stays', async t => {
  const other = program(t)
  const runner = async () => {
    writeFileSync(signInStatePath(old.home), JSON.stringify(newerRecord(other.pid)))
    await old.bring(NEWER)
    return { code: 0, stdout: 'ab12', stderr: '' }
  }
  const old = await openHelper(t, 'stage', 'callback', { ctx: { platform: 'win32', runner } })
  assertSaysReplaced(await old.approve(), 'callback')
  assert.deepEqual(await old.keys(), [NEWER])
})

test('a newer key that comes at the moment the old helper keeps its own waits for its turn, and stays', async t => {
  const old = await openHelper(t, 'stage', 'callback')
  const isKept = () =>
    existsSync(pendingKeyFile(old.home)) &&
    readFileSync(pendingKeyFile(old.home), 'utf8').includes(NEWER)
  const script = `await stageModel(createContext({ env: {} }), ${JSON.stringify(old.home)}, ${JSON.stringify(modelOf(NEWER))})`
  const newer = atTheWrite(
    t,
    old.home,
    script,
    (_from, to) => to === pendingKeyFile(old.home),
    isKept,
  )
  await old.approve()
  if (newer.child.exitCode === null) await new Promise(done => newer.child.once('exit', done))
  assert.deepEqual(await old.keys(), [NEWER])
})

test('before a process is ended the system is asked anew, and one that does not answer ends nothing', () => {
  const started = Date.parse('2026-12-29T14:05:00Z')
  let answer = { status: 0, stdout: 'Tue Dec 29 14:05:00 2026\n', stderr: '' }
  const port = { ...processesOf('darwin', () => answer), answers: () => true }
  const record = { pid: 50_001, startedAt: started, identity: null, processStart: started + 400 }
  const both = () => [isSameProcess, isSurelySameProcess].map(asks => asks(record, () => NaN, port))
  assert.deepEqual(both(), [true, true])
  // The number went to another program since.
  answer = { ...answer, stdout: 'Tue Dec 29 14:09:00 2026\n' }
  assert.deepEqual(both(), [true, false])
  answer = { status: null, stdout: '', stderr: '', error: new Error('no answer') }
  assert.deepEqual(both(), [true, false])
})
