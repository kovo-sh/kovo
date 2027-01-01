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
  readSignInState,
  runSignInListener,
  runDir,
  signInNow,
  signInStatePath,
  stopSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { submitSignInCode } from '../packages/cli/src/signin-code.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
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

test('a listener whose place is taken writes nothing any more, also when it only gets to its link then', async t => {
  const other = program(t)
  for (const [what, take] of Object.entries({
    'a newer link': home => {
      const newer = { kind: 'waiting', pid: other.pid, ...processMark(other.pid), madeAt: 2_000 }
      const link = { sink: 'stage', way: 'callback', url: LINK, expiresAt: Date.now() + MINUTE }
      writeFileSync(signInStatePath(home), JSON.stringify({ ...newer, ...link }))
    },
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

test('a listener that ends at the moment a newer one shows its link does not overwrite that link', async t => {
  const { home } = harness(t)
  const source = name => JSON.stringify(new URL(`../packages/cli/src/${name}.mjs`, import.meta.url))
  const script = `const { runSignInListener } = await import(${source('openrouter-signin')})
const { createContext } = await import(${source('util')})
await runSignInListener(createContext({ env: {} }), ${JSON.stringify(configOf(home, 2_000, MINUTE))})`
  const rename = fs.renameSync
  let newer = null
  const isThere = () =>
    readSignInState(home)?.pid === newer.pid ||
    readdirSync(runDir(home)).some(name => name.startsWith('openrouter-signin.claim.'))
  t.after(() => {
    fs.renameSync = rename
    syncBuiltinESMExports()
  })
  // The old one has looked whose file it is, and is about to write its end.
  fs.renameSync = (from, to) => {
    if (
      newer === null &&
      to === signInStatePath(home) &&
      !readFileSync(from, 'utf8').includes('"waiting"')
    ) {
      newer = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', script], {
        stdio: 'ignore',
      }).child
      const cell = new Int32Array(new SharedArrayBuffer(4))
      while (!isThere()) Atomics.wait(cell, 0, 0, 2)
    }
    return rename(from, to)
  }
  syncBuiltinESMExports()
  await runSignInListener(silent(), configOf(home, 1_000, 10))
  const until = Date.now() + 5_000
  while (readSignInState(home)?.pid !== newer.pid && Date.now() < until)
    await new Promise(done => setTimeout(done, 5))
  assert.deepEqual([readSignInState(home).pid, readSignInState(home).kind], [newer.pid, 'waiting'])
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
