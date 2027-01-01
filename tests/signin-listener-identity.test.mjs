// The sign-in listener is known by more than its process number. After a restart within the 15 minutes of the link, that number can be
// another program's: its link has ended then, a code for it gets an answer, and no command ends that program.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs'
import test from 'node:test'
import {
  isSameProcess,
  isSurelySameProcess,
  processMark,
  processesOf,
} from '../packages/cli/src/process-identity.mjs'
import {
  readSignInState,
  runDir,
  signInNow,
  signInStatePath,
  stopSignInListener,
} from '../packages/cli/src/openrouter-signin.mjs'
import { submitSignInCode } from '../packages/cli/src/signin-code.mjs'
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
