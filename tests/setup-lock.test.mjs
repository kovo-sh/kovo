// @linux-only: one case reads a real process in /proc
/**
 * A setup lock is judged by the process that wrote it, on every system (hermetic: temp dirs, stand-ins for `ps`, PowerShell and
 * the signal to a pid; no program is started):
 *   - an owner that lives keeps the lock; one that is gone, or whose pid belongs to a process that started later, does not
 *   - a lock without an identity (an older Kovo) is judged by when it was written
 *   - a system that does not answer never frees a lock, and the uptime of the computer plays no part
 *   - who finds a live setup reads which process it is, since when, and the way out
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import os, { tmpdir } from 'node:os'
import { join } from 'node:path'
import { syncBuiltinESMExports } from 'node:module'
import test from 'node:test'
import { agentWaits, startWait } from '../packages/cli/src/agent-wait.mjs'
import { processesOf } from '../packages/cli/src/process-identity.mjs'
import {
  acquireSetupLock,
  activeSetupRun,
  lockHolder,
  lockRecord,
} from '../packages/cli/src/setup-lock.mjs'
import { setupRunsText } from '../packages/cli/src/setup-job-report.mjs'

const MINUTE = 60_000
/** When the lock was taken: a whole second, as `ps` prints it. */
const TAKEN = Date.parse('2026-12-29T14:05:00Z')
const OTHERS = ['win32', 'darwin']

function lockHome(t, record) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-setup-lock-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, 'run'))
  if (record) writeFileSync(lockOf(home), `${JSON.stringify(record)}\n`)
  return home
}
const lockOf = home => join(home, 'run', 'setup.lock')

/** What the system prints for a process that started at `ms`. */
function printed(platform, ms) {
  if (platform === 'win32') return String((BigInt(Math.floor(ms)) + 62_135_596_800_000n) * 10_000n)
  const [day, date, month, year, time] = new Date(ms).toUTCString().replace(',', '').split(' ')
  return `${day} ${month} ${date.replace(/^0/, ' ')} ${time} ${year}`
}

/**
 * A system on which the pid answers `signal` (an error code, or null) and belongs to a process that started at `started`
 * (null: the system does not say).
 */
function system(t, platform, { started, signal = null }) {
  let asked = 0
  // One stand-in at a time: several are not taken back in order.
  t.mock.restoreAll()
  t.mock.method(process, 'kill', () => {
    if (signal !== null) throw Object.assign(new Error(signal), { code: signal })
    return true
  })
  const port = processesOf(platform, () => {
    asked++
    return started === null
      ? { status: null, stdout: '', stderr: '', error: new Error('no answer') }
      : { status: 0, stdout: `${printed(platform, started)}\n`, stderr: '' }
  })
  return { port, asked: () => asked }
}

let pid = 40_000
/** A lock that a process of its own took on Windows or a Mac. `processStart`: what it knew of its start. */
const taken = extra => ({
  pid: ++pid,
  step: 'model_key',
  startedAt: new Date(TAKEN).toISOString(),
  identity: null,
  ...extra,
})
const marked = () => taken({ processStart: TAKEN - 400 })
const holder = (home, port) => lockHolder(lockOf(home), process.pid, 'stale', port)

for (const platform of OTHERS) {
  test(`${platform}: a lock is held by the very process that took it and by no later one with its number`, t => {
    for (const record of [marked, () => taken({})]) {
      const cases = [
        { name: 'the owner lives', started: TAKEN - 1_000, held: true },
        { name: 'its number has another process', started: TAKEN + 9 * MINUTE, held: false },
        { name: 'the system does not answer', started: null, held: true },
      ]
      for (const { name, started, held } of cases) {
        const owner = record()
        const home = lockHome(t, owner)
        const { port } = system(t, platform, { started })
        assert.deepEqual(holder(home, port), held ? owner : null, name)
        const next = acquireSetupLock(home, TAKEN + 10 * MINUTE, process.pid, port)
        assert.equal(next.kind, held ? 'busy' : 'acquired', name)
        next.release?.()
      }
      const home = lockHome(t, record())
      const gone = system(t, platform, { started: TAKEN, signal: 'ESRCH' })
      assert.equal(holder(home, gone.port), null, 'it is gone')
      assert.equal(gone.asked(), 0, 'no program is started for a number that does not answer')
    }
  })

  test(`${platform}: taking a lock starts no program, and two setups at once exclude each other`, t => {
    const home = lockHome(t)
    const { port, asked } = system(t, platform, { started: performance.timeOrigin - 1_000 })
    const first = acquireSetupLock(home, Date.now(), process.pid, port)
    assert.equal(first.kind, 'acquired')
    assert.equal(asked(), 0)
    const written = JSON.parse(readFileSync(lockOf(home), 'utf8'))
    assert.equal(written.processStart, performance.timeOrigin)
    assert.equal(written.identity, null, 'an older Kovo goes by the number and leaves it alone')
    const second = () => acquireSetupLock(home, Date.now(), 1, port)
    assert.equal(second().owner.pid, process.pid)
    // The same record seen from another process, which has to ask, once.
    const seen = { ...written, pid: ++pid }
    writeFileSync(lockOf(home), JSON.stringify(seen))
    assert.deepEqual([second().owner, second().owner], [seen, seen])
    assert.equal(asked(), 1)
    writeFileSync(lockOf(home), JSON.stringify(written))
    first.release()
    assert.equal(second().kind, 'acquired')
  })
}

test("a number that belongs to another user's process: Windows asks which one, elsewhere it is not this user's", t => {
  const service = { started: TAKEN + 9 * MINUTE, signal: 'EPERM' }
  const elevated = { started: TAKEN - 1_000, signal: 'EPERM' }
  const held = (platform, at, record) =>
    holder(lockHome(t, record), system(t, platform, at).port) !== null
  for (const record of [marked, () => taken({})]) {
    assert.equal(held('win32', service, record()), false, 'a service has the number now')
    assert.equal(held('win32', elevated, record()), true, "the user's own setup, as administrator")
    assert.equal(held('darwin', elevated, record()), false)
    assert.equal(held('linux', elevated, record()), false)
  }
})

test(
  'linux: a lock without identity is held unless the process started after it was written',
  { skip: process.platform !== 'linux' && 'needs /proc' },
  t => {
    const at = ms =>
      lockHome(t, taken({ pid: process.ppid, startedAt: new Date(ms).toISOString() }))
    assert.equal(activeSetupRun(at(Date.now()))?.pid, process.ppid)
    assert.equal(activeSetupRun(at(TAKEN - 365 * 24 * 60 * MINUTE)), null)
    const itself = lockHome(t, lockRecord(process.ppid, 0))
    assert.equal(
      activeSetupRun(itself)?.pid,
      process.ppid,
      'with an identity the time says nothing',
    )
  },
)

test('a shutdown that does not set the uptime back: the lock, a damaged one and a wait from before count no more', t => {
  const original = os.uptime
  os.uptime = () => 365 * 24 * 3_600
  syncBuiltinESMExports()
  t.after(() => {
    os.uptime = original
    syncBuiltinESMExports()
  })
  const before = new Date(performance.timeOrigin - MINUTE)
  // Its number is this very process's now.
  const old = taken({ pid: process.pid, startedAt: before.toISOString(), processStart: +before })
  for (const record of [old, { ...old, processStart: undefined }]) {
    const home = lockHome(t, record)
    assert.equal(lockHolder(lockOf(home), process.pid, 'held'), null)
    const wait = join(home, 'run', 'agent-wait-old.json')
    writeFileSync(wait, JSON.stringify({ ...record, waitsFor: 'model_key' }))
    assert.equal(agentWaits(home, 'model_key'), false)
    const own = startWait(home, 'model_key')
    assert.equal(agentWaits(home, 'model_key'), true)
    own.end()
  }
  const damaged = lockHome(t)
  writeFileSync(lockOf(damaged), '\0\0\0')
  assert.equal(activeSetupRun(damaged)?.pid, 0, 'just written: its writer may still be at it')
  utimesSync(lockOf(damaged), before, before)
  assert.equal(activeSetupRun(damaged), null)
})

test('who finds a live setup reads its process, its step, since when, and the way out', () => {
  const owner = taken({ pid: 3460 })
  const text = (platform, now = TAKEN + MINUTE) =>
    setupRunsText(owner, 'model_key', { platform, now })
  assert.match(
    text('win32'),
    /^Kovo setup is already running \(step: model_key\) in process 3460 since \d\d:\d\d\. .*If nothing moves, close the window it runs in, or end that process with `taskkill \/PID 3460 \/F`/,
  )
  assert.match(text('darwin'), /`kill 3460`/)
  assert.match(text('linux', TAKEN + 3 * 24 * 60 * MINUTE), /since \d+ Dec, \d\d:\d\d\./)
  const unread = { ...owner, pid: 0 }
  assert.doesNotMatch(setupRunsText(unread, 'x', { platform: 'linux', now: TAKEN }), /process|kill/)
})
