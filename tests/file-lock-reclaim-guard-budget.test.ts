/**
 * scripts/lib/file-lock.mts reclaim guard (`<lock>.reclaim`): a guard held by a live holder that never lets go (a
 * frozen / SIGSTOPped holder, a reused PID) must not hang `withFileLockSync` forever. The guard wait is bounded by the
 * lock's own `timeoutMs`: acquire fails closed with `busyCode`; a release returns fn()'s value and leaves its own lock
 * to the `staleMs` reclaim. Real child processes (a hang shows up as the spawn timeout), < 5s.
 *
 * Boot-safe holders (QA 4a53c1e4c): the host-wide post-job lock lives in a reboot-surviving directory with
 * `staleMs`/`timeoutMs` = Infinity, so a holder judged by a bare PID probe wedges every waiter forever once a reboot or
 * crash hands that PID to an unrelated live process. Lock and guard texts carry the holder's boot id + PID start time:
 * a record naming a live PID on another boot, or with another start time, is reclaimed; a matching one is not.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { currentBootId, pidStartTime } from '../scripts/lib/file-lock.mts'
import { deadPid } from './helpers/lock-reclaim-race.ts'

const MOD = pathToFileURL(join(import.meta.dirname, '..', 'scripts', 'lib', 'file-lock.mts')).href
const OPTS = { staleMs: 60_000, timeoutMs: 300, retryMs: 2, label: 'guard', busyCode: 'GUARD_BUSY' }
/** A guard held by this (live) test process: never reaped as a dead holder's. */
const liveGuard = `${hostname()}\t${process.pid}\tfeedface0000`

function runChild(body: string) {
  const src = `const { withFileLockSync } = await import(${JSON.stringify(MOD)})\n${body}`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(r.signal, null, `child hung on the reclaim guard: ${r.stderr}`)
  return r
}

test('a stale lock behind a live-held reclaim guard fails closed with busyCode at the lock budget', t => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state.json')
  writeFileSync(`${state}.lock`, `${deadPid()}:deadbeef0000`)
  writeFileSync(`${state}.lock.reclaim`, liveGuard)
  const r = runChild(`
    try { withFileLockSync(${JSON.stringify(state)}, () => 'held', ${JSON.stringify(OPTS)}); console.log('held') }
    catch (err) { console.log(err.code) }`)
  assert.equal(r.stdout.trim(), 'GUARD_BUSY', r.stderr)
  assert.equal(
    existsSync(`${state}.lock`),
    true,
    'the judged lock is never touched without the guard',
  )
})

test('a release whose guard stays live-held returns fn() and leaves the lock to its stale reclaim', t => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state.json')
  const guard = `${state}.lock.reclaim`
  const r = runChild(`
    const { writeFileSync } = await import('node:fs')
    const v = withFileLockSync(${JSON.stringify(state)}, () => {
      writeFileSync(${JSON.stringify(guard)}, ${JSON.stringify(liveGuard)})
      return 7
    }, ${JSON.stringify(OPTS)})
    console.log(v)`)
  assert.equal(r.stdout.trim(), '7', r.stderr)
  assert.match(r.stderr, /release guard busy for 300ms; .* left to its 60000ms stale reclaim/)
  assert.equal(existsSync(`${state}.lock`), true)
})

test('a contender for a live lock never needs the reclaim guard, so it cannot block the owner release', t => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state.json')
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000`)
  // Whoever asks for the guard is told the guard is busy: the error names what the contender waited for.
  writeFileSync(`${state}.lock.reclaim`, liveGuard)
  const r = runChild(`
    try { withFileLockSync(${JSON.stringify(state)}, () => 'held', ${JSON.stringify({ ...OPTS, timeoutMs: 0 })}) }
    catch (err) { console.log(err.code, err.message) }`)
  assert.match(r.stdout, /^GUARD_BUSY guard: lock busy for 0ms/, r.stderr)
})

/** The post-job lock's budget (`staleMs` and `timeoutMs` = Infinity), or the same with a 300ms wait. */
const FOREVER = Number.POSITIVE_INFINITY
const BOUNDED = 300
/** Options source for a child (JSON cannot carry Infinity). */
const optsSrc = (timeoutMs: number) =>
  `{ staleMs: Infinity, timeoutMs: ${timeoutMs}, retryMs: 2, label: 'boot', busyCode: 'BUSY' }`
const BOOT = currentBootId()
const START = pidStartTime(process.pid)
const OTHER_BOOT = '00000000-0000-4000-8000-000000000000'
const linux = BOOT !== null && START !== null

function acquire(state: string, timeoutMs: number) {
  const src = `const { withFileLockSync } = await import(${JSON.stringify(MOD)})
    try { console.log(withFileLockSync(${JSON.stringify(state)}, () => 'held', ${optsSrc(timeoutMs)})) }
    catch (err) { console.log(err.code) }`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(r.signal, null, `child wedged on a recycled-PID holder: ${r.stderr}`)
  return r.stdout.trim()
}

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-boot-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'state.json')
}

test(
  'a lock naming a live PID from another boot is reclaimed under an Infinity budget',
  { skip: !linux },
  t => {
    const state = fixture(t)
    writeFileSync(
      `${state}.lock`,
      `${process.pid}:deadbeef0000:${hostname()}:${OTHER_BOOT}:${START}`,
    )
    assert.equal(acquire(state, FOREVER), 'held')
  },
)

test(
  'a lock naming a live PID with another start time (reused PID) is reclaimed',
  { skip: !linux },
  t => {
    const state = fixture(t)
    writeFileSync(
      `${state}.lock`,
      `${process.pid}:deadbeef0000:${hostname()}:${BOOT}:${Number(START) + 1}`,
    )
    assert.equal(acquire(state, FOREVER), 'held')
  },
)

test('a reclaim guard naming a live PID from another boot is reaped', { skip: !linux }, t => {
  const state = fixture(t)
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000:${hostname()}:${OTHER_BOOT}:${START}`)
  writeFileSync(
    `${state}.lock.reclaim`,
    `${hostname()}\t${process.pid}\tfeedface0000\t${OTHER_BOOT}\t${START}`,
  )
  assert.equal(acquire(state, FOREVER), 'held')
})

test(
  'a lock matching its live holder identity stays held (fails closed with busyCode)',
  { skip: !linux },
  t => {
    const state = fixture(t)
    const live = `${process.pid}:deadbeef0000:${hostname()}:${BOOT}:${START}`
    writeFileSync(`${state}.lock`, live)
    assert.equal(acquire(state, BOUNDED), 'BUSY')
    assert.equal(readFileSync(`${state}.lock`, 'utf8'), live)
  },
)

test('a legacy pid:nonce lock of a live PID keeps the PID probe (never taken over)', t => {
  const state = fixture(t)
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000`)
  assert.equal(acquire(state, BOUNDED), 'BUSY')
})

test('withFileLockSync writes its boot identity into the lock text', t => {
  const state = fixture(t)
  const src = `const { withFileLockSync } = await import(${JSON.stringify(MOD)})
    const { readFileSync } = await import('node:fs')
    console.log(withFileLockSync(${JSON.stringify(state)}, () => readFileSync(${JSON.stringify(`${state}.lock`)}, 'utf8'),
      ${optsSrc(BOUNDED)}))`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 4_000,
  })
  const [pid, nonce, host, boot, start] = r.stdout.trim().split(':')
  assert.match(pid ?? '', /^\d+$/, r.stderr)
  assert.match(nonce ?? '', /^[0-9a-f]{12}$/)
  assert.equal(host, hostname())
  assert.equal(boot, BOOT ?? '')
  if (linux) assert.match(start ?? '', /^\d+$/)
})
