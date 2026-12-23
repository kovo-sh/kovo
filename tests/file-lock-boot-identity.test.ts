/**
 * scripts/lib/file-lock.mts boot-safe holders (QA 4a53c1e4c): the host-wide post-job lock lives in a reboot-surviving
 * directory with `staleMs`/`timeoutMs` = Infinity, so a holder judged by a bare PID probe wedges every waiter forever
 * once a reboot or crash hands that PID to an unrelated live process. The lock text and the reclaim-guard text carry
 * the holder's boot id + PID start time: a record naming a live PID on another boot, or with another start time, is
 * reclaimed; a record matching the live holder is not. Real child processes (a wedge shows up as the spawn timeout).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { currentBootId, pidStartTime } from '../scripts/lib/file-lock.mts'

const MOD = pathToFileURL(join(import.meta.dirname, '..', 'scripts', 'lib', 'file-lock.mts')).href
/** The post-job lock's budget (`staleMs` and `timeoutMs` = Infinity), or the same with a 300ms wait. */
const FOREVER = Number.POSITIVE_INFINITY
const BOUNDED = 300
/** Options source for a child (JSON cannot carry Infinity). */
const optsSrc = (timeoutMs: number) =>
  `{ staleMs: Infinity, timeoutMs: ${timeoutMs}, retryMs: 2, label: 'boot', busyCode: 'BUSY' }`
const HOST = hostname()
const BOOT = currentBootId()
const START = pidStartTime(process.pid)
const OTHER_BOOT = '00000000-0000-4000-8000-000000000000'
const linux = BOOT !== null && START !== null

function acquire(state: string, timeoutMs: number) {
  const src = `const { withFileLockSync } = await import(${JSON.stringify(MOD)})
    try { console.log(withFileLockSync(${JSON.stringify(state)}, () => 'held', ${optsSrc(timeoutMs)})) }
    catch (err) { console.log(err.code) }`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], { encoding: 'utf8', timeout: 4_000 })
  assert.equal(r.signal, null, `child wedged on a recycled-PID holder: ${r.stderr}`)
  return r.stdout.trim()
}

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-boot-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'state.json')
}

test('a lock naming a live PID from another boot is reclaimed under an Infinity budget', { skip: !linux }, t => {
  const state = fixture(t)
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000:${HOST}:${OTHER_BOOT}:${START}`)
  assert.equal(acquire(state, FOREVER), 'held')
})

test('a lock naming a live PID with another start time (reused PID) is reclaimed', { skip: !linux }, t => {
  const state = fixture(t)
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000:${HOST}:${BOOT}:${Number(START) + 1}`)
  assert.equal(acquire(state, FOREVER), 'held')
})

test('a reclaim guard naming a live PID from another boot is reaped', { skip: !linux }, t => {
  const state = fixture(t)
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000:${HOST}:${OTHER_BOOT}:${START}`)
  writeFileSync(`${state}.lock.reclaim`, `${HOST}\t${process.pid}\tfeedface0000\t${OTHER_BOOT}\t${START}`)
  assert.equal(acquire(state, FOREVER), 'held')
})

test('a lock matching its live holder identity stays held (fails closed with busyCode)', { skip: !linux }, t => {
  const state = fixture(t)
  const live = `${process.pid}:deadbeef0000:${HOST}:${BOOT}:${START}`
  writeFileSync(`${state}.lock`, live)
  assert.equal(acquire(state, BOUNDED), 'BUSY')
  assert.equal(readFileSync(`${state}.lock`, 'utf8'), live)
})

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
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], { encoding: 'utf8', timeout: 4_000 })
  const [pid, nonce, host, boot, start] = r.stdout.trim().split(':')
  assert.match(pid ?? '', /^\d+$/, r.stderr)
  assert.match(nonce ?? '', /^[0-9a-f]{12}$/)
  assert.equal(host, HOST)
  assert.equal(boot, BOOT ?? '')
  if (linux) assert.match(start ?? '', /^\d+$/)
})
