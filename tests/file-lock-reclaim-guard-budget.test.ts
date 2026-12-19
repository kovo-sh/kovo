/**
 * scripts/lib/file-lock.mts reclaim guard (`<lock>.reclaim`): a guard held by a live holder that never lets go (a
 * frozen / SIGSTOPped holder, a reused PID) must not hang `withFileLockSync` forever. The guard wait is bounded by the
 * lock's own `timeoutMs`: acquire fails closed with `busyCode`; a release returns fn()'s value and leaves its own lock
 * to the `staleMs` reclaim. Real child processes (a hang shows up as the spawn timeout), < 5s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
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
