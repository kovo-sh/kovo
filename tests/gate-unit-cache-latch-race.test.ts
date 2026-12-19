/**
 * QA ca421986d: a sweep-state latch write never overwrites a regression latch. The two writes are interleaved
 * deterministically: a `full_sweep_regression` latch lands while the `full_sweep_overdue` write is between its
 * existence check and its commit (inside the overdue body's `writeFileSync`). The regression must survive, and the
 * next on-time tick (`releaseSweepStateLatch`) must keep it, so consults stay off after a regression.
 */
import assert from 'node:assert/strict'
import fs, { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  latchConsult,
  readConsultLatch,
  releaseSweepStateLatch,
} from '../scripts/lib/gate-unit-cache-latch.mts'

function custody(t: TestContext): { env: NodeJS.ProcessEnv; dir: string } {
  const root = mkdtempSync(join(tmpdir(), 'gate-latch-race-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return { env: { KOVO_DATA_DIR: root }, dir: join(root, 'gate-unit-cache') }
}

/** Run `fn` with a regression latch written right after the overdue latch body is staged (once). */
function withRegressionDuringOverdueWrite(
  env: NodeJS.ProcessEnv,
  log: (l: string) => void,
  fn: () => void,
) {
  const real = fs.writeFileSync
  let fired = false
  fs.writeFileSync = ((...args: Parameters<typeof real>) => {
    real(...args)
    if (fired || !String(args[1]).includes('full_sweep_overdue')) return
    fired = true
    latchConsult(env, { reason: 'full_sweep_regression', sha: 'red' }, log)
  }) as typeof real
  syncBuiltinESMExports()
  try {
    fn()
  } finally {
    fs.writeFileSync = real
    syncBuiltinESMExports()
  }
  assert.ok(fired, 'the interleaved regression write ran')
}

test('a concurrent overdue write never overwrites a regression latch; the on-time release keeps it', t => {
  const { env, dir } = custody(t)
  const lines: string[] = []
  const log = (l: string) => lines.push(l)
  withRegressionDuringOverdueWrite(env, log, () =>
    latchConsult(env, { reason: 'full_sweep_overdue', sha: 'late' }, log),
  )
  assert.deepEqual(
    lines.filter(l => l.includes('GATE_UNIT_SHADOW_FAULT')),
    [],
    'no write faulted',
  )
  const held = readConsultLatch(env)
  assert.equal(held.kind, 'latched')
  assert.equal(held.kind === 'latched' && held.reason, 'full_sweep_regression')
  releaseSweepStateLatch(env, log)
  const after = readConsultLatch(env)
  assert.equal(
    after.kind === 'latched' && after.reason,
    'full_sweep_regression',
    'consults stay off',
  )
  assert.deepEqual(
    readdirSync(dir).filter(f => f.endsWith('.tmp')),
    [],
    'no staged latch body leaks',
  )
})

test('a regression still supersedes a held sweep-state latch, and an overdue write keeps a held regression', t => {
  const { env } = custody(t)
  const log = () => {}
  latchConsult(env, { reason: 'full_sweep_overdue', sha: 'late' }, log)
  latchConsult(env, { reason: 'full_sweep_regression', sha: 'red' }, log)
  latchConsult(env, { reason: 'full_sweep_unreadable', sha: 'late' }, log)
  const held = readConsultLatch(env)
  assert.equal(held.kind === 'latched' && held.reason, 'full_sweep_regression')
})

test('a sweep-state latch released between writes is latched again, and the first sweep-state reason sticks', t => {
  const { env } = custody(t)
  const log = () => {}
  latchConsult(env, { reason: 'full_sweep_overdue', sha: 'late' }, log)
  latchConsult(env, { reason: 'full_sweep_unreadable', sha: 'late' }, log)
  const first = readConsultLatch(env)
  assert.equal(first.kind === 'latched' && first.reason, 'full_sweep_overdue')
  releaseSweepStateLatch(env, log)
  assert.equal(readConsultLatch(env).kind, 'open')
  latchConsult(env, { reason: 'full_sweep_unreadable', sha: 'late' }, log)
  const again = readConsultLatch(env)
  assert.equal(again.kind === 'latched' && again.reason, 'full_sweep_unreadable')
})
