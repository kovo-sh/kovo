/**
 * scripts/lib/file-lock.mts stale reclaim (pool-leases, worker-registry, ci-heal-state, wave-ledger …): a reclaimer
 * that judged a dead holder's lock stale must never remove a fresh lock taken meanwhile, and a third contender must
 * never win the lock while a reclaim is in flight. The old rename-to-tombstone + link-back reclaim moved a live
 * holder's lock aside, so a third contender created the lock in that gap and two processes held it at once.
 * Real processes race the real primitive; the in-process reclaimer is paused at its stale read (< 5s).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { withFileLockSync } from '../scripts/lib/file-lock.mts'
import { deadPid, runReclaimRace } from './helpers/lock-reclaim-race.ts'

const MOD = pathToFileURL(join(import.meta.dirname, '..', 'scripts', 'lib', 'file-lock.mts')).href
const OPTS = { staleMs: 60_000, timeoutMs: 4000, retryMs: 2, label: 'race', busyCode: 'RACE_BUSY' }

test('a dead holder lock is reclaimed by one contender at a time; no third contender shares the lock', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state.json')
  const lock = `${state}.lock`
  const staleText = `${deadPid()}:deadbeef0000`
  writeFileSync(lock, staleText)
  const res = await runReclaimRace(t, {
    dir,
    lock,
    staleText,
    childBody: `
      const { withFileLockSync } = await import(${JSON.stringify(MOD)})
      withFileLockSync(${JSON.stringify(state)}, () => critical(dir, name), ${JSON.stringify(OPTS)})
      return 'held'`,
    parentAcquire: critical => {
      withFileLockSync(state, critical, OPTS)
      return 'held'
    },
  })
  assert.deepEqual(res.violations, [], `two holders at once: ${JSON.stringify(res.outcomes)}`)
  assert.equal(res.outcomes.A, 'held')
  assert.equal(res.outcomes.B, 'held')
  if (res.emptied) assert.equal(res.outcomes.C, 'held')
})

test('release and reclaim leave no guard or side files behind', () => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-clean-'))
  try {
    const state = join(dir, 'state.json')
    writeFileSync(`${state}.lock`, `${deadPid()}:deadbeef0000`)
    assert.equal(
      withFileLockSync(state, () => 7, OPTS),
      7,
    )
    assert.deepEqual(readdirSync(dir), [])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
