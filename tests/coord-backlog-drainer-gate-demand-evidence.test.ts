/**
 * The backlog drainer admits workers only on readable pool-lease evidence: a lease ledger whose merge-gate demand or
 * last-placed map is malformed fails closed instead of reading as "no merge gate waiting" (which would admit coding
 * workers past gate priority). Hermetic temp state dir; the real readDrainerFleet ledger read.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { readDrainerFleet } from '../scripts/lib/coord-backlog-drainer.mts'
import { writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'

const ROOT = join(import.meta.dirname, '..')

test('a malformed gate demand or last-placed map in the lease ledger refuses admission', t => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-gate-demand-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { ...suiteStateEnv(dir), KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json') }
  const ledger = (extra: object) =>
    writeFileAtomic(env.KOVO_POOL_LEASES_PATH, JSON.stringify({ version: 2, leases: [], ...extra }))

  const fresh = { ts: Date.now(), label: 'merge-gate' }
  ledger({ gateDemand: fresh, lastPlacedAt: { 'kovo-worker-1': 1 } })
  assert.deepEqual(readDrainerFleet(env, [], ROOT).pool.gateDemand, fresh)
  ledger({ gateDemand: null })
  assert.equal(readDrainerFleet(env, [], ROOT).pool.gateDemand, null)

  ledger({ gateDemand: { ts: 'soon', label: 'merge-gate' } })
  assert.throws(() => readDrainerFleet(env, [], ROOT), /malformed pool lease gateDemand/)
  ledger({ gateDemand: 'merge-gate' })
  assert.throws(() => readDrainerFleet(env, [], ROOT), /malformed pool lease gateDemand/)
  ledger({ lastPlacedAt: { 'kovo-worker-1': 'yesterday' } })
  assert.throws(() => readDrainerFleet(env, [], ROOT), /malformed pool lease lastPlacedAt/)
})
