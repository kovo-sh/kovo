/** A tests-only machine that the test itself holds in a rig's lease ledger, and who waits for it there. */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { releasePlacementLease, transactPlacement } from '../../scripts/lib/pool-leases.mjs'

/** Longer than any test: a waiter that looks again was told to. */
export const NO_POLL = { KOVO_MERGE_GATE_PLACE_POLL_SEC: '86400' }

/** Lease all of `node` until the returned call. */
export function holdMachine(env: NodeJS.ProcessEnv, node: string): () => void {
  const { lease } = transactPlacement({
    env,
    jobKind: 'generic',
    select: () => ({ action: 'place', node }),
    lease: () => ({
      ...{ jobKind: 'generic', caller: 'test', pid: process.pid, ttlMs: 600_000 },
      ...{ cores: 64, ramGb: 250, containers: 0 },
    }),
  })
  assert.ok(lease)
  return () => assert.ok(releasePlacementLease(lease.id, { env }))
}

/** How often a job of the rig `dir` looked at the pool and was refused. */
export const refusals = (dir: string): number => {
  const path = join(dir, 'state/pool-events.jsonl')
  if (!existsSync(path)) return 0
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter(l => l.includes('"type":"wait"')).length
}

/** A merge gate of the rig `dir` stands in line for a machine. */
export const gateWaits = (dir: string): boolean => {
  const board = join(dir, 'pool-tests-only-gates')
  return existsSync(board) && readdirSync(board).some(n => n.endsWith('.json'))
}
