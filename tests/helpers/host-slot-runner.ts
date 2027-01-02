/**
 * Runners sharing one real host test-slot pool (scripts/run-fast-tests.mjs createTestSlotPool under custody), each with
 * its own pid and capacity, over a hermetic temp slot dir.
 */
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, type TestContext } from 'node:test'

import type { GateLane } from '../../scripts/lib/dynamic-test-slots.mts'
import { createTestSlotCustody, type HostSlotPool } from '../../scripts/lib/test-slot-custody.mts'

const fast = (await import('../../scripts/run-fast-tests.mjs' as string)) as {
  createTestSlotPool(o: {
    dir: string
    slots: number
    capacity?: () => number
    sharedCapacity?: (() => number) | null
    lane?: GateLane | null
    reservedSlots?: number
    pid?: number
    isAlive?: (pid: number) => boolean
  }): HostSlotPool & { releaseAll(): void }
}
export const { createTestSlotPool } = fast

export const tick = () => new Promise(res => setTimeout(res, 30))

// Removed once every test's runners released their slots (per-test `after` hooks run before this file-level one).
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
export function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-slot-capacity-'))
  roots.push(dir)
  return dir
}

/** One runner (its own pid) over a shared slot dir whose capacity the test moves. */
export function runner(
  t: TestContext,
  o: {
    dir: string
    pid: number
    slots: number
    reservedSlots: number
    capacity: () => number
    sharedCapacity?: () => number
    lane?: GateLane
  },
) {
  const pool = fast.createTestSlotPool({ ...o, isAlive: () => true })
  const custody = createTestSlotCustody(pool)
  t.after(() => {
    custody.releaseParked()
    pool.releaseAll()
  })
  return custody
}
export const heldSlots = (dir: string): number[] =>
  readdirSync(dir)
    .flatMap(n => (n.startsWith('slot-') && !n.endsWith('.tmp') ? [Number(n.slice(5))] : []))
    .sort((a, b) => a - b)
