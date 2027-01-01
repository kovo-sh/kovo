/**
 * QA bug-hunt b91d56d4b (P1): a normal pre-enqueue check that yields to a critical waiter is never refused
 * `node_gate_disabled` by the gateDisabled node left over after the yield: it places there (PRECHECK-W4 a), and waits
 * (`priority_yield`) when every node it can take is held. pool-scheduler `pickWithLeases` builds one candidate set
 * (gateDisabled nodes dropped for the merge-gate class) for the yield, selection and the waiter post. Negative controls:
 * a merge gate that can only reach a gateDisabled node is refused (permanent); a coding worker places there.
 * Real `pickWithLeases` over an in-memory lease store + admission board; no child processes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { memoryBoard, type WaiterBoard } from '../scripts/lib/pool-scheduler-priority.mts'

type Row = Record<string, unknown>
type Decision = { action: string; reason?: string; node?: string; behind?: string }
const { pickWithLeases } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  pickWithLeases: (
    nodes: Row[],
    opts: Row,
    leaseOpts: { store: unknown; board: WaiterBoard; env: Record<string, string> },
  ) => { decision: Decision }
}

const GB = 1024 * 1024
const W1 = 'kovo-worker-1'
const SLOW = 'kovo-slow'
/** `memAvailGb` 6: below the RAM safety ceiling, so even a critical pick waits (posting its waiter); 110: free. */
const node = (memAvailGb = 110, over: Row = {}): Row => ({
  name: W1,
  host: W1,
  local: false,
  interactive: false,
  online: true,
  load1: 6,
  load5: 6,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: memAvailGb * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...over,
})
const slow = () => node(110, { name: SLOW, host: SLOW, gateDisabled: true })
const quiet = <T>(fn: () => T): T => {
  const write = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    return fn()
  } finally {
    process.stderr.write = write
  }
}

describe('a yielding pre-enqueue check on a pool with a gateDisabled node', () => {
  const setup = () => {
    const board = memoryBoard()
    const store = createMemoryLeaseStore()
    const pick = (rows: Row[], o: Row) =>
      quiet(
        () =>
          pickWithLeases(
            rows,
            { job: 'pre-enqueue-check', noLease: true, ...o },
            { store, board, env: {} },
          ).decision,
      )
    const critical = pick([node(6)], { priority: 'critical', leasePid: process.pid })
    assert.equal(critical.action, 'wait', JSON.stringify(critical))
    assert.deepEqual(
      board.list().map(w => w.nodes),
      [[W1]],
    )
    return pick
  }

  it('places on the gateDisabled node the waiter does not hold, and waits when every node is held', () => {
    const pick = setup()
    const spilled = pick([node(), slow()], { priority: 'normal', leasePid: process.ppid })
    assert.deepEqual([spilled.action, spilled.node], ['place', SLOW], JSON.stringify(spilled))
    const normal = pick([node()], { priority: 'normal', leasePid: process.ppid })
    assert.deepEqual(
      [normal.action, normal.reason, normal.behind],
      ['wait', 'priority_yield', 'pre-enqueue-check:critical'],
      JSON.stringify(normal),
    )
  })

  it('a critical check that waits for both nodes holds coding work back from the gate node only', () => {
    const board = memoryBoard()
    const store = createMemoryLeaseStore()
    const pick = (rows: Row[], o: Row) =>
      quiet(
        () =>
          pickWithLeases(rows, { noLease: true, ...o }, { store, board, env: {} }).decision,
      )
    const full = [node(6), node(6, { name: SLOW, host: SLOW, gateDisabled: true })]
    const critical = { priority: 'critical', leasePid: process.pid }
    assert.equal(pick(full, { job: 'pre-enqueue-check', ...critical }).action, 'wait')
    assert.deepEqual(
      board.list().map(w => w.nodes),
      [[W1]],
    )
    const coding = { job: 'coding-worker', priority: 'normal', leasePid: process.ppid }
    const onSlow = pick([node(), slow()], coding)
    assert.deepEqual([onSlow.action, onSlow.node], ['place', SLOW], JSON.stringify(onSlow))
    assert.equal(pick([node()], coding).reason, 'priority_yield')
    // A critical coding job still goes first everywhere.
    board.drop(board.list()[0]?.owner ?? '')
    assert.equal(pick(full, { job: 'coding-worker', ...critical }).action, 'wait')
    assert.deepEqual(
      board.list().map(w => w.nodes),
      [[W1, SLOW]],
    )
  })

  it('negative controls: a merge gate pinned to the gateDisabled node is refused; a coding worker places there', () => {
    const pick = setup()
    const pinned = pick([slow()], {
      job: 'merge-gate',
      priority: 'normal',
      leasePid: process.ppid,
    })
    assert.deepEqual([pinned.action, pinned.reason], ['refuse', 'node_gate_disabled'])
    const coding = pick([node(), slow()], {
      job: 'coding-worker',
      priority: 'normal',
      leasePid: process.ppid,
    })
    assert.deepEqual([coding.action, coding.node], ['place', SLOW], JSON.stringify(coding))
  })
})
