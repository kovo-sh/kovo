/**
 * QA bug-hunt e46a64f6f: pool-headroom `priorityRefusal` reserves merge-gate capacity against static checks only on
 * nodes a merge gate can land on. Under a fresh gate demand a `gateDisabled` node takes a static check that fits it;
 * a gate-capable node with the same headroom still refuses it (`gates_saturated`, cause `merge_gate_reservation`), and
 * hot `io` PSI still refuses the check on the gateDisabled node. A tests-only machine is no place for a waiting gate
 * either: with the size of a Mac it takes a pre-queue check, alone or beside gate-capable nodes that refuse it.
 * Real `pickWithLeases` over an in-memory lease store: a waiting merge-gate pick records the demand. No child processes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { memoryBoard, type WaiterBoard } from '../scripts/lib/pool-scheduler-priority.mts'

type Row = Record<string, unknown>
type Rejected = { node: string; reason: string; cause?: string }
type Decision = { action: string; reason?: string; node?: string; rejected?: Rejected[] }
const { pickWithLeases } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  pickWithLeases: (
    nodes: Row[],
    opts: Row,
    leaseOpts: { store: unknown; board: WaiterBoard; env: Record<string, string> },
  ) => { decision: Decision }
}

const GB = 1024 * 1024
const FULL = 'kovo-full'
const SLOW = 'kovo-slow'
const FAST = 'kovo-fast'
/** Load 20 of 27.2 usable cores: room for one check (4 floor cores), but not for a merge gate (4 more) beside it. */
const node = (name: string, over: Row = {}, memAvailGb = 110): Row => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1: 20,
  load5: 20,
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
const slow = (over: Row = {}) => node(SLOW, { gateDisabled: true, ...over })
const quiet = <T>(fn: () => T): T => {
  const write = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    return fn()
  } finally {
    process.stderr.write = write
  }
}

/** A pick over one fresh ledger; `demand`: a merge gate already waits on a full gate-capable remote. */
function pool(demand: boolean) {
  const store = createMemoryLeaseStore()
  const board = memoryBoard()
  const pick = (rows: Row[], job: string): Decision =>
    quiet(() => pickWithLeases(rows, { job }, { store, board, env: {} }).decision)
  if (demand) {
    const gate = pick([node(FULL, {}, 6), slow()], 'merge-gate')
    assert.equal(gate.action, 'wait', JSON.stringify(gate))
    const worker = pick([node(FAST)], 'coding-worker')
    assert.equal(worker.reason, 'gate_priority', 'the wait records fresh gate demand')
  }
  return pick
}

const MAC = 'kovo-mac'
/** An idle Mac: a check fits it, but not a merge gate beside the check. */
const mac = () => {
  const size = { nproc: 10, memTotalKb: 16 * GB, load1: 1, load5: 1, reserveRamGb: 2 }
  return node(MAC, { ...size, testsOnly: true, os: 'darwin', hasDocker: false, hasKvm: false }, 11)
}

describe('merge-gate reservation scope under fresh gate demand', () => {
  for (const beside of [[], [node(FAST)]])
    it(`an idle tests-only machine takes a pre-queue check beside ${beside.length} full node(s)`, () => {
      const d = pool(true)([...beside, mac()], 'pre-enqueue-check')
      assert.deepEqual([d.action, d.node], ['place', MAC], JSON.stringify(d))
    })

  for (const job of ['pre-enqueue-check', 'worker-gate']) {
    it(`${job} places on a gateDisabled node that fits it`, () => {
      const d = pool(true)([node(FULL, {}, 6), slow()], job)
      assert.deepEqual([d.action, d.node], ['place', SLOW], JSON.stringify(d))
    })

    it(`negative control: ${job} still yields the reservation on a gate-capable node`, () => {
      const held = pool(true)([node(FAST)], job)
      assert.deepEqual([held.action, held.reason], ['wait', 'gates_saturated'])
      assert.equal(held.rejected?.[0]?.cause, 'merge_gate_reservation', JSON.stringify(held))
      const free = pool(false)([node(FAST)], job)
      assert.deepEqual([free.action, free.node], ['place', FAST], JSON.stringify(free))
    })

    it(`negative control: hot io PSI still refuses ${job} on the gateDisabled node`, () => {
      const hot = slow({ pressure: { io: { avg10: 90, avg60: 0 } } })
      const d = pool(true)([hot], job)
      assert.deepEqual([d.action, d.reason], ['wait', 'gates_saturated'], JSON.stringify(d))
      assert.equal(d.rejected?.[0]?.cause, 'io_pressure', JSON.stringify(d))
    })
  }
})
