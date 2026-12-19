/**
 * QA bug-hunt b91d56d4b (P2): pool-headroom `selectNodeForProfile` holds a worker-class pick on fresh merge-gate demand
 * (`gate_priority`) only when one of the pick's candidate nodes is a remote the waiting gate could drain to
 * (`gateDemandRemotes`). A pick only a gateDisabled node can take never parks pool-wide; a pick that could land on a
 * gate-capable remote still waits (negative control), and with no demand it places there.
 * Real `selectNode` (pool-scheduler) over in-memory node rows; no child processes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

type Row = Record<string, unknown>
type Decision = { action: string; reason?: string; node?: string }
const { selectNode } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  selectNode: (nodes: Row[], job: string, inflight: Row, opts: Row) => Decision
}

const GB = 1024 * 1024
const node = (name: string, over: Row = {}): Row => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1: 2,
  load5: 2,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 110 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...over,
})
const SLOW = 'kovo-slow'
const FAST = 'kovo-fast'
const demand = { ts: Date.now(), label: 'merge-gate' }

describe('gate_priority hold scope', () => {
  it('a coding worker whose only candidate is a gateDisabled node places despite live gate demand', () => {
    const d = selectNode(
      [node(SLOW, { gateDisabled: true })],
      'coding-worker',
      {},
      { gateDemand: demand },
    )
    assert.deepEqual([d.action, d.node], ['place', SLOW], JSON.stringify(d))
  })

  it('negative control: a pick that could land on a gate-capable remote still waits gate_priority', () => {
    const pool = [node(SLOW, { gateDisabled: true }), node(FAST)]
    const held = selectNode(pool, 'coding-worker', {}, { gateDemand: demand })
    assert.deepEqual([held.action, held.reason], ['wait', 'gate_priority'], JSON.stringify(held))
    const free = selectNode([node(FAST)], 'coding-worker', {}, { gateDemand: null })
    assert.deepEqual([free.action, free.node], ['place', FAST])
  })
})
