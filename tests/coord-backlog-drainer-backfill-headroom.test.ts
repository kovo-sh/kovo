/**
 * The war-room backfill gate's cluster headroom counts the waves the drainer already started this tick (QA 1bca17393
 * P2 / infra-4dfa798e2e). A wave a higher lane (recall / drum / war-room) dispatched earlier in the same tick has no
 * pool lease yet; the gate used to fold only ledger leases, so it read pre-dispatch headroom and admitted backfill into
 * capacity the drum lanes had just taken. `liveInflight` places those starting jobs exactly as planWave's
 * `admitByHeadroom` reserves them. Real pool-scheduler / pool-headroom code, hermetic state dir, < 1s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import {
  BACKFILL_HEADROOM_RATIO,
  clusterHeadroomRatio,
  spareCapacityGate,
} from '../scripts/lib/coord-backlog-drainer-backfill.mts'
import {
  liveInflight,
  REMOTE_DEMAND,
  type ProbedNode,
} from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import type { LeaseSnapshot } from '../scripts/lib/pool-leases.mjs'

const STATE = mkdtempSync(join(tmpdir(), 'drainer-backfill-headroom-'))
const priorState = process.env.KOVO_STATE_DIR
process.env.KOVO_STATE_DIR = STATE
after(() => {
  if (priorState === undefined) delete process.env.KOVO_STATE_DIR
  else process.env.KOVO_STATE_DIR = priorState
  rmSync(STATE, { recursive: true, force: true })
})

const GB = 1024 * 1024
// Two idle remote workers whose free RAM sits just above the 40% backfill threshold.
const node = (name: string): ProbedNode => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 16,
  memTotalKb: 64 * GB,
  memAvailKb: 30 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
})
const NODES = [node('w0'), node('w1')]
const EMPTY = { leases: [], lastPlacedAt: {}, gateDemand: null } as unknown as LeaseSnapshot
const NOW = 1_800_000_000_000

const gate = (reserved: number) => {
  const inflight = liveInflight({
    nodes: NODES,
    snapshot: EMPTY,
    reserved: Array.from({ length: reserved }, () => REMOTE_DEMAND),
    now: NOW,
  })
  const clusterHeadroom = clusterHeadroomRatio(NODES, inflight)
  return {
    inflight,
    clusterHeadroom,
    decision: spareCapacityGate({ mergeQueueDepth: 0, maxMergeQueueDepth: 4, clusterHeadroom }),
  }
}

describe('coord-backlog drainer backfill gate headroom', () => {
  it('admits on the pre-dispatch fleet with no starting waves', () => {
    const { inflight, clusterHeadroom, decision } = gate(0)
    assert.deepEqual(inflight, {})
    assert.ok(clusterHeadroom !== null && clusterHeadroom > BACKFILL_HEADROOM_RATIO)
    assert.equal(decision.kind, 'admit')
  })

  it('yields once unleased waves started earlier this tick consume the spare headroom', () => {
    const { inflight, clusterHeadroom, decision } = gate(2)
    // Each starting coding worker is placed on a node and folded into that node's inflight load.
    const jobs = Object.values(inflight).reduce((sum, row) => sum + row.jobs, 0)
    assert.equal(jobs, 2)
    assert.ok(clusterHeadroom !== null && clusterHeadroom <= BACKFILL_HEADROOM_RATIO)
    assert.deepEqual(decision, { kind: 'yield', reason: 'low-headroom', clusterHeadroom })
  })

  it('counts a starting wave the same as a ledger lease on its placed node', () => {
    const starting = gate(1)
    const [placedNode] = Object.keys(starting.inflight)
    assert.ok(placedNode)
    const leased = liveInflight({
      nodes: NODES,
      snapshot: {
        ...EMPTY,
        leases: [
          {
            node: placedNode,
            jobKind: REMOTE_DEMAND.jobKind,
            ...starting.inflight[placedNode],
            startedAt: NOW,
          },
        ],
      } as unknown as LeaseSnapshot,
      reserved: [],
      now: NOW,
    })
    assert.equal(clusterHeadroomRatio(NODES, leased), starting.clusterHeadroom)
  })
})
