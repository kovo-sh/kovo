/**
 * Drainer routing parity with pool-scheduler `selectNode`: a `local` node that is probe-online but lacks the codex
 * CLI, or whose registry lifecycle is not `online`, never attracts LOCAL_DEMAND (selectNode would answer
 * `requires_codex` / `not_online:<state>` and the wave would stall instead of routing remote).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  canHost,
  LOCAL_DEMAND,
  REMOTE_DEMAND,
  type ProbedNode,
} from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import { route } from '../scripts/lib/coord-backlog-drainer-route.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'

const scheduler = (await import(
  new URL('../scripts/pool-scheduler.mjs', import.meta.url).href
)) as {
  selectNode(
    nodes: readonly ProbedNode[],
    jobKind: string,
    inflight: object,
    opts: { requiredCap?: string },
  ): { action: string; reason?: string; rejected?: { node: string; reason: string }[] }
}

const healthy: ProbedNode = {
  name: 'local',
  local: true,
  online: true,
  hasCodex: true,
  hasClaude: true,
  hasDocker: true,
  cores: 32,
  nproc: 32,
  memTotalGb: 128,
  memAvailableGb: 120,
  load1: 0,
  load5: 0,
  load15: 0,
  diskFreeGb: 500,
}
const mechanical = {
  id: 'infra-x',
  track: 'infra',
  files: ['scripts/x.mts'],
} as unknown as BacklogItem
const routed = (node: ProbedNode) =>
  route(mechanical, false, undefined, canHost(node, LOCAL_DEMAND)).pool

test('healthy codex-capable online local node takes mechanical work locally', () => {
  assert.equal(canHost(healthy, LOCAL_DEMAND), true)
  assert.equal(routed(healthy), 'local')
})

test('online local node without the codex CLI routes remote (selectNode answers requires_codex)', () => {
  const node = { ...healthy, hasCodex: false }
  assert.equal(canHost(node, LOCAL_DEMAND), false)
  assert.equal(routed(node), 'remote')
  const d = scheduler.selectNode([node], LOCAL_DEMAND.jobKind, {}, { requiredCap: 'codex' })
  assert.notEqual(d.action, 'place')
  assert.ok(
    d.rejected?.some(r => r.reason === 'requires_codex'),
    JSON.stringify(d),
  )
})

for (const state of ['draining', 'terminated', 'preempted'] as const)
  test(`probe-online local node in lifecycle ${state} routes remote (selectNode answers not_online)`, () => {
    const node = { ...healthy, state }
    assert.equal(canHost(node, LOCAL_DEMAND), false)
    assert.equal(routed(node), 'remote')
    const d = scheduler.selectNode([node], LOCAL_DEMAND.jobKind, {}, { requiredCap: 'codex' })
    assert.notEqual(d.action, 'place')
    assert.match(JSON.stringify(d), new RegExp(`not_online:${state}`))
  })

test('offline probe and broker local nodes route remote; a remote node never hosts LOCAL_DEMAND', () => {
  assert.equal(routed({ ...healthy, online: false }), 'remote')
  assert.equal(routed({ ...healthy, brokerNode: true }), 'remote')
  assert.equal(canHost({ ...healthy, local: false, name: 'r1' }, LOCAL_DEMAND), false)
  assert.equal(canHost({ ...healthy, local: false, name: 'r1' }, REMOTE_DEMAND), true)
})
