/**
 * Configured gate-pool capacity (lib/pool-gate-capacity.mts) never counts a `gateDisabled` registry node: it refuses
 * every gate-class job (pool-profiles `node_gate_disabled`), so counting it as a solo slot sizes the adaptive merge
 * batch too large. It is reported as a `gate_disabled` exclusion.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  computeConfiguredGatePoolCapacity,
  mergeGateSlotProfile,
  type GateNodeProbe,
  type GateRegistryNode,
} from '../scripts/lib/pool-gate-capacity.mts'

const remote = (name: string, extra: Partial<GateRegistryNode> = {}): GateRegistryNode => ({
  name,
  local: false,
  interactive: false,
  disabled: false,
  ...extra,
})
const online = (name: string): GateNodeProbe => ({
  name,
  reachability: 'online',
  nproc: 64,
  caps: new Set(['claude', 'docker', 'kvm']),
})

test('a gateDisabled node is excluded from gate nodes, solo slots and gate cores', () => {
  const gate = mergeGateSlotProfile()
  const probes = ['a', 'b', 'slow'].map(online)
  const withSlow = computeConfiguredGatePoolCapacity({
    nodes: [remote('a'), remote('b'), remote('slow', { gateDisabled: true })],
    probes,
    gate,
  })
  const without = computeConfiguredGatePoolCapacity({
    nodes: [remote('a'), remote('b')],
    probes,
    gate,
  })
  assert.deepEqual(withSlow.onlineGateNodeNames, ['a', 'b'])
  assert.equal(withSlow.configuredSoloSlots, 2)
  assert.equal(withSlow.configuredGateNodes, without.configuredGateNodes)
  assert.equal(withSlow.configuredGateCores, without.configuredGateCores)
  assert.deepEqual(withSlow.excludedNodes, [{ name: 'slow', reason: 'gate_disabled' }])
})

test('gateDisabled: false still counts the node', () => {
  const cap = computeConfiguredGatePoolCapacity({
    nodes: [remote('a', { gateDisabled: false })],
    probes: [online('a')],
    gate: mergeGateSlotProfile(),
  })
  assert.deepEqual(cap.onlineGateNodeNames, ['a'])
  assert.deepEqual(cap.excludedNodes, [])
})
