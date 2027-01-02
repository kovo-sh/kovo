/**
 * Registry flags that keep a node out of placement. `testsOnly`: invisible to every `loadPoolConfig` caller that does
 * not ask for it by name. `gateDisabled`: configured gate-pool capacity (lib/pool-gate-capacity.mts) never counts the
 * node: it refuses every gate-class job (pool-profiles `node_gate_disabled`), so counting it as a solo slot sizes the
 * adaptive merge batch too large. It is reported as a `gate_disabled` exclusion.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  computeConfiguredGatePoolCapacity,
  mergeGateSlotProfile,
  type GateNodeProbe,
  type GateRegistryNode,
} from '../scripts/lib/pool-gate-capacity.mts'
import { loadPoolConfig, PoolConfigError } from '../scripts/lib/pool-registry.mts'

const warnings: string[] = []
const load = (
  nodes: readonly unknown[],
  opts: { includeTestsOnlyNodes?: boolean; includeBrokerNodes?: boolean } = {},
) =>
  loadPoolConfig({
    env: { KOVO_COMPUTE_POOL: JSON.stringify({ nodes }) },
    warn: m => void warnings.push(m),
    ...opts,
  })
const names = (nodes: readonly { name: string }[]) => nodes.map(n => n.name)
const refused = (node: Record<string, unknown>, message: RegExp) =>
  assert.throws(
    () => load([{ name: 'worker-a' }, node], { includeTestsOnlyNodes: true }),
    (err: unknown) => err instanceof PoolConfigError && message.test(err.message),
  )

const MAC = { name: 'mac-a', testsOnly: true, os: 'darwin', arch: 'arm64' }
const BROKER = { name: 'broker-a', brokerNode: true }
const OTHERS = [{ name: 'local' }, { name: 'worker-a', arch: 'x86_64', kvm: true }]

test('hidden by default and under includeBrokerNodes; returned only with includeTestsOnlyNodes', () => {
  const all = [...OTHERS, BROKER, MAC]
  assert.deepEqual(names(load(all)), ['local', 'worker-a'])
  assert.deepEqual(names(load(all, { includeBrokerNodes: true })), [
    'local',
    'worker-a',
    'broker-a',
  ])
  assert.deepEqual(names(load(all, { includeTestsOnlyNodes: true })), [
    'local',
    'worker-a',
    'mac-a',
  ])
  assert.deepEqual(
    names(load(all, { includeTestsOnlyNodes: true, includeBrokerNodes: true })),
    names(all),
  )
  assert.deepEqual(warnings, [], 'testsOnly and os are known keys')
})

test('a registry of only testsOnly nodes has nothing dispatchable', () => {
  assert.throws(() => load([MAC]), /nothing dispatchable/)
  assert.throws(() => load([MAC], { includeBrokerNodes: true }), /nothing dispatchable/)
  assert.deepEqual(names(load([MAC], { includeTestsOnlyNodes: true })), ['mac-a'])
})

test('testsOnly refuses a non-boolean, `local`, and brokerNode', () => {
  for (const testsOnly of ['true', 1, null])
    refused({ name: 'mac-a', testsOnly }, /testsOnly must be a boolean/)
  refused({ name: 'local', testsOnly: true }, /testsOnly is not allowed on `local`/)
  refused({ ...BROKER, testsOnly: true }, /testsOnly is not allowed together with brokerNode/)
  assert.throws(() => load([...OTHERS, { ...MAC, testsOnly: 'yes' }]), /must be a boolean/)
})

test('testsOnly: false stays an ordinary visible node', () => {
  assert.deepEqual(names(load([{ name: 'worker-a', testsOnly: false }])), ['worker-a'])
})

test('os: linux or darwin only, absent means linux, darwin needs testsOnly', () => {
  const [mac] = load([MAC], { includeTestsOnlyNodes: true })
  assert.equal(mac?.os, 'darwin')
  assert.equal(load([{ name: 'worker-a', os: 'linux' }])[0]?.os, 'linux')
  const [unset] = load([{ name: 'linux-a', testsOnly: true }], { includeTestsOnlyNodes: true })
  assert.equal(unset?.os, 'linux', 'the loader fills the default on a testsOnly node')
  for (const os of ['windows', 'Darwin', '', null, 1])
    refused({ name: 'mac-a', testsOnly: true, os }, /os must be one of linux, darwin/)
  refused({ name: 'mac-a', os: 'darwin' }, /requires testsOnly: true/)
  refused({ name: 'mac-a', os: 'darwin', testsOnly: false }, /requires testsOnly: true/)
})

test('arm64 is read as aarch64; other arches are still refused', () => {
  assert.equal(load([MAC], { includeTestsOnlyNodes: true })[0]?.arch, 'aarch64')
  assert.equal(load([{ name: 'worker-a', arch: 'aarch64' }])[0]?.arch, 'aarch64')
  refused({ name: 'mac-a', arch: 'armv7l' }, /arch must be one of x86_64, aarch64/)
})

test('every other node normalizes exactly as before, with no new keys', () => {
  const expected = [
    { name: 'local', local: true, interactive: true },
    {
      name: 'worker-a',
      local: false,
      host: 'worker-a',
      interactive: false,
      arch: 'x86_64',
      kvm: true,
    },
  ]
  assert.deepEqual(load(OTHERS), expected)
  assert.deepEqual(load([...OTHERS, MAC]), expected)
})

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
