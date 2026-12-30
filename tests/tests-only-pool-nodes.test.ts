/** A `testsOnly` registry node is invisible to every `loadPoolConfig` caller that does not ask for it by name. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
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
