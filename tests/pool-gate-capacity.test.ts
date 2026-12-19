/**
 * Configured gate-pool capacity ignores momentary CPU saturation: a saturated online node keeps its configured gate
 * slots; only `disabled`, `offline` and `not_gate_capable` nodes are excluded. Pure fixtures (no SSH, no network),
 * plus one real-process run of `merge-gate-placement.mjs gate-capacity` over a fixture registry + probe journal.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  computeConfiguredGatePoolCapacity,
  mergeGateSlotProfile,
  probeConfiguredGatePoolCapacity,
  type GateNodeProbe,
  type GateRegistryNode,
} from '../scripts/lib/pool-gate-capacity.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const gate = mergeGateSlotProfile()

const node = (name: string, extra: Partial<GateRegistryNode> = {}): GateRegistryNode => ({
  name,
  local: name === 'local',
  interactive: name === 'local',
  disabled: false,
  ...extra,
})
const online = (
  name: string,
  nproc: number,
): Extract<GateNodeProbe, { reachability: 'online' }> => ({
  name,
  reachability: 'online',
  nproc,
  caps: new Set(['docker']),
})

test('saturated online nodes keep their full configured gate slots', () => {
  // Saturation lives only in the live probe fields (load / PSI / leases): none of them is an input here, and a
  // probePool-shaped state carrying them (load1 at 3x nproc, 100% busy) changes nothing.
  const saturated = (name: string, nproc: number) => ({
    ...online(name, nproc),
    load1: nproc * 3,
    pressure: { cpuBusyRatio: 1 },
  })
  const cap = computeConfiguredGatePoolCapacity({
    nodes: [node('local'), node('w1'), node('w2'), node('w3')],
    probes: [saturated('local', 32), saturated('w1', 16), saturated('w2', 16), saturated('w3', 16)],
    gate,
  })
  assert.equal(cap.configuredGateNodes, 4)
  assert.equal(cap.configuredSoloSlots, 3) // `local` pads only when < 2 remotes are gate nodes
  assert.deepEqual(cap.onlineGateNodeNames, ['local', 'w1', 'w2', 'w3'])
  assert.equal(cap.configuredGateCores, 32 * 0.6 + 3 * 16 * 0.85)
  assert.deepEqual(cap.excludedNodes, [])
})

test('offline, disabled, draining and non-gate-capable nodes are excluded with their reason', () => {
  const cap = computeConfiguredGatePoolCapacity({
    nodes: [
      node('local', { disabled: true }),
      node('w1'),
      node('w2'),
      node('w3', { state: 'preempted' }),
      node('w4', { state: 'draining' }),
      node('tiny'),
      node('broker', { brokerNode: true }),
      node('unprobed'),
    ],
    probes: [
      online('local', 32),
      online('w1', 16),
      { name: 'w2', reachability: 'offline' },
      online('w3', 16),
      online('w4', 16),
      online('tiny', 2),
      online('broker', 16),
    ],
    gate,
  })
  assert.deepEqual(cap.excludedNodes, [
    { name: 'local', reason: 'disabled' },
    { name: 'w2', reason: 'offline' },
    { name: 'w3', reason: 'offline' },
    { name: 'w4', reason: 'disabled' },
    { name: 'tiny', reason: 'not_gate_capable' },
    { name: 'broker', reason: 'not_gate_capable' },
    { name: 'unprobed', reason: 'offline' },
  ])
  assert.deepEqual(cap.onlineGateNodeNames, ['w1'])
  assert.equal(cap.configuredGateNodes, 1)
  assert.equal(cap.configuredSoloSlots, 1)
})

test('a gate capability the node lacks makes it not_gate_capable', () => {
  const cap = computeConfiguredGatePoolCapacity({
    nodes: [node('w1'), node('w2')],
    probes: [online('w1', 16), { ...online('w2', 16), caps: new Set() }],
    gate: { ...gate, requiresDocker: true },
  })
  assert.deepEqual(cap.onlineGateNodeNames, ['w1'])
  assert.deepEqual(cap.excludedNodes, [{ name: 'w2', reason: 'not_gate_capable' }])
})

function fixture(): { dir: string; env: Record<string, string> } {
  const dir = mkdtempSync(join(tmpdir(), 'pool-gate-capacity-'))
  const now = Date.now()
  const pool = {
    nodes: [
      { name: 'local', disabled: true },
      { name: 'w1', interactive: false },
      { name: 'w2', interactive: false },
      { name: 'w3', interactive: false },
    ],
  }
  // w3 has no fresh probe: unreachable (offline). w1 / w2 were last probed while saturated (psi 100%).
  const probe = (name: string) =>
    JSON.stringify({
      v: 1,
      ts: now - 1000,
      type: 'probe',
      node: name,
      cores: 16,
      psi: { cpu: 100 },
    })
  const journal = join(dir, 'pool-events.jsonl')
  writeFileSync(journal, `${probe('w1')}\n${probe('w2')}\n`)
  const env = {
    KOVO_COMPUTE_POOL: JSON.stringify(pool),
    KOVO_POOL_EVENTS_PATH: journal,
    KOVO_STATE_DIR: dir,
  }
  return { dir, env }
}

const EXPECTED = {
  configuredGateNodes: 2,
  configuredSoloSlots: 2,
  configuredGateCores: 27.2,
  onlineGateNodeNames: ['w1', 'w2'],
  excludedNodes: [
    { name: 'local', reason: 'disabled' },
    { name: 'w3', reason: 'offline' },
  ],
}

test('probeConfiguredGatePoolCapacity reads the registry + probe journal (no SSH)', async t => {
  const { dir, env } = fixture()
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.deepEqual(
    await probeConfiguredGatePoolCapacity({ env: { ...process.env, ...env } }),
    EXPECTED,
  )
})

test('merge-gate-placement.mjs gate-capacity prints the configured capacity (real process)', t => {
  const { dir, env } = fixture()
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/lib/merge-gate-placement.mjs'), 'gate-capacity'],
    { env: { ...process.env, ...env }, encoding: 'utf8', timeout: 30_000 },
  )
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(JSON.parse(r.stdout), EXPECTED)
})
