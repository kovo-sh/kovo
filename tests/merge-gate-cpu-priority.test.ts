/**
 * GATE-CPU-PRIORITY: merge gates get the CPU first.
 *  - Load-aware merge-gate placement (scripts/lib/merge-gate-load-placement.mts via merge-batch pickSoloFanoutNodes /
 *    pickBisectNodes) over an injected probePool()-shaped state: an overloaded `local` is never a pad while an idle
 *    remote exists; all-overloaded picks only the least-loaded node (`only_option`).
 *  - The landing / speculative / advisory nice lanes: tests/worker-gate-priority-lanes.test.ts.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatGatePlacementLine,
  loadPerCore,
  planGatePlacement,
} from '../scripts/lib/merge-gate-load-placement.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GB = 1024 * 1024
/** The billed merge-gate profile cores the scheduler leases per gate (pool-profiles `merge-gate`). */
const GATE_CORES = 8
const node = (name: string, extra: object = {}) => ({
  name,
  host: `${name}.internal`,
  online: true,
  nproc: 32,
  load1: 0,
  memTotalKb: 64 * GB,
  memAvailKb: 60 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  ...extra,
})
/** local at load per core 5 (160 runnable on 32 cores), as in the 2026-12-10 incident. */
const HOT_LOCAL = node('local', { local: true, interactive: true, load1: 160 })

function captureStderr<T>(fn: () => T): { value: T; lines: string[] } {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(...String(chunk).split('\n').filter(Boolean))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), lines }
  } finally {
    process.stderr.write = write
  }
}

describe('load-aware merge-gate placement', () => {
  test('local at load per core 5 with two idle remotes is never picked', () => {
    const nodes = [HOT_LOCAL, node('kovo-worker-1'), node('kovo-worker-2')]
    const { value, lines } = captureStderr(() => mb.pickSoloFanoutNodes({ nodes }))
    assert.deepEqual(value, ['kovo-worker-1', 'kovo-worker-2'])
    assert.deepEqual(mb.pickBisectNodes({ nodes }), ['kovo-worker-1', 'kovo-worker-2'])
    assert.ok(
      lines.includes(
        'merge-batch: GATE_PLACEMENT host=kovo-worker-1 load_per_core=0.00 with_gate=0.25 reason=picked',
      ),
    )
    assert.ok(!lines.some(l => l.includes('host=local')), lines.join('\n'))
  })

  test('an overloaded local is not padded beside a single idle remote (bisect pins both halves to it)', () => {
    const nodes = [HOT_LOCAL, node('kovo-worker-1')]
    const { value, lines } = captureStderr(() => mb.pickSoloFanoutNodes({ nodes }))
    assert.deepEqual(value, ['kovo-worker-1'])
    assert.ok(
      lines.includes(
        'merge-batch: GATE_PLACEMENT host=local load_per_core=5.00 with_gate=5.25 reason=skipped_overloaded',
      ),
    )
    assert.deepEqual(mb.pickBisectNodes({ nodes }), ['kovo-worker-1', 'kovo-worker-1'])
    // a local whose load plus one 8-core gate stays at or under one runnable task per core still pads, after the remote
    const calm = node('local', { local: true, interactive: true, load1: 24 })
    assert.deepEqual(mb.pickSoloFanoutNodes([calm, node('kovo-worker-1')]), [
      'kovo-worker-1',
      'local',
    ])
  })

  test('remotes rank by load per core, then free ratio', () => {
    const nodes = [
      HOT_LOCAL,
      node('kovo-worker-1', { load1: 12 }),
      node('kovo-worker-2', { load1: 3 }),
    ]
    assert.deepEqual(mb.pickSoloFanoutNodes({ nodes }), ['kovo-worker-2', 'kovo-worker-1'])
  })

  test('all overloaded: only the least-loaded node is picked, as only_option', () => {
    const plan = planGatePlacement(
      [
        { name: 'kovo-worker-1', local: false, probe: { load1: 96, nproc: 32 }, freeRatio: 0 },
        { name: 'kovo-worker-2', local: false, probe: { load1: 64, nproc: 32 }, freeRatio: 0 },
        { name: 'local', local: true, probe: { load1: 160, nproc: 32 }, freeRatio: 0 },
      ],
      GATE_CORES,
    )
    assert.deepEqual(plan.hosts, ['kovo-worker-2'])
    assert.deepEqual(plan.decisions.map(formatGatePlacementLine), [
      'GATE_PLACEMENT host=kovo-worker-2 load_per_core=2.00 with_gate=2.25 reason=only_option',
      'GATE_PLACEMENT host=kovo-worker-1 load_per_core=3.00 with_gate=3.25 reason=skipped_overloaded',
      'GATE_PLACEMENT host=local load_per_core=5.00 with_gate=5.25 reason=skipped_overloaded',
    ])
    // the least-loaded local wins when everything is overloaded
    const onlyLocal = planGatePlacement(
      [
        { name: 'kovo-worker-1', local: false, probe: { load1: 96, nproc: 32 }, freeRatio: 0 },
        { name: 'local', local: true, probe: { load1: 40, nproc: 32 }, freeRatio: 0 },
      ],
      GATE_CORES,
    )
    assert.deepEqual(onlyLocal.hosts, ['local'])
  })

  test('missing load data fails closed (ranked last, never picked beside a fitting node)', () => {
    assert.equal(loadPerCore(undefined, 32), null)
    assert.equal(loadPerCore(4, 0), null)
    const plan = planGatePlacement(
      [
        { name: 'local', local: true, probe: { load1: undefined, nproc: 32 }, freeRatio: 0 },
        { name: 'kovo-worker-1', local: false, probe: { load1: 4, nproc: 32 }, freeRatio: 0.5 },
      ],
      GATE_CORES,
    )
    assert.deepEqual(plan.hosts, ['kovo-worker-1'])
    assert.equal(
      formatGatePlacementLine(plan.decisions[1]!),
      'GATE_PLACEMENT host=local load_per_core=unknown with_gate=unknown reason=skipped_overloaded',
    )
  })

  test("CPU load is the scheduler's dual-horizon load: idle cores under a lingering load1 fit", () => {
    // 5% busy cores, load1 1.5 per core: max(1.6 busy cores, min(48, 32) * 0.65) = 20.8 cores -> 0.65 per core.
    const lpc = (probe: object) =>
      planGatePlacement([{ name: 'n', local: false, probe, freeRatio: 0 }], GATE_CORES)
        .decisions[0]!.loadPerCore
    assert.ok(
      Math.abs((lpc({ load1: 48, nproc: 32, pressure: { cpuBusyRatio: 0.05 } }) ?? NaN) - 0.65) <
        1e-9,
    )
    assert.equal(lpc({ load1: 48, nproc: 32 }), 1.5, 'no busy-core sample: load1 alone')
    assert.equal(lpc({ nproc: 32, pressure: { cpuBusyRatio: 0.5 } }), 0.5, 'busy cores alone')
    assert.equal(lpc({ nproc: 32 }), null, 'neither horizon sampled: unknown (fail closed)')
    // A lingering load1 (raw 1.5 / core) over idle cores ranks AHEAD of, and fits where, busy cores under a low load1
    // do not: 20.8 + 8 gate cores = 0.90 per core fits; 25.6 + 8 = 1.05 per core would over-subscribe the node.
    const plan = planGatePlacement(
      [
        {
          name: 'busy',
          local: false,
          probe: { load1: 8, nproc: 32, pressure: { cpuBusyRatio: 0.8 } },
          freeRatio: 0,
        },
        {
          name: 'lingering',
          local: false,
          probe: { load1: 48, nproc: 32, pressure: { cpuBusyRatio: 0.05 } },
          freeRatio: 0,
        },
      ],
      GATE_CORES,
    )
    assert.deepEqual(plan.decisions.map(formatGatePlacementLine), [
      'GATE_PLACEMENT host=lingering load_per_core=0.65 with_gate=0.90 reason=picked',
      'GATE_PLACEMENT host=busy load_per_core=0.80 with_gate=1.05 reason=skipped_overloaded',
    ])
    const nodes = [1, 2, 3].map(i =>
      node(`kovo-worker-${i}`, { load1: 48, pressure: { cpuBusyRatio: 0.05 } }),
    )
    const { value, lines } = captureStderr(() => mb.pickSoloFanoutNodes({ nodes }))
    assert.deepEqual(value, ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3'])
    assert.deepEqual(
      lines,
      [1, 2, 3].map(
        i =>
          `merge-batch: GATE_PLACEMENT host=kovo-worker-${i} load_per_core=0.65 with_gate=0.90 reason=picked`,
      ),
    )
  })

  test('fan-out never over-subscribes: a node fits only with room for the gate it is about to add', () => {
    // 3 16-core nodes at 0.55 busy cores per core (8.8 of 16): the scheduler admits each (its headless floor needs 4
    // free cores) and each looks "free" at 0.55 per core, but 8.8 + 8 billed gate cores = 1.05 per core. The fan-out
    // may place ONE gate (only_option), never one per node.
    const nodes = [1, 2, 3].map(i =>
      node(`kovo-worker-${i}`, { nproc: 16, load1: 9, pressure: { cpuBusyRatio: 0.55 } }),
    )
    const { value, lines } = captureStderr(() => mb.pickSoloFanoutNodes({ nodes }))
    assert.deepEqual(value, ['kovo-worker-1'])
    assert.deepEqual(lines, [
      'merge-batch: GATE_PLACEMENT host=kovo-worker-1 load_per_core=0.55 with_gate=1.05 reason=only_option',
      'merge-batch: GATE_PLACEMENT host=kovo-worker-2 load_per_core=0.55 with_gate=1.05 reason=skipped_overloaded',
      'merge-batch: GATE_PLACEMENT host=kovo-worker-3 load_per_core=0.55 with_gate=1.05 reason=skipped_overloaded',
    ])
  })

  test('the plan reserves the cores of every gate it already placed before judging the next slot', () => {
    // 20 of 32 cores loaded: one 8-core gate fits (28 / 32), a second slot on the same node would be 36 / 32.
    const slot = {
      name: 'kovo-worker-1',
      local: false,
      probe: { load1: 20, nproc: 32 },
      freeRatio: 0,
    }
    const plan = planGatePlacement([slot, slot], GATE_CORES)
    assert.deepEqual(plan.hosts, ['kovo-worker-1'])
    assert.deepEqual(plan.decisions.map(formatGatePlacementLine), [
      'GATE_PLACEMENT host=kovo-worker-1 load_per_core=0.63 with_gate=0.88 reason=picked',
      'GATE_PLACEMENT host=kovo-worker-1 load_per_core=0.63 with_gate=1.13 reason=skipped_overloaded',
    ])
    assert.throws(() => planGatePlacement([slot], Number.NaN), RangeError)
  })
})
