/**
 * Merge-train split re-runs (split-rerun-refactor):
 *  - BATCH_ADAPT `cause=` (lib/merge-train-batch-size.mts `batchOutcome`) names why each split batch split;
 *  - the solo fan-out gets one slot per idle admitted pool node: placement ranks by the scheduler's own CPU load
 *    (busy cores floored by load1), so a lingering 1-minute load average after the red batch gate no longer collapses
 *    N admitted nodes to one `only_option` slot, and N members run as N concurrent solo gates.
 * The owner-set ejection itself: tests/merge-batch-blame-eject.test.ts; `own_sibling` re-gates:
 * tests/merge-batch-regate-incremental.test.ts.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { batchOutcome, recordBatchOutcome } from '../scripts/lib/merge-train-batch-size.mts'
import { runRollingFanout, soloFanoutSlots } from '../scripts/lib/merge-batch-solo-fanout.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const sha = (n: number) => n.toString(16).padStart(40, '0')

describe('BATCH_ADAPT cause= on every split class', () => {
  const claimed = ['a', 'b', 'c'].map(b => ({ branch: `agents/${b}`, nonKernel: true }))
  const row = (b: string, status: string, tip: number) => ({
    branch: `agents/${b}`,
    status,
    sha: sha(tip),
  })
  const adapt = (rows: readonly ReturnType<typeof row>[]) =>
    recordBatchOutcome({ batchSize: 8, batchCeiling: 16 }, claimed, rows)

  test('single_red / gate / flake / rolling halve N, and no cause on a pass or no verdict', () => {
    const cases: [string, ReturnType<typeof row>[], string | null][] = [
      [
        'single_red',
        [row('a', 'GATE_FAILED', 1), row('b', 'MERGED', 2), row('c', 'MERGED', 3)],
        'split',
      ],
      [
        'gate',
        [row('a', 'GATE_FAILED', 1), row('b', 'GATE_FAILED', 2), row('c', 'MERGED', 3)],
        'split',
      ],
      ['flake', [row('a', 'MERGED', 1), row('b', 'MERGED', 2), row('c', 'MERGED', 2)], 'split'],
      [
        'rolling',
        [row('a', 'MERGED', 1), row('b', 'MERGED', 2), row('c', 'BLOCKED_KERNEL_REVIEW', 3)],
        'split',
      ],
    ]
    for (const [cause, rows] of cases) {
      assert.deepEqual(batchOutcome(rows), { kind: 'split', cause })
      assert.equal(adapt(rows), `BATCH_ADAPT outcome=split adaptive=8->4 lane=rest cause=${cause}`)
    }
    const pass = [row('a', 'MERGED', 1), row('b', 'MERGED', 1), row('c', 'MERGED', 1)]
    assert.equal(adapt(pass), 'BATCH_ADAPT outcome=passed_first_try adaptive=8->16 lane=rest')
    assert.equal(
      adapt([row('a', 'MAIN_RED', 1)]),
      'BATCH_ADAPT outcome=none adaptive=8->8 lane=rest',
    )
  })
})

describe('solo fan-out width: one concurrent solo gate per idle admitted node', () => {
  const GB = 1024 * 1024
  /** A headless node right after the red batch gate: load1 1.5 per core, live cores 5% busy. */
  const node = (name: string, extra: object = {}) => ({
    name,
    host: `${name}.internal`,
    online: true,
    nproc: 32,
    load1: 48,
    pressure: { cpuBusyRatio: 0.05 },
    memTotalKb: 64 * GB,
    memAvailKb: 60 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: { total: 0 },
    ...extra,
  })
  const quiet = <T>(fn: () => T): T => {
    const write = process.stderr.write
    process.stderr.write = (() => true) as typeof process.stderr.write
    try {
      return fn()
    } finally {
      process.stderr.write = write
    }
  }

  test('N members on N idle admitted nodes run as N concurrent solo gates', async () => {
    const N = 4
    const nodes = Array.from({ length: N }, (_, i) => node(`kovo-worker-${i + 1}`))
    const hosts: string[] = quiet(() => mb.pickSoloFanoutNodes({ nodes }))
    assert.deepEqual(
      hosts.sort(),
      nodes.map(n => n.name).sort(),
      'every admitted idle node is a slot',
    )
    const slots = soloFanoutSlots(hosts, 'disabled')
    let inflight = 0
    let peak = 0
    const release: (() => void)[] = []
    const members = Array.from({ length: N }, (_, i) => `m${i}`)
    const done = runRollingFanout(members, slots, {
      gateOne: async (m, slot) => {
        peak = Math.max(peak, ++inflight)
        if (peak === N) for (const r of release.splice(0)) r()
        await new Promise<void>(r => (peak === N ? r() : release.push(r)))
        inflight--
        return { member: m, host: slot.host, pass: false }
      },
      isPass: r => r.pass,
      roll: async () => {},
      isLanded: () => false,
      now: () => 0,
      say: () => {},
      landed: () => {},
    })
    const out = await done
    assert.equal(peak, N, 'all members gated side by side')
    assert.deepEqual(new Set(out.map(r => r.host)).size, N, 'one member per node')
  })
})
