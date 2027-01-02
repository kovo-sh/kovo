/**
 * Merge-train split re-runs (split-rerun-refactor): the solo fan-out gets one slot per idle admitted pool node.
 * Placement ranks by the scheduler's own CPU load (busy cores floored by load1), so a lingering 1-minute load average
 * after the red batch gate no longer collapses N admitted nodes to one `only_option` slot, and N members run as N
 * concurrent solo gates.
 * The owner-set ejection itself: tests/merge-batch-blame-eject.test.ts; `own_sibling` re-gates:
 * tests/merge-batch-regate-incremental.test.ts.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runRollingFanout, soloFanoutSlots } from '../scripts/lib/merge-batch-solo-fanout.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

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
