/**
 * Pool admission charges every placed lease until the probe can see it (scripts/lib/pool-lease-cpu-floor.mts via
 * pool-headroom `computeHeadroom` / `leaseInflight`), driven through the real run-batch admission path:
 * run-batch-admission `admitPending` -> run-batch-leases `ledger.place` -> pool-leases `transactPlacement` ->
 * pool-scheduler `selectNode` -> `computeHeadroom(node, inflight)`.
 *
 * Before: a lease's CPU charge decayed to 0 within LAUNCH_CPU_DECAY_MS (45 s). An API-bound worker is idle at launch,
 * so the probe still read its node as idle once the decay ran out, and later placements stacked onto the node.
 *  (1) 20 back-to-back placements on one idle node: headroom falls with each lease, whether picks are 0.5 s or 50 s
 *      apart, and placement spreads to the sibling or waits once the charged headroom runs out;
 *  (2) a lease whose job the probe already sees is not charged twice (`max`, never sum; the untracked heavy census
 *      drops the tracked group);
 *  (3) a lightweight job keeps its capacity-wait bypass (forced place, lease recorded).
 * Hermetic: in-memory lease store, process-local admission board, injected probe rows and clock.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'

// The pool libs ship no typings (tsconfig has no allowJs): load them through URL dynamic imports.
const lib = (f: string) => new URL(`../scripts/${f}`, import.meta.url).href
const { createAdmissionBoard, admitPending } = await import(lib('lib/run-batch-admission.mjs'))
const { createInflightLedger } = await import(lib('lib/run-batch-leases.mjs'))
const { createMemoryLeaseStore } = await import(lib('lib/pool-leases.mjs'))
const { LAUNCH_CPU_DECAY_MS, computeHeadroom, leaseInflight, resolveProfile } = await import(
  lib('pool-scheduler.mjs')
)

const STATE = mkdtempSync(`${tmpdir()}/kovo-admission-charges-`)
const priorState = process.env.KOVO_STATE_DIR
process.env.KOVO_STATE_DIR = STATE
after(() => {
  if (priorState === undefined) delete process.env.KOVO_STATE_DIR
  else process.env.KOVO_STATE_DIR = priorState
  rmSync(STATE, { recursive: true, force: true })
})

const GB = 1024 * 1024
type Row = Record<string, unknown> & { readonly name: string }
/** An idle probed headless node (busy 0, load1 0, empty heavy census). */
const node = (name: string, extra: Record<string, unknown> = {}): Row => ({
  name,
  host: name,
  state: 'online',
  local: false,
  interactive: false,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 8,
  memTotalKb: 128 * GB,
  memAvailKb: 120 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...extra,
})
type Decision = {
  action: string
  node?: string
  reason?: string
  lightweight?: boolean
  effectiveFreeRatio?: number
  headroom?: { freeCores: number; leasedCores: number }
}
type Job = { name: string; kind: string; lightweight?: boolean }

const quiet = { write: () => true }
function harness(start = 10_000_000) {
  let t = start
  const store = createMemoryLeaseStore()
  const ledger = createInflightLedger({ store, now: () => t, stderr: quiet })
  const board = createAdmissionBoard({ dir: null, env: {}, now: () => t, stderr: quiet })
  const admit = (job: Job, view: Row[]) =>
    admitPending(ledger, job, view, board).decision as Decision
  const release = () => {
    for (const j of ledger.entries()) ledger.remove(j)
    board.close?.()
  }
  return { admit, release, store, advance: (ms: number) => void (t += ms), now: () => t }
}

describe('admission charges placed leases until the probe sees them', () => {
  for (const gapMs of [500, LAUNCH_CPU_DECAY_MS + 5_000]) {
    it(`(1) 20 coding workers ${gapMs} ms apart on one idle node: headroom falls per lease, then it waits`, t => {
      const h = harness()
      t.after(h.release)
      const solo = [node('kovo-worker-0')]
      const seen: number[] = []
      const free: number[] = []
      let firstWait: Decision | null = null
      for (let i = 0; i < 20 && !firstWait; i++) {
        const d = h.admit({ name: `w${i}`, kind: 'coding-worker' }, solo)
        if (d.action === 'place') {
          seen.push(Number(d.effectiveFreeRatio))
          free.push(Number(d.headroom?.freeCores))
        } else firstWait = d
        h.advance(gapMs)
      }
      for (let i = 1; i < seen.length; i++)
        assert.ok(seen[i] < seen[i - 1], `headroom fell at pick ${i}: ${seen.join(', ')}`)
      assert.ok(
        firstWait,
        `the charged headroom ran out before 20 placements (${seen.length} placed)`,
      )
      assert.ok(seen.length >= 2, `${seen.length} placed`)
      // The node is still probed idle: only the ledger's charge keeps it from reading as free.
      const fold = leaseInflight(h.store.ledger.leases, h.now())['kovo-worker-0']
      const billed = resolveProfile('coding-worker').cores
      // The node's reserve is the only CPU margin: every placed job fitted into the cores left after it.
      assert.ok(Math.min(...free) >= billed, `admitted down to ${Math.min(...free)} free cores`)
      assert.equal(fold.leasedCores, billed * seen.length)
      assert.equal(computeHeadroom(solo[0], fold).leasedCores, billed * seen.length)
    })
  }

  it('(1) with a sibling node, the burst spreads once the first node is charged', t => {
    const h = harness()
    t.after(h.release)
    const fleet = [
      node('kovo-worker-0', { nproc: 16 }),
      node('kovo-worker-1', { nproc: 32, load1: 16 }),
    ]
    const placed: Record<string, number> = {}
    for (let i = 0; i < 20; i++) {
      const d = h.admit({ name: `w${i}`, kind: 'coding-worker' }, fleet)
      assert.equal(d.action, 'place', `pick ${i}: ${d.reason}`)
      placed[String(d.node)] = (placed[String(d.node)] ?? 0) + 1
      h.advance(LAUNCH_CPU_DECAY_MS + 5_000)
    }
    assert.ok((placed['kovo-worker-1'] ?? 0) > 0, `spread ${JSON.stringify(placed)}`)
    assert.ok((placed['kovo-worker-0'] ?? 0) < 20, `spread ${JSON.stringify(placed)}`)
  })

  it('(2) a lease the probe already sees is not charged twice', () => {
    const now = 50_000_000
    const lease = {
      node: 'kovo-worker-0',
      jobKind: 'tsc',
      cores: 2,
      ramGb: 4,
      startedAt: now - 10 * 60_000,
    }
    const fold = leaseInflight([lease], now)['kovo-worker-0']
    assert.equal(fold.cores, 0, 'launch charge decayed')
    assert.equal(fold.leasedCores, 2)
    // Probe sees the job: one settled `tsc` tree (2 cores) and 2 busy cores of 8.
    const visible = node('kovo-worker-0', {
      pressure: { cpuBusyRatio: 2 / 8 },
      heavyProcs: { total: 1, tsc: 1, kindCores: { tsc: 2 } },
    })
    const busyOnly = computeHeadroom(visible)
    const tracked = computeHeadroom(visible, fold)
    assert.equal(tracked.leaseFloorCores, 0, 'measured load already covers the lease')
    assert.equal(
      tracked.freeCores,
      busyOnly.freeCores,
      'not deducted on top of its own visible load',
    )
    // Probe busier than the lease's billed cost: the probe wins, the lease adds nothing.
    const hot = node('kovo-worker-0', {
      pressure: { cpuBusyRatio: 5 / 8 },
      heavyProcs: visible.heavyProcs,
    })
    assert.equal(computeHeadroom(hot, fold).freeCores, computeHeadroom(hot).freeCores)
    // Probe idle (the job is between bursts): the lease's cores stay charged, once.
    const idle = computeHeadroom(node('kovo-worker-0'), fold)
    assert.equal(idle.freeCores, computeHeadroom(node('kovo-worker-0')).freeCores - 2)
    assert.equal(idle.leaseFloorCores, 2)
  })

  it('(3) a lightweight job still bypasses the capacity wait once the node is charged', t => {
    const h = harness()
    t.after(h.release)
    const solo = [node('kovo-worker-0')]
    let wait: Decision | null = null
    for (let i = 0; i < 40 && !wait; i++) {
      const d = h.admit({ name: `w${i}`, kind: 'coding-worker' }, solo)
      if (d.action !== 'place') wait = d
      h.advance(LAUNCH_CPU_DECAY_MS + 5_000)
    }
    assert.ok(wait, 'standard jobs wait on the charged node')
    const light = h.admit({ name: 'ops', kind: 'coding-worker', lightweight: true }, solo)
    assert.equal(light.action, 'place')
    assert.equal(light.lightweight, true)
    assert.equal(light.node, 'kovo-worker-0')
  })
})
