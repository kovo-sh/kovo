/**
 * Live CPU pressure in placement ranking (lib/pool-cpu-pressure-rank.mts via pool-placement-spread
 * `placementRankPenalty`):
 *  - two eligible nodes with the same free cores: the one under heavy CPU stall loses the coding pick, including a
 *    stall that has left avg10 but is still in avg60, which the avg10-only headroom ceiling no longer sees;
 *  - a cool fleet: a burst of coding picks spreads evenly, the merge_checks_first node takes none, and a merge gate
 *    still goes to it first;
 *  - the real `pool-scheduler.mjs pick` process picks the cool node and logs POOL_CPU_PRESSURE_RANK (chosen first);
 *    the penalty formula itself is pinned in tests/pool-gate-shard-spread.test.ts next to the other rank terms;
 *  - penalties larger than every node's free ratio still rank (never a silent fallback to the unpenalized pick), and
 *    genuine headroom exhaustion still waits.
 * Hermetic: injected node rows through the real selectNode, plus a fixed probe pool (no ssh) for the process test.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')
type Row = { name: string; [field: string]: unknown }
type Decision = { action: string; node?: string; reason?: string }
// pool-scheduler.mjs ships no typings (tsconfig has no allowJs): load it through a typed dynamic import.
const { selectNode } = (await import(pathToFileURL(SCHEDULER).href)) as {
  selectNode: (nodes: Row[], kind: string, inflight: object, opts?: object) => Decision
}
const GB = 1024 * 1024
const W = (i: number) => `kovo-worker-${i}`
const psi = (avg10: number, avg60: number) => ({
  cpu: { avg10, avg60, peak: Math.max(avg10, avg60) },
  memory: null,
  io: null,
  procsRunning: null,
  procsBlocked: null,
  cpuBusyRatio: 0.1,
  unreadable: [],
})
const node = (name: string, o: Record<string, unknown> = {}): Row => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1: 2,
  load5: 2,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 120 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...o,
})
/** `jobs` live coding-worker leases on a node (0.5 core / 2 GiB each, fully ramped). */
const coding = (jobs: number) => ({ cores: 0.5 * jobs, ramGb: 2 * jobs, jobs })

describe('selectNode weighs live CPU pressure', () => {
  it('same free cores: psi 45 loses to psi 6', () => {
    const d = selectNode(
      [node(W(4), { pressure: psi(45, 45) }), node(W(1), { pressure: psi(6, 6) })],
      'coding-worker',
      {},
    )
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(1))
  })

  it('sustained stall that left avg10 (avg10 12, avg60 45) still loses to a cool node listed second', () => {
    // The avg10 headroom ceiling alone leaves both nodes in the near-tie band, so list order would pick worker-4.
    const nodes = [node(W(4), { pressure: psi(12, 45) }), node(W(1), { pressure: psi(6, 6) })]
    assert.equal(selectNode(nodes, 'coding-worker', {}).node, W(1))
  })

  it('oversubscribed run queue without PSI loses to a node at its core count', () => {
    const nodes = [
      node(W(4), { nproc: 24, load1: 36, heavyProcs: { total: 0 } }),
      node(W(1), { nproc: 32, load1: 2 }),
    ]
    assert.equal(selectNode(nodes, 'coding-worker', {}).node, W(1))
  })

  it('a cool fleet spreads a coding burst evenly, never onto merge_checks_first; merge gates still go there first', () => {
    const fleet = [
      node(W(0), { pressure: psi(3, 4) }),
      node(W(1), { pressure: psi(5, 5) }),
      node(W(2), { pressure: psi(2, 3) }),
      node(W(3), { pressure: psi(1, 1) }), // merge_checks_first (pool-profiles NODE_ROLE_ASSIGNMENTS)
      node(W(4), { nproc: 24, pressure: psi(6, 6), gateDisabled: true }),
    ]
    const inflight: Record<string, ReturnType<typeof coding>> = {}
    const counts: Record<string, number> = {}
    for (let i = 0; i < 12; i++) {
      const d = selectNode(fleet, 'coding-worker', inflight)
      assert.equal(d.action, 'place')
      const n = String(d.node)
      counts[n] = (counts[n] ?? 0) + 1
      inflight[n] = coding(counts[n])
    }
    assert.equal(counts[W(3)], undefined, JSON.stringify(counts))
    const general = [W(0), W(1), W(2), W(4)].map(n => counts[n] ?? 0)
    assert.ok(Math.max(...general) - Math.min(...general) <= 1, JSON.stringify(counts))
    assert.equal(selectNode(fleet, 'merge-gate', {}).node, W(3))
  })
})

test('real process: pick places onto the cool node and logs the CPU pressure rank', t => {
  const dir = mkdtempSync(join(tmpdir(), 'cpu-pressure-rank-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const hot = 'kovo-test-hot'
  const cool = 'kovo-test-cool'
  writeFileSync(
    join(state, 'compute-pool.json'),
    JSON.stringify({ nodes: [{ name: 'local', disabled: true }, hot, cool] }),
  )
  // parseRemoteProbe: base 9 fields, disk 4, legacy psi -1 -1, reserved 0, bench 0, then the fast PSI line
  // (cpu10 cpu60 mem10 mem60 io10 io60 procsR procsD busyRatio).
  const line = (cpu10: number, cpu60: number) =>
    `2.00 2.00 32 134217728 125829120 1 1 1 0 524288000 0 0 0 -1 -1 0 0 ${cpu10} ${cpu60} 0 0 0 0 1 0 0.1`
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [hot]: line(12, 45), [cool]: line(6, 6) }),
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_JOB_PRIORITY
  const r = spawnSync(
    process.execPath,
    [SCHEDULER, 'pick', '--job', 'coding-worker', '--json', '--lease-pid', String(process.pid)],
    { cwd: ROOT, env, encoding: 'utf8' },
  )
  const out = r.stdout.trim().split('\n').pop() ?? ''
  assert.ok(out.startsWith('{'), `pick printed no decision: ${r.stdout}\n${r.stderr}`)
  const d = JSON.parse(out) as Decision
  assert.equal(d.action, 'place', out)
  assert.equal(d.node, cool, `${out}\n${r.stderr}`)
  assert.match(
    r.stderr,
    new RegExp(
      `POOL_CPU_PRESSURE_RANK job=coding-worker ${cool}:psi=6,.*,chosen ${hot}:psi=45,.*penalty=0\\.45`,
    ),
  )
})

describe('rank penalties never collapse back to the unpenalized pick', () => {
  // worker-3 is merge_checks_first, so worker-1, worker-2 and worker-4 are the eligible coding nodes.
  it('every node carries penalty >= free ratio: gate-disabled worker-4 with 7 leases loses to worker-1 with 1', () => {
    const fleet = [
      node(W(1), { load1: 14, load5: 14, pressure: psi(12, 40) }),
      node(W(2), { load1: 16, load5: 16, pressure: psi(25, 25) }),
      node(W(3), { pressure: psi(1, 1) }),
      node(W(4), { nproc: 24, load1: 4, load5: 4, pressure: psi(6, 6), gateDisabled: true }),
    ]
    // Unpenalized worker-4 is the freest coding node (0.70 vs 0.65 / 0.56), yet each eligible node's rank penalty
    // (lease spread + CPU pressure) exceeds its free ratio.
    const d = selectNode(fleet, 'coding-worker', {
      [W(1)]: coding(1),
      [W(2)]: coding(3),
      [W(4)]: coding(7),
    })
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(1))
  })

  it('high CPU pressure shifts placement to a cooler peer when every node carries several leases', () => {
    const fleet = [
      node(W(1), { load1: 2, load5: 2, pressure: psi(10, 60) }),
      node(W(2), { load1: 8, load5: 8, pressure: psi(5, 5) }),
      node(W(3), { pressure: psi(1, 1) }),
      node(W(4), { nproc: 24, load1: 8, load5: 8, pressure: psi(5, 5), gateDisabled: true }),
    ]
    const d = selectNode(fleet, 'coding-worker', {
      [W(1)]: coding(3),
      [W(2)]: coding(3),
      [W(4)]: coding(3),
    })
    assert.equal(d.action, 'place')
    assert.notEqual(d.node, W(1))
    assert.notEqual(d.node, W(3))
  })

  it('true headroom exhaustion before any penalty still waits', () => {
    const full = { load1: 64, load5: 64, memAvailKb: 2 * GB, pressure: psi(90, 90) }
    const fleet = [W(1), W(2), W(3), W(4)].map(n => node(n, full))
    const d = selectNode(fleet, 'coding-worker', { [W(1)]: coding(4), [W(2)]: coding(4) })
    assert.equal(d.action, 'wait')
    assert.equal(d.node, undefined)
  })
})
