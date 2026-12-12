/**
 * Per-node gate cap (scripts/lib/pool-headroom.mjs `selectNodeForProfile` + the shared `leaseInflight` fold that
 * scripts/lib/pool-leases.mjs `leasesToInflight` / `transactPlacement` hand every placement path):
 *  (a) a headless node admits 2 concurrent gates; the 3rd spills to the sibling headless worker;
 *  (b) every headless node at 2 gates -> transient `gates_saturated` wait with no `bestNode` (never overloads);
 *  (c) the interactive `local` node caps at 1 gate;
 *  (d) pool-leases counts `gates` per node (only GATE_JOB_KINDS leases);
 *  (e) the real `pool-headroom.mjs pick` CLI refuses a 2nd gate on `local` against a file ledger.
 * Hermetic: injected node state, memory / temp lease ledgers, a fixture /proc tree for the CLI.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const headroom = await import(lib('lib/pool-headroom.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))

const GB = 1024 * 1024
type AnyNode = Record<string, unknown>
const node = (name: string, o: AnyNode = {}): AnyNode => {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: local ? 32 : 96,
    memTotalKb: (local ? 92 : 256) * GB,
    memAvailKb: (local ? 80 : 240) * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: !local,
    heavyProcs: { total: 0 },
    ...o,
  }
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-gate-cap-'))
  roots.push(d)
  return d
}

const gateProf = (kind = 'worker-gate') => pool.resolveProfile(kind)
const noEnv = {}

/** One pick through the shared pool-leases transaction (memory ledger), recording a lease on place. */
const pick = (store: unknown, state: AnyNode[], job: string, now: number) =>
  pool.pickWithLeases(state, { job, leasePid: process.pid }, { store, now })

describe('(a) headless node admits 2 concurrent gates, the 3rd spills to the sibling', () => {
  it('selectNodeForProfile skips a headless node at its cap', () => {
    const nodes = [node('kovo-worker-1'), node('kovo-worker-2')]
    const one = { 'kovo-worker-1': { cores: 0, ramGb: 0, jobs: 1, gates: 1 } }
    assert.equal(
      headroom.selectNodeForProfile(nodes.slice(0, 1), gateProf(), one, { env: noEnv }).action,
      'place',
      'a 2nd gate fits a headless node',
    )
    const two = { 'kovo-worker-1': { cores: 0, ramGb: 0, jobs: 2, gates: 2 } }
    const d = headroom.selectNodeForProfile(nodes, gateProf(), two, { env: noEnv })
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'kovo-worker-2')
    assert.deepEqual(d.rejected, [
      { node: 'kovo-worker-1', reason: 'gates_saturated', activeGates: 2, maxGates: 2 },
    ])
  })

  it('pickWithLeases: 3 worker-gate picks on one pool land 2 + 1 across the headless siblings', () => {
    const store = leases.createMemoryLeaseStore()
    // kovo-worker-1 is the roomier node, so headroom alone would stack every gate on it.
    const state = [node('kovo-worker-1', { nproc: 192 }), node('kovo-worker-2')]
    const now = 9_000_000
    const placed = [0, 1, 2].map(i => pick(store, state, 'worker-gate', now + i).decision.node)
    assert.equal(placed.filter(n => n === 'kovo-worker-1').length, 2, placed.join(','))
    assert.equal(placed.filter(n => n === 'kovo-worker-2').length, 1, placed.join(','))
  })

  it('non-gate jobs ignore the gate count (backward-compatible placement)', () => {
    const inflight = { 'kovo-worker-1': { cores: 0, ramGb: 0, jobs: 5, gates: 5 } }
    const prof = pool.resolveProfile('tsc')
    const d = headroom.selectNodeForProfile([node('kovo-worker-1')], prof, inflight)
    assert.equal(d.action, 'place')
    const legacy = headroom.selectNodeForProfile([node('kovo-worker-1')], gateProf(), {
      'kovo-worker-1': { cores: 0, ramGb: 0, jobs: 9 },
    })
    assert.equal(legacy.action, 'place', 'an inflight row without `gates` counts as 0 gates')
  })
})

describe('(b) every headless node at its cap -> transient wait, never overload', () => {
  it('returns gates_saturated with no bestNode (no progress-floor bypass)', () => {
    const nodes = [node('kovo-worker-1'), node('kovo-worker-2')]
    const full = { cores: 0, ramGb: 0, jobs: 2, gates: 2 }
    const d = headroom.selectNodeForProfile(
      nodes,
      gateProf('merge-gate'),
      { 'kovo-worker-1': full, 'kovo-worker-2': full },
      { env: noEnv },
    )
    assert.equal(d.action, 'wait')
    assert.equal(d.reason, 'gates_saturated')
    assert.equal(d.bestNode, null)
    assert.ok(headroom.CAPACITY_WAIT_REASONS.includes('gates_saturated'))
    assert.ok(headroom.TRANSIENT_REFUSAL_REASONS.includes('gates_saturated'))
  })

  it('pickWithLeases records no lease for the 5th gate on two full headless workers', () => {
    const store = leases.createMemoryLeaseStore()
    const state = [node('kovo-worker-1'), node('kovo-worker-2')]
    const now = 9_000_000
    for (let i = 0; i < 4; i++)
      assert.equal(pick(store, state, 'kvm-cert', now + i).decision.action, 'place')
    const fifth = pick(store, state, 'worker-gate', now + 10)
    assert.equal(fifth.decision.action, 'wait')
    assert.equal(fifth.decision.reason, 'gates_saturated')
    assert.equal(fifth.lease, null)
  })

  it('KOVO_MAX_GATES_PER_NODE overrides the headless cap; a malformed value fails fast', () => {
    const nodes = [node('kovo-worker-1')]
    const two = { 'kovo-worker-1': { cores: 0, ramGb: 0, jobs: 2, gates: 2 } }
    const env = { KOVO_MAX_GATES_PER_NODE: '3' }
    assert.equal(headroom.selectNodeForProfile(nodes, gateProf(), two, { env }).action, 'place')
    assert.equal(headroom.maxGatesFor(node('local'), env), 1, 'the override never widens local')
    assert.throws(
      () => headroom.maxGatesFor(nodes[0], { KOVO_MAX_GATES_PER_NODE: '0' }),
      /positive integer/,
    )
  })
})

describe('(c) interactive local caps at 1 gate', () => {
  it('a 2nd gate on local is refused while local is the only node', () => {
    const prof = gateProf('merge-gate')
    assert.equal(headroom.selectNodeForProfile([node('local')], prof, {}).action, 'place')
    const d = headroom.selectNodeForProfile([node('local')], prof, {
      local: { cores: 0, ramGb: 0, jobs: 1, gates: 1 },
    })
    assert.equal(d.action, 'wait')
    assert.equal(d.reason, 'gates_saturated')
    assert.deepEqual(d.rejected, [
      { node: 'local', reason: 'gates_saturated', activeGates: 1, maxGates: 1 },
    ])
  })
})

describe('(d) pool-leases counts gates per node', () => {
  it('leasesToInflight folds GATE_JOB_KINDS leases into `gates`, other kinds only into `jobs`', () => {
    const now = 5_000_000
    const l = (n: string, jobKind: string, i: number) => ({
      id: `pl-${i}`,
      node: n,
      jobKind,
      cores: 1,
      ramGb: 1,
      startedAt: now - 3_600_000,
    })
    const live = [
      l('kovo-worker-1', 'merge-gate', 1),
      l('kovo-worker-1', 'worker-gate', 2),
      l('kovo-worker-1', 'tsc', 3),
      l('kovo-worker-2', 'kvm-cert', 4),
      l('local', 'coding-worker', 5),
    ]
    const inflight = leases.leasesToInflight(live, now)
    assert.equal(inflight['kovo-worker-1'].gates, 2)
    assert.equal(inflight['kovo-worker-1'].jobs, 3)
    assert.equal(inflight['kovo-worker-2'].gates, 1)
    assert.equal(inflight.local.gates, 0)
    assert.equal(inflight.local.jobs, 1)
  })

  it('a released gate lease frees its slot in the next transaction', () => {
    const store = leases.createMemoryLeaseStore()
    const state = [node('local')]
    const now = 9_000_000
    const first = pick(store, state, 'merge-gate', now)
    assert.equal(first.decision.action, 'place')
    assert.equal(pick(store, state, 'merge-gate', now + 1).decision.reason, 'gates_saturated')
    assert.equal(leases.releasePlacementLease(first.lease.id, { store, now: now + 2 }), true)
    assert.equal(pick(store, state, 'merge-gate', now + 3).decision.action, 'place')
  })
})

describe('(e) real pool-headroom.mjs pick CLI', () => {
  it('refuses a 2nd gate on local against the file ledger, then places once it is released', () => {
    const scratch = tmp()
    const ledger = join(scratch, 'pool-leases.json')
    writeFileSync(join(scratch, 'loadavg'), '1.00 1.00 1.00 1/1 1\n')
    writeFileSync(join(scratch, 'meminfo'), 'MemTotal: 67108864 kB\nMemAvailable: 50331648 kB\n')
    const cpus = Array.from({ length: 32 }, (_, i) => `cpu${i} 1 0 0 1\n`).join('')
    writeFileSync(join(scratch, 'stat'), cpus)
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^_?KOVO_/.test(key)),
    )
    Object.assign(env, {
      KOVO_STATE_DIR: scratch,
      KOVO_PROC_ROOT: scratch,
      KOVO_COMPUTE_POOL: 'local',
      KOVO_POOL_LEASES_PATH: ledger,
    })
    const cli = () => {
      const r = spawnSync(
        process.execPath,
        [
          join(REPO_ROOT, 'scripts', 'lib', 'pool-headroom.mjs'),
          'pick',
          '--job',
          'merge-gate',
          '--lease-pid',
          String(process.pid),
          '--json',
        ],
        { env, encoding: 'utf8', timeout: 4_000 },
      )
      assert.equal(r.status, 0, r.stderr)
      return JSON.parse(r.stdout.trim().split('\n').pop() ?? '{}')
    }
    const first = cli()
    assert.equal(first.action, 'place', JSON.stringify(first))
    assert.match(first.leaseId, /^pl-/)
    const second = cli()
    assert.equal(second.action, 'wait', JSON.stringify(second))
    assert.equal(second.reason, 'gates_saturated')
    assert.equal(second.leaseId, undefined)
    assert.equal(leases.releasePlacementLease(first.leaseId, { path: ledger }), true)
    assert.equal(cli().action, 'place')
  })
})
