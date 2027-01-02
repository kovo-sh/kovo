/**
 * A landing's container tests book what they use (merge-docker-suite.mts `SUITE_COST`), not the 2 cores and 8 GB of the
 * type check whose job kind they share: they start side by side on busy machines, evenly, and the ledger holds the
 * stated cost for the next pick. Placement runs over injected node rows and a memory ledger; the last tests run the real
 * suite runner and the real `pool-scheduler.mjs pick`, with only `ssh`, `scp` and the suite's own command as stand-ins.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it, test } from 'node:test'
import { type DockerLane, LANE_JOB_KIND } from '../scripts/lib/merge-docker-suite.mts'
import { costArgs, type JobCost, receivedJobCost } from '../scripts/lib/pool-job-cost.mts'
import { createMemoryLeaseStore, transactPlacement } from '../scripts/lib/pool-leases.mjs'
import { memoryBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CHECK = 'merge-train-check'
const COST: JobCost = { cores: 1, ramGb: 2.5 }
const TYPE_CHECK: JobCost = { cores: 2, ramGb: 8 }
const GB = 1024 * 1024
/** kovo-worker-3 is the node merge checks try first (pool-profiles `merge_checks_first`). */
const WORKERS = [1, 2, 3, 4, 5].map(i => `kovo-worker-${i}`)

type Row = { readonly name: string; readonly [field: string]: unknown }
type Lease = {
  readonly node: string
  readonly jobKind: string
  readonly cores: number
  readonly ramGb: number
}
type Pick = {
  readonly decision: { readonly action: string; readonly reason?: string; readonly node?: string }
  readonly lease: Lease | null
}
// Untyped .mjs module: typed dynamic import.
const { pickWithLeases, parseCliArgs } = (await import(
  new URL('../scripts/pool-scheduler.mjs', import.meta.url).href
)) as {
  pickWithLeases(nodes: readonly Row[], opts: object, ledger: object): Pick
  parseCliArgs(argv: readonly string[]): { readonly cost?: JobCost }
}

/** A 32-core, 64 GB worker with `freeGb` available at `load1`; load 40 leaves no free core. */
const worker = (name: string, load1: number, freeGb = 30): Row => ({
  ...{ name, host: name, local: false, interactive: false, online: true, load1, load5: load1 },
  ...{ nproc: 32, memTotalKb: 64 * GB, memAvailKb: freeGb * GB, heavyProcs: { total: 0 } },
  ...{ hasClaude: true, hasDocker: true, hasKvm: true, diskAvailGb: 500 },
  ...{ activeContainers: 0, activeEphemeralContainers: 0 },
})
const busy = (freeGb?: number) => WORKERS.map(n => worker(n, 40, freeGb))

function pool(nodes: readonly Row[]) {
  const store = createMemoryLeaseStore()
  const board = memoryBoard()
  const now = Date.now()
  const pick = (more: object = {}) =>
    pickWithLeases(
      nodes,
      { job: CHECK, leasePid: process.pid, ...more },
      { store, board, now, env: {} },
    )
  return {
    pick,
    /** `n` picks at once: the leases taken, per node. */
    burst: (n: number, more: object = {}) => {
      const perNode: Record<string, number> = {}
      for (let i = 0; i < n; i++) {
        const { lease } = pick(more)
        if (lease) perNode[lease.node] = (perNode[lease.node] ?? 0) + 1
      }
      return perNode
    },
    hold: (jobKind: string, node: string) =>
      transactPlacement({
        ...{ store, env: {}, now, jobKind },
        select: () => ({ action: 'place', node }),
        lease: () => ({
          ...{ jobKind, caller: 'test', pid: process.pid, ttlMs: 600_000 },
          ...{ cores: 8, ramGb: 8, containers: 0 },
        }),
      }),
  }
}
const each = (n: number) => Object.fromEntries(WORKERS.map(name => [name, n]))
const billed = (p: Pick): JobCost | null =>
  p.lease && { cores: p.lease.cores, ramGb: p.lease.ramGb }

describe('container tests on workers with 30 GB free', () => {
  it('ten start at once on workers without a free core, two on each', () => {
    assert.deepEqual(pool(busy()).burst(10, { cost: COST }), each(2))
  })

  it('more of them run on one machine than type checks fit there', () => {
    const one = [worker('kovo-worker-1', 40)]
    const count = (more: object) => pool(one).burst(20, more)['kovo-worker-1'] ?? 0
    const [tests, checks] = [count({ cost: COST }), count({})]
    assert.ok(tests > checks, `${tests} container tests, ${checks} type checks`)
    assert.ok(tests < 20, 'the memory still bounds them')
  })

  it('the lease holds the stated cost; without one it holds the profile, before and after', () => {
    const p = pool(busy())
    assert.deepEqual(billed(p.pick()), TYPE_CHECK)
    assert.deepEqual(billed(p.pick({ cost: COST })), COST)
    assert.deepEqual(billed(p.pick()), TYPE_CHECK)
  })

  it('a worker short of memory refuses, and the others take them', () => {
    const none = pool(busy(8)).pick({ cost: COST })
    assert.deepEqual([none.decision.action, none.lease], ['wait', null])
    const short = [worker('kovo-worker-1', 0, 8), worker('kovo-worker-2', 40)]
    assert.deepEqual(pool(short).burst(3, { cost: COST }), { 'kovo-worker-2': 3 })
  })
})

describe('the spread of picks that find free cores', () => {
  it('is even though one worker is far freer than the others', () => {
    const nodes = WORKERS.map((n, i) => worker(n, i === 2 ? 0 : 12, i === 2 ? 60 : 40))
    assert.deepEqual(pool(nodes).burst(10, { cost: COST }), each(2))
  })

  it('is even though the worker that merge checks try first runs a pre-queue check', () => {
    const p = pool(WORKERS.map(n => worker(n, n === 'kovo-worker-3' ? 40 : 4, 50)))
    p.hold('pre-enqueue-check', 'kovo-worker-3')
    // Without a free core it takes none of the first four, then its share: one there costs less than a second elsewhere.
    const { 'kovo-worker-3': _without_a_free_core, ...withCores } = each(1)
    assert.deepEqual(p.burst(4, { cost: COST }), withCores)
    assert.deepEqual(p.burst(5, { cost: COST }), each(1))
    assert.equal(p.pick().lease?.node, 'kovo-worker-3', 'a type check still goes there first')
  })

  it('does not pile a landing onto the only worker with free cores', () => {
    const nodes = WORKERS.map(n => worker(n, n === 'kovo-worker-3' ? 2 : 34, 50))
    assert.deepEqual(pool(nodes).burst(15, { cost: COST }), each(3))
  })
})

describe('a worker with more runnable tasks than cores', () => {
  const overrun = 'kovo-worker-2'
  /** 20 container tests over workers that are just full or `others`, and one with almost three tasks per core. */
  const spread = (others: Partial<Row>, more: Partial<Row> = {}) =>
    pool(
      WORKERS.map(n => ({
        ...worker(n, 33, 50),
        ...(n === overrun ? { load1: 90, ...more } : others),
      })),
    ).burst(20, { cost: COST })

  it('takes fewer than those that are just full, by how many tasks share a core there', () => {
    const { [overrun]: few = 0, ...rest } = spread({})
    assert.equal(few, 1)
    for (const [name, n] of Object.entries(rest)) assert.ok(n >= 4, `${name}: ${n}`)
  })

  it('has no free core for them, even when its tasks wait for disks and its cores look idle', () => {
    const halfIdle = { pressure: { cpuBusyRatio: 0.5 } }
    const { [overrun]: few = 0 } = spread({ pressure: { cpuBusyRatio: 1 } }, halfIdle)
    assert.equal(few, 1)
    const free = spread({ load1: 2 }, halfIdle)
    assert.equal(free[overrun], 1, 'one of 20, though others have free cores')
  })
})

describe('the suites of a pre-queue check', () => {
  const job = LANE_JOB_KIND['pre-queue']

  it('wait while no worker has a free core; those of a landing start', () => {
    assert.deepEqual(pool(busy()).burst(10, { job, cost: COST }), {})
    assert.deepEqual(pool(busy()).burst(10, { job: LANE_JOB_KIND.landing, cost: COST }), each(2))
  })

  it('go to a worker that runs no merge gates, when only that one has room', () => {
    const nodes = [...busy(), { ...worker('kovo-worker-9', 2), gateDisabled: true }]
    const p = pool(nodes)
    assert.deepEqual(Object.keys(p.burst(3, { job, cost: COST })), ['kovo-worker-9'])
    assert.deepEqual(billed(p.pick({ job, cost: COST })), COST)
  })
})

test('a pre-queue run yields to a waiting landing at the same cost', () => {
  const store = createMemoryLeaseStore()
  const board = memoryBoard()
  const pick = (freeGb: number, priority: string, leasePid: number) =>
    pickWithLeases(
      busy(freeGb),
      { job: CHECK, cost: COST, priority, leasePid },
      { store, board, env: {} },
    ).decision
  assert.equal(pick(8, 'critical', process.pid).action, 'wait')
  const low = pick(30, 'low', process.ppid)
  assert.deepEqual([low.action, low.reason], ['wait', 'priority_yield'])
  assert.equal(pick(30, 'critical', process.pid).action, 'place')
  assert.equal(pick(30, 'low', process.ppid).action, 'place')
})

test('a cost is two positive numbers, for a pick only', () => {
  const pick = ['pick', '--job', CHECK]
  assert.deepEqual(parseCliArgs([...pick, ...costArgs(COST)]).cost, COST)
  assert.equal(parseCliArgs(pick).cost, undefined)
  assert.throws(() => receivedJobCost('1', undefined), /go together/)
  for (const bad of ['0', '-1', 'x', '', 'Infinity'])
    assert.throws(() => parseCliArgs([...pick, '--cores', '1', '--ram-gb', bad]), /positive/)
  assert.throws(() => parseCliArgs(['status', ...costArgs(COST)]), /apply to pick only/)
})

for (const lane of ['landing', 'pre-queue'] as const satisfies readonly DockerLane[])
  test(`real process: the lease of a ${lane} suite holds its job kind and the stated cost while it runs`, t => {
    const dir = mkdtempSync(join(tmpdir(), 'container-tests-fit-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const [local, remote, bin] = ['local', 'remote', 'bin'].map(d => join(dir, d)) as [
      string,
      string,
      string,
    ]
    for (const d of [local, bin]) mkdirSync(d)
    const git = (...args: string[]) => {
      const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
      const r = spawnSync('git', [...id, ...args], { cwd: local, encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
    }
    git('init', '-q', '-b', 'main')
    writeFileSync(join(local, 'a.txt'), 'a\n')
    git('add', '-A')
    git('commit', '-qm', 'base')
    git('clone', '-q', local, remote)
    const [ssh, scp] = [join(bin, 'ssh'), join(bin, 'scp')]
    fakeTool(ssh, 'while [ "$1" != -- ]; do shift; done\nshift 2\nexec sh -c "$*"\n')
    fakeTool(scp, 'while [ "$1" != -- ]; do shift; done\nshift\nexec cp "${1#*:}" "${2#*:}"\n')
    const [leases, seen] = [join(dir, 'leases.json'), join(dir, 'seen.json')]
    const node = 'kovo-test-a'
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      ...{ HOME: dir, KOVO_STATE_DIR: join(dir, 'state'), KOVO_TMPDIR: join(dir, 'tmp') },
      KOVO_POOL_LEASES_PATH: leases,
      KOVO_COMPUTE_POOL: JSON.stringify({
        nodes: [
          { name: 'local', disabled: true },
          { name: node, repoDir: remote },
        ],
      }),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [node]: IDLE_PROBE }),
      ...{ KOVO_SSH_BIN: ssh, KOVO_SCP_BIN: scp, KOVO_GATE_BASE_REF: 'main' },
      KOVO_MERGE_DOCKER_SUITE_CMD: JSON.stringify(['cp', leases, seen]),
    }
    for (const key of [
      'NODE_TEST_CONTEXT',
      'KOVO_JOB_PRIORITY',
      'KOVO_POOL_OFF',
      'KOVO_CONTRACT_BASE',
      'KOVO_MERGE_STREAM_BASE',
    ])
      delete env[key]
    const r = spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/lib/merge-docker-suite.mts'),
        ...['--lane', lane, '--root', local, '--images', 'x', '--test', 'tests/x.test.ts'],
      ],
      { cwd: local, env, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    const held = (JSON.parse(readFileSync(seen, 'utf8')) as { leases: (Lease & object)[] }).leases
    assert.deepEqual(
      held.map(l => ({ jobKind: l.jobKind, cores: l.cores, ramGb: l.ramGb })),
      [{ jobKind: LANE_JOB_KIND[lane], ...COST }],
    )
  })
