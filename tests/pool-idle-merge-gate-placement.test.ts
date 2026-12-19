/**
 * Merge-gate placement prefers the highest-headroom idle remotes (FLEET-SAT-C1, scripts/lib/pool-gate-rank.mts wired
 * into pool-scheduler `selectNode`): remotes rank strictly by live effective headroom less active-container
 * occupancy (no near-tie band), a sharded gate's shards spread across distinct idle nodes, `local` never takes a gate
 * while a remote sits at >= the 15% headless gate floor, and `local` stays the fallback when no remote is eligible.
 * Measured pool: local 0% (load 10.03), w1 57% / 0 ctrs, w2 61% / 0 ctrs, w3 38% / 12 ctrs, w4 0% / 13 ctrs.
 * Hermetic: injected node state + memory lease ledger; one real pool-scheduler `pick` process per pick against an
 * ssh PATH shim (loopback, < 5s). Nodes are `rank-worker-<i>`, not the fleet's names: kovo-worker-3's merge_checks_first
 * role (pool-profiles) ranks it first for every merge gate, which tests/gate-node-worker3-role.test.ts pins.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const headroom = await import(lib('lib/pool-headroom.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))
const rank = await import(lib('lib/pool-gate-rank.mts'))

const GB = 1024 * 1024
const W = (i: number) => `rank-worker-${i}`
/** Headless usable cores (32 x (1 - 0.15 reserve)): load1 that leaves effective headroom `ratio`. */
const loadFor = (ratio: number) => Math.round(27.2 * (1 - ratio) * 100) / 100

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
    nproc: 32,
    memTotalKb: 128 * GB,
    memAvailKb: 120 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: !local,
    heavyProcs: { total: 0 },
    diskAvailGb: 500,
    activeContainers: 0,
    activeEphemeralContainers: 0,
    ...o,
  }
}
const ctrs = (n: number) => ({ activeContainers: n, activeEphemeralContainers: n })

/** The measured fleet: local saturated, w1/w2 idle, w3 container-heavy, w4 saturated and container-heavy. */
const measuredPool = (): AnyNode[] => [
  node('local', { nproc: 16, load1: 10.03 }),
  node(W(1), { load1: 0.61, memAvailKb: Math.round((6 + 0.57 * 122) * GB) }),
  node(W(2), { load1: 0.2, memAvailKb: Math.round((6 + 0.61 * 122) * GB) }),
  node(W(3), { load1: loadFor(0.38), ...ctrs(12) }),
  node(W(4), { load1: loadFor(0), ...ctrs(13) }),
]
const ratioOf = (n: AnyNode) => headroom.computeHeadroom(n).effectiveFreeRatio

const quiet = <T>(fn: () => T): T => {
  const write = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    return fn()
  } finally {
    process.stderr.write = write
  }
}
const pickSeq = (state: AnyNode[], count: number) => {
  const store = leases.createMemoryLeaseStore()
  return Array.from(
    { length: count },
    (_, i) =>
      quiet(() =>
        pool.pickWithLeases(
          state,
          { job: 'merge-gate', leasePid: process.pid },
          { store, now: 1_000 + i, env: {} },
        ),
      ).decision,
  )
}

describe('measured fleet: merge gates go to the idle 0-container remotes first', () => {
  it('the fixture reproduces the measured headroom', () => {
    const [local, w1, w2, w3, w4] = measuredPool().map(ratioOf)
    assert.deepEqual([local, w1, w2, w3, w4], [0, 0.57, 0.61, 0.38, 0])
  })

  it('ranks w2, w1, w3 (strict headroom less container occupancy) and never ranks local or w4', () => {
    const d = pool.selectNode(measuredPool(), 'merge-gate')
    assert.equal(d.action, 'place')
    assert.equal(
      d.node,
      W(2),
      'w2 (61%) beats w1 (57%) inside the near-tie band: no LRP / pool-order override',
    )
    assert.deepEqual(
      d.gateRank.map((r: { node: string }) => r.node),
      [W(2), W(1), W(3)],
    )
    const w3 = d.gateRank.find((r: { node: string }) => r.node === W(3))
    assert.equal(w3.containers, 0.25, '12 active containers of a 48-container ceiling')
    assert.ok(w3.score < w3.headroom, 'active containers lower the rank score')
  })

  it('back-to-back leased gates alternate w2 and w1, then spread to w3 (one fleet share per lease), never local or w4', () => {
    const picks = pickSeq(measuredPool(), 6)
    assert.deepEqual(
      picks.slice(0, 5).map(d => d.node),
      [W(2), W(1), W(2), W(1), W(3)],
    )
    for (const d of picks) {
      assert.ok(d.action !== 'place' || (d.node !== 'local' && d.node !== W(4)), `picked ${d.node}`)
    }
  })

  it('sharded per-shard picks (shard headroom floor, taken nodes excluded) spread across w2, w1, w3', () => {
    const store = leases.createMemoryLeaseStore()
    const taken: string[] = []
    for (let i = 0; i < 3; i++) {
      const free = measuredPool().filter(n => !n.local && !taken.includes(String(n.name)))
      const { decision } = leases.transactPlacement({
        store,
        now: 2_000 + i,
        jobKind: 'merge-gate',
        trackGateDemand: false,
        journal: false,
        select: ({
          lastPlacedAt,
          inflightByNode,
        }: {
          lastPlacedAt: object
          inflightByNode: object
        }) =>
          pool.selectNode(free, 'merge-gate', inflightByNode, {
            minHeadroom: headroom.SHARD_GATE_MIN_HEADROOM,
            lastPlacedAt,
          }),
        lease: () => ({
          jobKind: 'merge-gate',
          pid: process.pid,
          ttlMs: 60_000,
          cores: 8,
          ramGb: 10,
        }),
      })
      taken.push(decision.node)
    }
    assert.deepEqual(taken, [W(2), W(1), W(3)])
  })

  it('a gate just placed on w2 hands the next gate to w1; container-heavy w3 still ranks last', () => {
    const inflight = { [W(2)]: { cores: 8, ramGb: 10, jobs: 1, gates: 1 } }
    const d = pool.selectNode(measuredPool(), 'merge-gate', inflight)
    assert.equal(d.node, W(1))
    assert.deepEqual(
      d.gateRank.map((r: { node: string }) => r.node),
      [W(1), W(2), W(3)],
    )
  })

  it('logs one GATE_RANK line per ranked remote, chosen first', () => {
    const lines = rank.formatGateRank(pool.selectNode(measuredPool(), 'merge-gate'), 'merge-gate')
    assert.equal(lines.length, 3)
    assert.match(
      lines[0],
      /^GATE_RANK job=merge-gate node=rank-worker-2 gates=0 headroom=0\.61 containers=0 score=0\.61 chosen$/,
    )
    assert.match(lines[2], /node=rank-worker-3 .*containers=0\.25 score=0\.13$/)
  })
})

describe('local is a strict fallback for merge gates', () => {
  it('a remote at >= 15% headroom beats an idle local even when its lease spread penalty drops its rank below 15%', () => {
    const state = [node('local', { nproc: 64 }), node(W(1), { load1: loadFor(0.17) })]
    const d = pool.selectNode(state, 'merge-gate', {
      [W(1)]: { cores: 0, ramGb: 0, jobs: 1, gates: 0 },
    })
    assert.equal(d.action, 'place')
    assert.equal(d.node, W(1))
  })

  it('falls back to local when every remote is offline', () => {
    const state = [node('local'), ...[1, 2, 3, 4].map(i => node(W(i), { online: false }))]
    const d = pool.selectNode(state, 'merge-gate')
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'local')
  })

  it('falls back to local when every remote is saturated (load, with or without a full container ceiling)', () => {
    const state = [
      node('local'),
      node(W(1), { load1: 32 }),
      node(W(2), { load1: 32 }),
      node(W(3), { load1: 30, ...ctrs(48) }),
      node(W(4), { load1: 30, ...ctrs(48) }),
    ]
    const d = pool.selectNode(state, 'merge-gate')
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'local')
    assert.equal(d.gateRank, undefined, 'no remote was ranked')
  })

  it('non-merge-gate kinds are not re-ranked', () => {
    assert.equal(pool.selectNode(measuredPool(), 'worker-gate').gateRank, undefined)
  })
})

describe('real pool-scheduler pick processes (ssh PATH shim, file ledger)', () => {
  const roots: string[] = []
  after(() => {
    for (const d of roots) rmSync(d, { recursive: true, force: true })
  })
  /** Probe line `l1 l5 nproc memTotal memAvail claude docker kvm heavy dk dc dr ds pc pm codex bench` (headless). */
  const probeLine = (load: number, containers: number, availGb = 120) =>
    `${load} ${load} 32 ${128 * GB} ${availGb * GB} 1 1 0 0 ${500 * GB} ${containers} 0 0 -1 -1 0 0`

  it('three merge-gate picks land on w2, w1, w2: never on container-heavy w3 / saturated w4 while idle remotes fit', () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-idle-gate-')))
    roots.push(dir)
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const ssh = join(bin, 'ssh')
    const arms = [
      `${W(1)}) echo "${probeLine(0.61, 0, Math.round(6 + 0.57 * 122))}" ;;`,
      `${W(2)}) echo "${probeLine(0.2, 0, Math.round(6 + 0.61 * 122))}" ;;`,
      `${W(3)}) echo "${probeLine(loadFor(0.38), 12)}" ;;`,
      `${W(4)}) echo "${probeLine(loadFor(0), 13)}" ;;`,
    ]
    writeFileSync(
      ssh,
      `#!/bin/sh\ncase "$6" in\n${arms.map(a => `  ${a}\n`).join('')}  *) exit 255 ;;\nesac\n`,
    )
    chmodSync(ssh, 0o755)
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
    Object.assign(env, {
      KOVO_SSH_BIN: ssh,
      KOVO_STATE_DIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
      KOVO_COMPUTE_POOL: JSON.stringify([1, 2, 3, 4].map(i => ({ name: W(i), host: W(i) }))),
      KOVO_POOL_LEASES_OFF: '',
    })
    const picked: string[] = []
    let stderr = ''
    for (let i = 0; i < 3; i++) {
      const r = spawnSync(
        process.execPath,
        [
          join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'),
          'pick',
          '--job',
          'merge-gate',
          '--json',
          '--lease-pid',
          String(process.pid),
        ],
        { cwd: REPO_ROOT, env, encoding: 'utf8', timeout: 10_000 },
      )
      assert.equal(r.status, 0, r.stderr)
      picked.push(JSON.parse(r.stdout.trim()).node)
      stderr += r.stderr
    }
    assert.deepEqual(picked, [W(2), W(1), W(2)])
    assert.match(
      stderr,
      /GATE_RANK job=merge-gate node=rank-worker-2 gates=0 headroom=0\.6\d* containers=0 score=0\.6\d* chosen/,
    )
    assert.match(
      stderr,
      /GATE_RANK job=merge-gate node=rank-worker-3 gates=0 headroom=0\.38 containers=0\.25 score=0\.13\n/,
    )
    assert.doesNotMatch(stderr, /node=rank-worker-[34] .*chosen/)
    assert.doesNotMatch(
      stderr,
      /GATE_RANK .*node=rank-worker-4 /,
      'w4 (0% headroom) is never a gate candidate',
    )
  })
})
