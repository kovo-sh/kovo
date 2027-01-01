/**
 * The configured machine order (compute-pool.json `placementTier`, scripts/lib/pool-placement-tier.mts) over the real
 * placement functions: the lowest tier with a machine that admits the job now takes it, a full tier never makes a job
 * wait while a later one has room, a machine kept off by any other rule stays off, and a pool without the field
 * decides as if the order did not exist.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { startAgySession } from '../scripts/lib/agy-session-start.mts'
import { planGatePlacement } from '../scripts/lib/merge-gate-load-placement.mts'
import { planReviewRoutes, type ReviewRouteDeps } from '../scripts/lib/opus-diff-review-remote.mts'
import { selectFastTestsPoolTarget } from '../scripts/lib/pool-exec-shards.mts'
import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { probePool } from '../scripts/lib/pool-node-probe.mts'
import { selectWithPlacementSpread } from '../scripts/lib/pool-placement-spread.mts'
import { loadPoolConfig } from '../scripts/lib/pool-registry.mts'
import { fileBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { countChecks } from '../scripts/lib/pool-shard-floor-foreign.mts'
import {
  defaultShardedGateDeps,
  poolLibs,
  type ShardNode,
} from '../scripts/lib/remote-sharded-gate.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

type Node = {
  readonly name: string
  readonly placementTier?: number
  readonly [field: string]: unknown
}
type Inflight = Record<string, { cores: number; ramGb: number; jobs: number; gates?: number }>
type Decision = {
  readonly action: string
  readonly node?: string
  readonly reason?: string
  readonly rejected?: readonly { readonly node: string; readonly reason: string }[]
}
// Untyped .mjs modules: typed dynamic imports.
const lib = (f: string) => import(new URL(`../scripts/${f}`, import.meta.url).href)
const { selectNode, pickWithLeases, admissionFloor, resolveProfile } = (await lib(
  'pool-scheduler.mjs',
).then(async m => ({ ...m, ...(await lib('lib/pool-node-select.mts')) }))) as {
  selectNode(nodes: readonly Node[], job: string, inflight?: Inflight, o?: object): Decision
  pickWithLeases(nodes: readonly Node[], o: object, lease: object): { decision: Decision }
  admissionFloor(job: string): number
  resolveProfile(job: string): object
}
const { selectShardFloorNode, selectCheckFloorNode } = (await lib('lib/pool-headroom.mjs')) as {
  selectShardFloorNode(nodes: readonly Node[], inflight: Inflight, o: object): Decision
  selectCheckFloorNode(nodes: readonly Node[], inflight: Inflight, o: object): Decision
}
const { admitPending, createAdmissionBoard } = (await lib('lib/run-batch-admission.mjs')) as {
  admitPending(l: object, job: object, view: readonly Node[], b: object): { decision: Decision }
  createAdmissionBoard(deps: object): { close(): void }
}
const { createInflightLedger } = (await lib('lib/run-batch-leases.mjs')) as {
  createInflightLedger(deps: object): { remove(job: object): void }
}
const { createPoolDaemonServer } = (await lib('pool-daemon.mjs')) as {
  createPoolDaemonServer(o: object): {
    start(): Promise<{ baseUrl: string }>
    stop(): Promise<void>
  }
}

const STATE = mkdtempSync(join(tmpdir(), 'machine-order-'))
const prior = process.env.KOVO_STATE_DIR
process.env.KOVO_STATE_DIR = STATE // hermetic gate-health ledger
after(() => {
  if (prior === undefined) delete process.env.KOVO_STATE_DIR
  else process.env.KOVO_STATE_DIR = prior
  rmSync(STATE, { recursive: true, force: true })
})

const GB = 1024 * 1024
const CODING = 'coding-worker'
const CHECK = 'pre-enqueue-check'
const row = (name: string, extra: object = {}): Node => ({
  ...{ name, host: name, local: false, interactive: false, online: true, load1: 0, load5: 0 },
  ...{ nproc: 32, memTotalKb: 128 * GB, memAvailKb: 120 * GB, hasClaude: true, hasDocker: true },
  ...{ hasKvm: true, heavyProcs: { total: 0 }, diskAvailGb: 500, activeContainers: 0 },
  activeEphemeralContainers: 0,
  ...extra,
})
const load = (cores: number) => ({ load1: cores, load5: cores })
const HALF = load(12)
const NO_CPU = load(32)
const NO_RAM = { memAvailKb: 2 * GB }
const mac = (name: string, extra: object = {}): Node =>
  row(name, {
    ...{ placementTier: 1, testsOnly: true, os: 'darwin', nproc: 10, reserveRamGb: 2 },
    ...{ memTotalKb: 16 * GB, memAvailKb: 13 * GB, hasClaude: false, hasDocker: false },
    ...extra,
  })
const WORKERS = ['a', 'b', 'c', 'd']
const tier2 = (extra: object = {}) => WORKERS.map(n => row(n, { placementTier: 2, ...extra }))
const slow = (extra: object = {}) => row('slow', { placementTier: 3, gateDisabled: true, ...extra })
const MACS = [mac('mac-a'), mac('mac-b')]
const inTier2 = (d: Decision) => {
  assert.equal(d.action, 'place', JSON.stringify(d))
  assert.ok(WORKERS.includes(String(d.node)), JSON.stringify(d))
}
const takes = (d: Decision, node: string) =>
  assert.deepEqual([d.action, d.node], ['place', node], JSON.stringify(d))
const gateDemand = { ts: Date.now(), label: 'merge-gate' }
const untiered = (nodes: readonly Node[]) =>
  nodes.map(({ placementTier: _t, ...n }) => n as unknown as Node)
const quiet = <T>(fn: () => T): T => {
  const write = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    return fn()
  } finally {
    process.stderr.write = write
  }
}

describe('selectNode', () => {
  // The order of the list never matters: the slow machine and the Macs come first and last in turn.
  const pools = (workers: object, last: object = {}) => {
    const nodes = [slow(last), ...tier2(workers), ...MACS]
    return [nodes, nodes.toReversed()]
  }

  test('a test-only shard goes to a Mac, and to tier 2 once the Macs are full', () => {
    for (const nodes of pools({})) {
      assert.match(String(selectNode(nodes, CHECK).node), /^mac-/)
      const full = nodes.map(n => (n.testsOnly ? { ...n, ...load(10) } : n))
      const shard = { cores: 0, ramGb: 0, jobs: 1 }
      const held = Object.fromEntries(full.filter(n => n.testsOnly).map(n => [n.name, shard]))
      inTier2(selectNode(full, CHECK, held))
    }
  })

  test('a coding job goes to half-busy tier 2 although the tier 3 machine is idle', () => {
    for (const nodes of pools(HALF)) {
      inTier2(selectNode(nodes, CODING))
      takes(selectNode(untiered(nodes), CODING), 'slow') // the defect without the order
    }
  })

  test('tier 2 full by CPU, RAM or a waiting gate: tier 3 in the same decision, tier 2 again with room', () => {
    for (const full of [NO_CPU, NO_RAM])
      for (const nodes of pools(full)) {
        takes(selectNode(nodes, CODING), 'slow')
        const freed = nodes.map(n => (n.name === 'c' ? row('c', { placementTier: 2, ...HALF }) : n))
        takes(selectNode(freed, CODING), 'c')
      }
    for (const nodes of pools({})) {
      takes(selectNode(nodes, CODING, {}, { gateDemand }), 'slow')
      inTier2(selectNode(nodes, CODING))
    }
  })

  test('a waiting gate still holds the job when every tier with room has a machine the gate can use', () => {
    const nodes = [...tier2(), slow({ gateDisabled: false })]
    const d = selectNode(nodes, CODING, {}, { gateDemand })
    assert.deepEqual([d.action, d.reason], ['wait', 'gate_priority'])
  })

  test('inside tier 2 the least loaded machine wins, as without the field', () => {
    const nodes = [
      slow(),
      ...WORKERS.map((n, i) => row(n, { placementTier: 2, ...load(16 - i * 5) })),
    ]
    takes(selectNode(nodes, CODING), 'd')
    takes(selectNode(untiered(nodes.slice(1)), CODING), 'd')
  })

  test('a tier never admits: gateDisabled, offline, draining and full machines stay off', () => {
    const first = (extra: object) => [row('first', { placementTier: 1, ...extra }), ...tier2()]
    inTier2(selectNode(first({ gateDisabled: true }), 'merge-gate'))
    for (const off of [NO_RAM, NO_CPU, { online: false }, { state: 'draining' }])
      for (const job of [CODING, CHECK, 'merge-gate']) inTier2(selectNode(first(off), job))
    const d = selectNode(first({ online: false }), CODING)
    assert.deepEqual(d.rejected, [{ node: 'first', reason: 'offline' }], 'a passed tier says why')
  })

  test('a CPU-floor place counts as a full tier: real room in a later tier wins, else the floor over all', () => {
    const job = 'merge-train-check'
    const busy = tier2(NO_CPU)
    const last = row('last', { placementTier: 3 })
    takes(selectNode([...busy, last], job), 'last')
    const all = [...busy, row('last', { placementTier: 3, ...load(31) })]
    const floor = selectNode(all, job)
    assert.deepEqual([floor.action, floor.reason], ['place', 'floor'])
    assert.deepEqual(floor, selectNode(untiered(all), job))
  })

  test('when nothing places, the reason is the one of the whole set', () => {
    for (const nodes of [
      ...pools(NO_CPU, NO_CPU),
      ...pools(NO_RAM, NO_CPU),
      ...pools({ online: false }, { online: false }),
    ]) {
      const { rejected: _a, ...tiered } = selectNode(nodes, CODING)
      const { rejected: _b, ...plain } = selectNode(untiered(nodes), CODING)
      assert.equal(tiered.action, 'wait')
      assert.deepEqual(tiered, plain)
    }
  })

  test('a machine without the field ranks after every machine that has it', () => {
    const nodes = [row('unset'), row('late', { placementTier: 9, ...HALF })]
    takes(selectNode(nodes, CODING), 'late')
    takes(selectNode([nodes[0]!, { ...nodes[1]!, ...NO_CPU }], CODING), 'unset')
  })
})

describe('no field on any node', () => {
  /** Varied pool states, the same on every run. */
  const states = (() => {
    let seed = 7
    const next = (n: number) => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0
      return (seed >>> 16) % n
    }
    return Array.from({ length: 150 }, () => {
      const nodes = ['kovo-worker-3', ...WORKERS].map((n, i) =>
        row(n, {
          ...load(next(36)),
          memAvailKb: (4 + next(116)) * GB,
          online: next(8) !== 0,
          gateDisabled: next(4) === 0,
          activeEphemeralContainers: next(6),
          interactive: i === 4 && next(2) === 0,
        }),
      )
      const inflight: Inflight = Object.fromEntries(
        nodes.map(n => [
          n.name,
          { cores: next(6), ramGb: next(20), jobs: next(4), gates: next(2) },
        ]),
      )
      const lastPlacedAt = Object.fromEntries(nodes.map(n => [n.name, next(1000)]))
      return { nodes, inflight, o: { lastPlacedAt, gateDemand: next(3) === 0 ? gateDemand : null } }
    })
  })()

  test('every decision equals the one of a pool whose machines share one tier', () => {
    const seen = new Set<string>()
    for (const { nodes, inflight, o } of states) {
      const same = nodes.map(n => ({ ...n, placementTier: 4 }))
      const none = { cleanHeldShards: 0, fitHeldShards: 0, checksByNode: new Map() }
      const held = { ...o, ...none, shardCores: 8 }
      for (const job of [CODING, CHECK, 'merge-gate', 'merge-train-check', 'worker-gate']) {
        const d = selectNode(nodes, job, inflight, o)
        seen.add(d.action === 'place' ? 'place' : String(d.reason))
        assert.deepEqual(selectNode(same, job, inflight, o), d)
      }
      for (const floor of [selectShardFloorNode, selectCheckFloorNode])
        assert.deepEqual(floor(same, inflight, held), floor(nodes, inflight, held))
    }
    assert.ok(seen.has('place') && seen.has('gate_priority') && seen.size > 3, [...seen].join())
  })

  test('a coding job still gets the plain spread decision over the whole set', () => {
    for (const { nodes: all, inflight, o } of states) {
      const nodes = all.filter(n => n.name !== 'kovo-worker-3') // the one machine with a role
      const opts = { ...o, minHeadroom: admissionFloor(CODING), cpuMargin: 'reserve' as const }
      const plain = selectWithPlacementSpread(nodes, resolveProfile(CODING), CODING, inflight, opts)
      const got = selectNode(nodes, CODING, inflight, o)
      assert.deepEqual([got.action, got.node, got.reason], [plain.action, plain.node, plain.reason])
    }
  })
})

describe('a landing Docker check that waits holds coding jobs in every tier', () => {
  const setup = (last: Node) => {
    const dir = mkdtempSync(join(STATE, 'board-'))
    const board = fileBoard(dir)
    const store = createMemoryLeaseStore()
    const env = { KOVO_STATE_DIR: STATE }
    const pick = (nodes: readonly Node[], o: object) =>
      quiet(() => pickWithLeases(nodes, { noLease: true, ...o }, { store, board, env }).decision)
    const landing = (workers: object) =>
      pick([...tier2(workers), { ...last, ...workers }], {
        job: 'merge-train-check',
        priority: 'critical',
        leasePid: process.pid,
      })
    const pool = [last, ...tier2()]
    const paths = {
      pickWithLeases: () => pick(pool, { job: CODING, leasePid: process.ppid }),
      'run-batch admission': () => {
        const stderr = { write: () => true }
        const batch = createAdmissionBoard({ dir, env, stderr })
        const ledger = createInflightLedger({ store, env, stderr })
        const job = { name: 'coding', kind: CODING, pendingSince: Date.now() }
        try {
          return admitPending(ledger, job, pool, batch).decision
        } finally {
          ledger.remove(job)
          batch.close()
        }
      },
    }
    return { board, landing, paths: Object.entries(paths) }
  }

  test('on all of tier 2: the job takes the gateDisabled tier 3 machine, then tier 2 once the check is placed', () => {
    const { board, landing, paths } = setup(slow())
    assert.equal(landing(NO_RAM).action, 'wait')
    assert.deepEqual(
      board.list().map(w => w.nodes),
      [WORKERS],
    )
    for (const [, coding] of paths) takes(coding(), 'slow')
    assert.equal(landing({}).action, 'place')
    for (const [, coding] of paths) inTier2(coding())
  })

  test('a tier 3 machine the check can use is held too: the job waits', () => {
    const { landing, paths } = setup(slow({ gateDisabled: false }))
    assert.equal(landing(NO_RAM).action, 'wait')
    for (const [path, coding] of paths) {
      const d = coding()
      assert.deepEqual([d.action, d.reason], ['wait', 'priority_yield'], path)
    }
    assert.equal(landing({}).action, 'place')
    for (const [, coding] of paths) inTier2(coding())
  })
})

describe('the places that rank by themselves', () => {
  const held = { lastPlacedAt: {}, cleanHeldShards: 0, fitHeldShards: 0 }
  const open = slow({ gateDisabled: false })

  test('floor picks of gate shards and of check shards', () => {
    const nodes = [open, ...tier2(load(20))]
    inTier2(selectShardFloorNode(nodes, {}, held))
    takes(selectShardFloorNode(untiered(nodes), {}, held), 'slow')
    takes(selectShardFloorNode([open, ...tier2(NO_RAM)], {}, held), 'slow')
    const checks = (on: readonly string[]) => ({
      ...held,
      checksByNode: countChecks(
        on.map(node => ({ node, jobKind: CHECK, cores: 8 })),
        CHECK,
      ),
      shardCores: 8,
    })
    const pool = [open, ...tier2()]
    inTier2(selectCheckFloorNode(pool, {}, checks(WORKERS)))
    takes(selectCheckFloorNode(untiered(pool), {}, checks(WORKERS)), 'slow')
    takes(selectCheckFloorNode([open, ...tier2(NO_CPU)], {}, checks([])), 'slow')
  })

  test('gate start, late join and the idle node of a last try', async () => {
    const real = await poolLibs()
    const deps = (nodes: readonly Node[]) => {
      let n = 0
      const lib = {
        ...real,
        loadPoolConfig: () => nodes,
        probePool: async () => ({ nodes }),
        leasesDisabled: () => false,
        releasePlacementLease: () => true,
        transactPlacement: (o: { select(s: object): object; lease(d: object): object | null }) => {
          const decision = o.select({ leases: [], inflightByNode: {}, lastPlacedAt: {} })
          const got = (decision as Decision).action === 'place' ? o.lease(decision) : null
          return { decision, lease: got && { id: `L${++n}` } }
        },
      }
      return defaultShardedGateDeps(async () => lib as unknown as typeof real)
    }
    const shard = (name: string): ShardNode => ({ name, host: name, leaseId: name, capacity: 8 })
    const nodes = [open, ...tier2(load(8))]
    const names = (await deps(nodes).placeNodes('graph', 5, [])).nodes.map(n => n.name)
    assert.deepEqual([names.slice(0, 4).toSorted(), names[4]], [WORKERS, 'slow'])
    const late = await deps(nodes).attachNode([shard('a'), shard('b')], () => true)
    assert.ok(['c', 'd'].includes(String(late.node?.name)), String(late.node?.name))
    const idle = async (pool: readonly Node[]) => {
      const pick = await deps(pool).idleNode([shard('a')], [shard('b'), shard('slow')], () => true)
      return pick.kind === 'calm' ? pick.node.name : pick.kind
    }
    assert.match(await idle(nodes), /^[bcd]$/)
    assert.equal(await idle(untiered(nodes)), 'slow')
    assert.equal(await idle([open, ...tier2(NO_RAM)]), 'slow')
    assert.equal(await idle([open, ...tier2(NO_CPU)]), 'slow', 'a later tier before a full machine')
  })

  test('the fan-out plan: machines that fit by tier; none fits, the least loaded one', () => {
    const plan = (rows: readonly Node[]) =>
      planGatePlacement(
        rows.map(n => ({ name: n.name, local: false, probe: n, freeRatio: 0.5 })),
        8,
      ).hosts
    const [a, b] = tier2(load(10))
    assert.deepEqual(plan([open, a!, b!]), ['a', 'b', 'slow'])
    assert.deepEqual(plan(untiered([a!, open, b!])), ['slow', 'a', 'b'])
    assert.deepEqual(plan([open, { ...a!, ...NO_CPU }, b!]), ['b', 'slow'])
    assert.deepEqual(
      plan([
        { ...a!, ...load(31) },
        { ...open, ...load(28) },
      ]),
      ['slow'],
    )
  })

  test('review routes: admitted machines by tier, then the refused ones by tier', async () => {
    const nodes = [
      row('late-full', { placementTier: 3, ...NO_CPU }),
      row('early-full', { placementTier: 1, ...NO_CPU }),
      row('late', { placementTier: 3 }),
      row('early', { placementTier: 2, ...HALF }),
    ]
    const sha = 'a'.repeat(40)
    const plan = await planReviewRoutes(
      { env: {}, claudeArgs: [], killSwitchEnv: {}, reviewed: { repoDir: '.', base: sha, sha } },
      {
        loadPool: () => nodes,
        probe: async () => ({ nodes }),
        authWarning: () => 'none',
        proxyCustody: () => ({ ok: false, reason: 'cyber-env-missing', detail: 'test' }),
      } as unknown as ReviewRouteDeps,
    )
    assert.deepEqual(
      plan.routes.map(r => r.id),
      ['early', 'late', 'early-full', 'late-full'].map(n => `remote:${n}`),
    )
  })

  test('a new agy session: the first tier with room, then the spend order; a pinned one never moves', async () => {
    const pool = (extra: Record<string, object>) =>
      [...tier2(), slow()].map(n => ({ ...n, ...extra[n.name] }))
    const start = async (spend: Record<string, number>, full: string[] = [], pinned = false) => {
      const names = Object.keys(spend)
      const placement = {
        ...{ kind: 'remote', code: 'test', key: 'k', pinned, movedFrom: null, quotaPct: 50 },
        ...{ reason: 'test' },
        candidates: names.map(node => ({ node, account: node, spendRank: spend[node] })),
      }
      const o = {
        store: { writePin: (pin: object) => pin },
        headroom: async () => new Map(names.map(n => [n, 0.5])),
        refreshOffline: async () => {},
        say: () => {},
        registry: () => pool(Object.fromEntries(full.map(n => [n, NO_RAM]))),
      } as unknown as Parameters<typeof startAgySession<Node>>[1]
      const s = await startAgySession({ stream: 's', placement: { agy: placement } }, o)
      assert.ok(s.kind === 'remote')
      return selectNode(s.nodes, 'codex-worker')
    }
    takes(await start({ slow: 0, a: 1, b: 2 }), 'a')
    takes(await start({ slow: 0, b: 1, a: 2 }), 'b')
    takes(await start({ slow: 0, a: 1, b: 2 }, ['a']), 'b')
    takes(await start({ a: 0, slow: 1 }, ['a']), 'slow') // tier 2 has no room for a job
    assert.equal((await start({ a: 0, slow: 1 }, ['a', 'slow'])).action, 'wait')
    takes(await start({ slow: 0 }, [], true), 'slow')
  })

  test('the remote of a two-machine test run: the first tier with enough headroom', async () => {
    const pick = async (local: number, a: number, last: number) => {
      const at = (n: Node, free: number) => ({ ...n, headroom: { effectiveFreeRatio: free } })
      const nodes = [at(row('local', { local: true }), local), at(open, last), at(tier2()[0]!, a)]
      const r = await selectFastTestsPoolTarget({
        env: {},
        remoteRepoDir: '~/r',
        deps: {
          getDaemonStatus: async () => ({ nodes }) as never,
          sshExec: async () => ({ code: 0, stdout: '__KOVO_REMOTE_NM__=READY' }),
        },
      })
      return r.usePool ? r.remoteNode.name : r.reason
    }
    assert.equal(await pick(0.2, 0.5, 0.9), 'a')
    assert.equal(await pick(0.6, 0.5, 0.9), 'slow')
    assert.equal(await pick(0.9, 0.5, 0.8), 'local_has_higher_or_equal_headroom')
  })
})

describe('the field', () => {
  const NODES = [
    { name: 'plain' },
    { name: 'late', placementTier: 3 },
    { name: 'early', placementTier: 2 },
  ]
  const env = {
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: NODES }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture(Object.fromEntries(NODES.map(n => [n.name, IDLE_PROBE]))),
  }
  const TIERS = [undefined, 3, 2]

  test('a bad value is a config error', () => {
    for (const placementTier of [0, -1, 1.5, '2', null, true])
      assert.throws(
        () =>
          loadPoolConfig({
            env: { KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'a', placementTier }]) },
          }),
        /node "a": placementTier must be an integer >= 1/,
      )
  })

  test('it survives the load, the probe and the daemon, which places by it', async t => {
    const warned: string[] = []
    const loaded = loadPoolConfig({ env, warn: m => warned.push(m) })
    assert.deepEqual([loaded.map(n => n.placementTier), warned], [TIERS, []])
    assert.ok(!('placementTier' in loaded[0]!))
    process.env.KOVO_POOL_PROBE_FIXTURE = env.KOVO_POOL_PROBE_FIXTURE
    t.after(() => delete process.env.KOVO_POOL_PROBE_FIXTURE)
    const { nodes } = await probePool({ nodes: loaded })
    assert.deepEqual(
      nodes.map(n => n.placementTier),
      TIERS,
    )
    const daemon = createPoolDaemonServer({
      port: 0,
      env,
      ledger: { store: createMemoryLeaseStore() },
    })
    const { baseUrl } = await daemon.start()
    t.after(() => daemon.stop())
    const status = (await (await fetch(`${baseUrl}/status`)).json()) as { nodes: Node[] }
    assert.deepEqual(
      status.nodes.map(n => n.placementTier),
      TIERS,
    )
    const body = JSON.stringify({ jobKind: CODING, pid: process.pid })
    const lease = await fetch(`${baseUrl}/lease`, { method: 'POST', body })
    assert.equal(((await lease.json()) as Decision).node, 'early')
  })

  test('the scheduler CLI shows it and picks by it', () => {
    const cli = fileURLToPath(new URL('../scripts/pool-scheduler.mjs', import.meta.url))
    const run = (...args: string[]) => {
      const r = spawnSync(process.execPath, [cli, ...args], {
        encoding: 'utf8',
        env: { ...process.env, ...env, KOVO_POOL_LEASES_OFF: '1' },
      })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout
    }
    const json = JSON.parse(run('status', '--json')) as { nodes: Node[] }
    assert.deepEqual(
      json.nodes.map(n => n.placementTier),
      TIERS,
    )
    const text = run('status')
    assert.match(text, /^early +online\(headless\) tier 2 /m)
    assert.match(text, /^plain +online\(headless\) {2}/m)
    assert.equal(run('pick', '--job', CODING).trim(), 'early')
  })
})

describe('a tests-only machine right after a shard ended', () => {
  const tail = load(7) // the 1-minute load average the shard leaves behind on 10 cores
  const held: Inflight = { 'mac-a': { cores: 0, ramGb: 0, jobs: 1, gates: 1 } }
  const none = { lastPlacedAt: {}, cleanHeldShards: 0, checksByNode: new Map(), shardCores: 8 }
  const gate = { lastPlacedAt: {}, cleanHeldShards: 0, fitHeldShards: 0 }
  const after1 = [mac('mac-a', tail)]

  test('no lease on it: the next check, gate shard and merge gate take it at once', () => {
    takes(selectCheckFloorNode(after1, {}, none), 'mac-a')
    takes(selectShardFloorNode(after1, {}, gate), 'mac-a')
    takes(selectNode([...after1, ...tier2()], 'merge-gate', {}), 'mac-a')
  })

  test('a live lease on it: its load counts, also when the launch cost has decayed', () => {
    const d = selectCheckFloorNode(after1, held, none)
    assert.deepEqual([d.action, d.reason], ['wait', 'checks_over_capacity'], JSON.stringify(d))
    inTier2(selectNode([...after1, ...tier2()], 'merge-gate', held))
  })

  test('an ordinary worker with the same load per core and no lease still waits', () => {
    const d = selectCheckFloorNode([row('a', load(28))], {}, none)
    assert.deepEqual([d.action, d.reason], ['wait', 'checks_over_capacity'], JSON.stringify(d))
  })
})
