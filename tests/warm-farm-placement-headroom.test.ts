/**
 * Warm-farm peak-RSS placement (c89 W1-S6): no hardcoded scan-slot cap, dynamic discovery over every verified
 * rootless registry node, empirical per-app peak-RSS leases that cannot over-commit a 60.5 GiB node under
 * concurrent placement (worker threads racing on the on-disk ledger lock), and the fail-closed SANDBOX-RULE
 * (unverified runtimes are refused).
 * Hermetic: temp ledgers + registry env, injected probes, a real topology CLI process, no Docker, no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import { seedPassingRuntimeSmoke } from './helpers/runtime-smoke-seed.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PLACE_PATH = join(REPO_ROOT, 'scripts/lib/warm-farm-placement.mjs')
const TOPO_CLI = join(REPO_ROOT, 'scripts/lib/warm-farm-topology.mjs')
const place: Mod = await import(pathToFileURL(PLACE_PATH).href)
const topo: Mod = await import(pathToFileURL(TOPO_CLI).href)

const GIB = 1024 ** 3
const KB_PER_GIB = 1024 * 1024
const MIN = 60_000
const ROOTLESS = 'podman_rootless_delegated'
const VERIFIED = ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-4', 'kovo-worker-5']
/** w5 (stands in for the measured w3): the 60.5 GiB node whose live-free-RAM check-then-act race the peak-RSS ledger closes. */
const W3_TOTAL_KB = 60.5 * KB_PER_GIB

function tempDir(t: TestContext): string {
  const root = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const d = mkdtempSync(join(root, 'wf-headroom-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

const registryNodes = (extra: Mod[] = []) => [
  { name: 'local', interactive: true },
  ...VERIFIED.map(name => ({ name, host: name, sandboxRuntime: ROOTLESS })),
  ...extra,
]

/** Hermetic env: own state dir (peak-RSS ledger + passing runtime smokes) + an explicit compute-pool registry. */
function fixture(t: TestContext, extra: Mod[] = []) {
  const dir = tempDir(t)
  const env = {
    KOVO_STATE_DIR: dir,
    KOVO_POOL_EVENTS_OFF: '1',
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: registryNodes(extra) }),
  }
  seedPassingRuntimeSmoke(env, VERIFIED)
  const topology = topo.parseTopology({
    schema: topo.TOPOLOGY_SCHEMA,
    nodes: Object.fromEntries(
      [...VERIFIED, ...extra.map(n => n.name)].map(n => [n, { apps: [], role: 'headless' }]),
    ),
  })
  return { dir, env, topology, leaseOpts: { path: join(dir, 'pool-leases.json'), env } }
}

const probed = (name: string, totalKb = 128 * KB_PER_GIB, o: Mod = {}) => ({
  name,
  host: name,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 64,
  memTotalKb: totalKb,
  memAvailKb: totalKb - 2 * KB_PER_GIB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: null,
  diskAvailGb: 500,
  activeContainers: 0,
  ...o,
})

const seedPeaks = (dir: string, apps: Record<string, number>) =>
  writeFileSync(
    join(dir, 'warm-farm-peak-rss.json'),
    JSON.stringify({
      schema: 'warm-farm-peak-rss/v1',
      apps: Object.fromEntries(
        Object.entries(apps).map(([a, b]) => [a, { peakRssBytes: b, observedAt: 1 }]),
      ),
    }),
  )
const readLeases = (path: string): Mod[] =>
  existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')).leases : []

describe('dynamic discovery over every verified rootless registry node (no scan-slot cap)', () => {
  test('the 4-scan cage and its per-node split are gone', () => {
    for (const k of ['WARM_FARM_PARALLEL_SCANS', 'perNodeScanSlots', 'countSlotLeases'])
      assert.equal(k in place, false, `${k} must not exist`)
  })

  test('12 concurrent unpinned flash scans spread over all 4 verified nodes; none on unverified', async t => {
    const extra = [{ name: 'box-rootful', host: 'box-rootful', sandboxRuntime: 'docker_rootful' }]
    const { env, topology, leaseOpts } = fixture(t, extra)
    const state = {
      nodes: [...VERIFIED.map(n => probed(n)), probed('box-rootful')].map(n =>
        n.name === 'kovo-worker-5' ? { ...n, memTotalKb: W3_TOTAL_KB } : n,
      ),
    }
    const spec = {
      topology,
      anyNode: true,
      jobKind: 'flash-scan',
      env,
      power: null,
      leaseOpts,
      probe: async () => state,
    }
    const holds: Mod[] = []
    for (let i = 0; i < 12; i++) holds.push(await place.holdFarmNodeSlot(spec))
    t.after(() => holds.forEach(h => h.release()))
    assert.ok(
      holds.every(h => h.held && h.slot),
      JSON.stringify(holds.map(h => h.reason)),
    )
    const used = new Set(holds.map(h => h.slot.node))
    assert.deepEqual([...used].sort(), VERIFIED, 'every verified node takes work')
    assert.equal(used.has('box-rootful'), false)
    const leases = readLeases(leaseOpts.path)
    assert.equal(leases.length, 12, 'more than 4 concurrent scans: no hardcoded slot cap')
    assert.ok(
      leases.every(l => l.ramGb === 10),
      'an unseen app reserves max(profile, 8 GiB ceiling)',
    )
  })
})

/** One worker thread (own module graph): ONE reserveSlot against the shared on-disk ledger, then report. */
const RESERVER = `
const { parentPort, workerData } = require('node:worker_threads')
import(workerData.url).then(place => {
  const r = place.reserveSlot(workerData.spec)
  parentPort.postMessage({ action: r.decision.action, node: r.decision.node ?? null,
    reason: r.decision.reason ?? null, ramGb: r.lease?.ramGb ?? null })
})
`
function reserveInWorker(t: TestContext, spec: Mod): Promise<Mod> {
  const worker = new Worker(RESERVER, {
    eval: true,
    workerData: { url: pathToFileURL(PLACE_PATH).href, spec },
  })
  t.after(() => worker.terminate())
  return new Promise((res, rej) => {
    worker.once('message', res)
    worker.once('error', rej)
  })
}

describe('empirical peak-RSS leases never over-commit w3 (60.5 GiB)', () => {
  test('6 concurrent cross-thread reserves of a 20 GiB app: exactly 2 fit, even after the ramp', async t => {
    const { dir, env, topology, leaseOpts } = fixture(t)
    seedPeaks(dir, { bigapp: 20 * GIB })
    // Live free RAM looks almost all free: only the ledger reservation can stop the over-commit.
    const state = { nodes: [probed('kovo-worker-5', W3_TOTAL_KB)] }
    const registry = registryNodes().map(n => ({ local: false, interactive: false, ...n }))
    const spec = {
      nodes: ['kovo-worker-5'],
      jobKind: 'warm-farm',
      app: 'bigapp-twin',
      state,
      topology,
      registry,
      leaseOpts,
    }
    const got = await Promise.all([1, 2, 3, 4, 5, 6].map(() => reserveInWorker(t, spec)))
    const placed = got.filter(g => g.action === 'place')
    assert.equal(placed.length, 2, JSON.stringify(got))
    assert.ok(placed.every(p => p.node === 'kovo-worker-5' && p.ramGb === 20))
    assert.deepEqual(
      got.filter(g => g.action !== 'place').map(g => g.reason),
      Array(4).fill('peak_rss_headroom_exhausted'),
    )
    // 30 minutes later the in-flight RAM fold has decayed, yet the full 40 GiB reservation still binds.
    const later = place.reserveSlot({
      ...spec,
      leaseOpts: { ...leaseOpts, now: Date.now() + 30 * MIN },
    })
    assert.equal(later.decision.reason, 'peak_rss_headroom_exhausted')
    const [refusal] = later.decision.rejected
    assert.deepEqual(
      [refusal.node, refusal.committedGb, refusal.needGb, refusal.capacityGb],
      ['kovo-worker-5', 40, 20, 54.5],
    )
    assert.equal(readLeases(leaseOpts.path).length, 2)
  })

  test('withFarmPeakRssLease records the observed peak; the next lease reserves it', async t => {
    const { env, topology, leaseOpts, dir } = fixture(t)
    const probe = async () => ({ nodes: [probed('kovo-worker-5', W3_TOTAL_KB)] })
    const spec = {
      topology,
      node: 'kovo-worker-5',
      app: 'graphapp-twin',
      env,
      power: null,
      leaseOpts,
      probe,
    }
    const first = await place.withFarmPeakRssLease(
      {
        ...spec,
        measurePeakRss: async (node: string, app: string) => (
          assert.deepEqual([node, app], ['kovo-worker-5', 'graphapp']),
          3 * GIB
        ),
      },
      async (slot: Mod) => {
        assert.equal(
          readLeases(leaseOpts.path)[0].ramGb,
          12,
          'unseen app: max(warm-farm profile 12, 8 GiB)',
        )
        return slot.node
      },
    )
    assert.equal(first.value, 'kovo-worker-5')
    const ledger = JSON.parse(readFileSync(join(dir, 'warm-farm-peak-rss.json'), 'utf8'))
    assert.equal(ledger.apps.graphapp.peakRssBytes, 3 * GIB)
    const failing = async () => {
      throw new Error('ssh down')
    }
    const second = await place.withFarmPeakRssLease(
      { ...spec, measurePeakRss: failing },
      async () => {
        assert.equal(readLeases(leaseOpts.path)[0].ramGb, 3, 'seen app: its empirical peak')
        return 'ran'
      },
    )
    assert.equal(second.value, 'ran', 'a failed peak read never masks the job result')
    assert.deepEqual(readLeases(leaseOpts.path), [])
    writeFileSync(join(dir, 'warm-farm-peak-rss.json'), '{not json')
    await assert.rejects(place.holdFarmNodeSlot(spec), 'a malformed ledger fails closed')
  })
})

describe('SANDBOX-RULE: unverified runtimes are refused fail-closed', () => {
  const extra = [
    { name: 'box-rootful', host: 'box-rootful', sandboxRuntime: 'docker_rootful' },
    { name: 'box-bare', host: 'box-bare' },
  ]

  test('a pinned rootful / unverified node is refused at once (no polling, no lease)', async t => {
    const { env, topology, leaseOpts } = fixture(t, extra)
    const probe = async () => ({ nodes: [probed('box-rootful'), probed('box-bare')] })
    for (const [node, runtime] of [
      ['box-rootful', 'docker_rootful'],
      ['box-bare', 'none'],
    ]) {
      const t0 = Date.now()
      const hold = await place.holdFarmNodeSlot({
        topology,
        node,
        env,
        power: null,
        leaseOpts,
        probe,
        waitMs: 60_000,
        pollMs: 10,
      })
      checkPerfBudget({
        file: import.meta.filename,
        name: 'a-pinned-rootful-unverified-node-is',
        ms: Date.now() - t0,
        budgetMs: 1_000,
      })
      assert.equal(hold.held, false)
      assert.equal(hold.reason, 'sandbox_runtime_unverified')
      assert.deepEqual(hold.rejected, [
        {
          node,
          reason: 'sandbox_runtime_unverified',
          sandboxRuntime: runtime,
          consumer: 'untrusted_target',
        },
      ])
    }
    assert.deepEqual(readLeases(leaseOpts.path), [], 'a refused node records no lease')
  })

  test('mixed candidates: untrusted work lands only on the verified node; KVM (no container) may use any', t => {
    const { topology, leaseOpts } = fixture(t, extra)
    const registry = registryNodes(extra).map(n => ({ local: false, interactive: false, ...n }))
    const state = { nodes: [probed('box-rootful'), probed('box-bare'), probed('kovo-worker-1')] }
    const nodes = ['box-rootful', 'box-bare', 'kovo-worker-1']
    const r = place.reserveSlot({
      nodes,
      jobKind: 'bench-scan',
      state,
      topology,
      registry,
      leaseOpts,
    })
    assert.equal(r.decision.node, 'kovo-worker-1')
    assert.deepEqual(
      r.decision.rejected
        .filter((x: Mod) => x.reason === 'sandbox_runtime_unverified')
        .map((x: Mod) => x.node),
      ['box-rootful', 'box-bare'],
    )
    const kvm = place.reserveSlot({
      nodes: ['box-bare'],
      jobKind: 'kvm-cert',
      state,
      topology,
      registry,
      leaseOpts,
    })
    assert.equal(kvm.decision.action, 'place', 'sandbox consumer `none` is admitted on any runtime')
  })
})

describe('topology fallback pins no app home (real CLI process)', () => {
  test('absent topology file: registry headless nodes, no hardcoded app homes', t => {
    const { env, dir } = fixture(t)
    const cliEnv = { ...process.env, ...env, KOVO_WARM_FARM_TOPOLOGY: join(dir, 'absent.json') }
    const nodes = spawnSync(process.execPath, [TOPO_CLI, 'nodes'], {
      encoding: 'utf8',
      env: cliEnv,
    })
    assert.equal(nodes.status, 0, nodes.stderr)
    assert.equal(nodes.stdout, `${VERIFIED.join('\n')}\n`)
    const home = spawnSync(process.execPath, [TOPO_CLI, 'home', 'formapp'], {
      encoding: 'utf8',
      env: cliEnv,
    })
    assert.equal(home.status, 1)
    assert.match(home.stderr, /formapp has no home node/)
  })
})
