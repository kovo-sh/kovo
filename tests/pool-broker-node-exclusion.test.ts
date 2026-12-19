/**
 * A compute-pool entry with `brokerNode: true` (a home broker holding `git push` / `gh` / pool ssh custody as the same
 * OS user every process there shares) never takes a dispatched job: pool-registry drops / parks it as `broker_node`,
 * every placement path (scheduler, run-batch, codex, AgY, remote Opus review) skips it even when it is the best
 * candidate, and a remote run aimed straight at it fails closed with BROKER_NODE_FORBIDDEN before any ssh.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  AGY_NODES_FILE,
  openAgyNodeStore,
  placeAgyJob,
  refreshAgyNodes,
} from '../scripts/lib/agy-node-registry.mts'
import { resolveRemoteTarget } from '../scripts/lib/kovo-paths.mts'
import { planReviewRoutes } from '../scripts/lib/opus-diff-review-remote.mts'
import {
  BROKER_NODE_FORBIDDEN,
  BROKER_NODE_REASON,
  PoolConfigError,
  loadPoolConfig,
  partitionByLifecycle,
  type PoolNodeConfig,
} from '../scripts/lib/pool-registry.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, 'scripts', rel)).href)
const { codexBatchPoolNodes, placeCodexJob } = await load('lib/dispatch-codex.mjs')
const { createPoolPlanner } = await load('run-batch.mjs')
const { selectNode } = await load('pool-scheduler.mjs')
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-broker-node-'))
  roots.push(d)
  return d
}

/** The broker is the most attractive node on every axis: online, idle, attested, the most headroom. */
const REGISTRY = [
  { name: 'local', codexAttested: false },
  {
    name: 'home-broker',
    host: 'home-alias',
    brokerNode: true,
    codexAttested: true,
    state: 'online',
  },
  { name: 'kovo-worker-1', codexAttested: true, brokerNode: false },
  { name: 'kovo-worker-2' },
]
const poolEnv = (nodes: unknown = REGISTRY) => ({ KOVO_COMPUTE_POOL: JSON.stringify(nodes) })
const all = (nodes: unknown = REGISTRY) =>
  loadPoolConfig({ env: poolEnv(nodes), includeBrokerNodes: true, warn: () => {} })
const GB = 1024 * 1024
const probed = (n: PoolNodeConfig, load1: number) => ({
  ...n,
  online: true,
  load1,
  load5: load1,
  nproc: n.brokerNode ? 128 : 8,
  memTotalKb: (n.brokerNode ? 512 : 32) * GB,
  memAvailKb: (n.brokerNode ? 510 : 20) * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
})

describe('pool-registry: brokerNode schema + dispatchable filtering', () => {
  it('drops brokerNode entries by default, keeps false / omitted, and inventory opts in without warnings', () => {
    const warnings: string[] = []
    const nodes = loadPoolConfig({ env: poolEnv(), warn: w => warnings.push(w) })
    assert.deepEqual(
      nodes.map(n => n.name),
      ['local', 'kovo-worker-1', 'kovo-worker-2'],
    )
    assert.equal(nodes[1]?.brokerNode, false)
    assert.equal('brokerNode' in (nodes[2] ?? {}), false)
    const inventory = loadPoolConfig({
      env: poolEnv(),
      includeBrokerNodes: true,
      warn: w => warnings.push(w),
    })
    assert.equal(inventory.find(n => n.name === 'home-broker')?.brokerNode, true)
    assert.deepEqual(warnings, [])
  })

  it('rejects a non-boolean brokerNode, a broker `local`, and an all-broker registry (fail closed)', () => {
    const rejects = (nodes: unknown, re: RegExp) =>
      assert.throws(
        () => loadPoolConfig({ env: poolEnv(nodes) }),
        e => e instanceof PoolConfigError && re.test(e.message),
      )
    rejects([{ name: 'kovo-worker-1', brokerNode: 'yes' }], /brokerNode must be a boolean/)
    rejects([{ name: 'local', brokerNode: true }], /brokerNode is not allowed on `local`/)
    rejects([{ name: 'home-broker', brokerNode: true }], /every compute pool node is a brokerNode/)
  })

  it('partitionByLifecycle parks an online broker as broker_node', () => {
    const { placeable, parked } = partitionByLifecycle(all())
    assert.deepEqual(
      placeable.map(n => n.name),
      ['local', 'kovo-worker-1', 'kovo-worker-2'],
    )
    assert.deepEqual(parked, [{ node: 'home-broker', reason: BROKER_NODE_REASON }])
  })
})

describe('placement paths skip a brokerNode even as the best candidate', () => {
  it('pool-scheduler selectNode never places on it; broker-only remotes do not place', () => {
    const state = all().map(n => probed(n, n.brokerNode ? 0 : 6))
    const d = selectNode(state, 'coding-worker')
    assert.notEqual(d.node, 'home-broker')
    assert.ok(
      d.rejected.some(
        (r: { node: string; reason: string }) =>
          r.node === 'home-broker' && r.reason === BROKER_NODE_REASON,
      ),
    )
    const only = selectNode(
      all()
        .filter(n => n.brokerNode)
        .map(n => probed(n, 0)),
      'merge-gate',
    )
    assert.notEqual(only.action, 'place')
  })

  it('run-batch planner (kovo-dispatch executor) drops an injected broker; all-broker remotes leave nothing', () => {
    const job = { name: 'j', remoteCmd: 'true' }
    const planner = createPoolPlanner({}, 'auto', {
      poolNodes: all(),
      probePool: async () => ({ nodes: [] }),
    })
    const view = planner
      .view({ nodes: all().map(n => probed(n, 0)) }, job)
      .map((n: { name: string }) => n.name)
    assert.deepEqual(view, ['local', 'kovo-worker-1', 'kovo-worker-2'])
    const brokersOnly = all().filter(n => n.local || n.brokerNode)
    const remote = createPoolPlanner({}, 'remote', {
      poolNodes: brokersOnly,
      probePool: async () => ({ nodes: [] }),
    })
    assert.deepEqual(remote.view({ nodes: brokersOnly.map(n => probed(n, 0)) }, job), [])
  })

  it('codex placement never routes to an attested broker; broker-only attestation fails closed', () => {
    const env = poolEnv()
    const at = placeCodexJob('sol', { pool: 'auto', registry: () => all(), env })
    assert.deepEqual(at, { kind: 'remote', nodes: ['kovo-worker-1'], reason: at?.reason })
    const brokerOnly = all().filter(n => n.name !== 'kovo-worker-1')
    const refused = placeCodexJob('sol', { pool: 'auto', registry: () => brokerOnly, env })
    assert.equal(refused?.kind, 'refused')
    const job = { placement: { codex: { ...at, nodes: ['home-broker'] } } }
    assert.equal(
      codexBatchPoolNodes([job], undefined, () => all()),
      null,
    )
  })

  it('AgY: a stale snapshot / session pin on a broker never places there; refresh never probes it', async () => {
    const state = tmp()
    const env = { ...poolEnv(), KOVO_STATE_DIR: state }
    const rec = (node: string, pct: number) => ({
      node,
      online: true,
      agyVersion: '1.0.0',
      signedIn: true,
      account: `acct-${node}`,
      geminiRemainingPct: pct,
      updatedAt: new Date().toISOString(),
    })
    writeFileSync(
      join(state, AGY_NODES_FILE),
      JSON.stringify({ nodes: [rec('home-broker', 100), rec('kovo-worker-1', 10)] }),
    )
    const store = openAgyNodeStore({ env })
    assert.deepEqual(
      store.nodes().map(r => r.node),
      ['kovo-worker-1'],
    )
    const p = placeAgyJob({
      key: 's1',
      pool: 'auto',
      localPin: null,
      store,
      moveSession: false,
      ErrorClass: Error,
    })
    assert.equal(p.kind, 'remote')
    assert.deepEqual(p.kind === 'remote' ? p.candidates.map(c => c.node) : [], ['kovo-worker-1'])
    store.writePin(
      { key: 's2', node: 'home-broker', account: 'acct-home-broker', pinnedAt: 'x' },
      { replace: false },
    )
    assert.throws(
      () =>
        placeAgyJob({
          key: 's2',
          pool: 'auto',
          localPin: null,
          store,
          moveSession: false,
          ErrorClass: Error,
        }),
      /AGY_PINNED_NODE_UNAVAILABLE.*not-in-compute-pool/,
    )
    const hosts: string[] = []
    const execCmd = async (_bin: string, args: readonly string[]) => {
      hosts.push(args[args.indexOf('--') + 1] ?? '')
      return { code: 1, stdout: '', stderr: '' }
    }
    const remotes = all().filter(n => !n.local)
    const records = await refreshAgyNodes({ env, execCmd, nodes: remotes })
    assert.deepEqual(hosts.sort(), ['kovo-worker-1', 'kovo-worker-2'])
    assert.equal(
      records.some(r => r.node === 'home-broker'),
      false,
    )
  })

  it('remote Opus diff review never probes or routes to a broker (all-broker = local only)', async () => {
    const probedNames: string[][] = []
    const opts = {
      env: { KOVO_CYBER_ENV_FILE: join(tmpdir(), `kovo-no-cyber-env-${process.pid}`) },
      claudeArgs: ['-p'],
      killSwitchEnv: {},
      reviewed: { repoDir: REPO_ROOT, base: 'a'.repeat(40), sha: 'b'.repeat(40) },
    }
    const deps = (nodes: PoolNodeConfig[]) => ({
      loadPool: () => nodes,
      probe: async ({ nodes: ns }: { nodes: readonly PoolNodeConfig[] }) => {
        probedNames.push(ns.map(n => n.name))
        return { probedAt: 0, nodes: ns.map(n => probed(n, 0)) }
      },
      authWarning: () => null,
    })
    const plan = await planReviewRoutes(opts, deps(all()))
    assert.deepEqual(probedNames, [['kovo-worker-1', 'kovo-worker-2']])
    assert.equal(
      plan.routes.some(r => r.id === 'remote:home-broker'),
      false,
    )
    assert.ok(plan.notes.includes(`remote:home-broker skipped (${BROKER_NODE_REASON})`))
    const brokerOnly = await planReviewRoutes(
      opts,
      deps(all().filter(n => n.local || n.brokerNode)),
    )
    assert.deepEqual(
      brokerOnly.routes.map(r => r.id),
      ['local'],
    )
  })
})

describe('remote runs aimed at a broker fail closed (BROKER_NODE_FORBIDDEN)', () => {
  it('resolveRemoteTarget refuses the broker by name, ssh alias, or placed node name', () => {
    const loadPool = () => all()
    const resolveFor = (host: string, nodeName: string | null) =>
      resolveRemoteTarget({ host, nodeName, remoteRepoDir: null, env: {}, loadPool })
    for (const [host, nodeName] of [
      ['home-broker', null],
      ['home-alias', null],
      ['kovo-worker-1', 'home-broker'],
      ['home-alias', 'kovo-worker-1'],
    ] as const) {
      assert.throws(
        () => resolveFor(host, nodeName),
        e =>
          e instanceof PoolConfigError &&
          e.message.startsWith(`${BROKER_NODE_FORBIDDEN}: node "home-broker"`),
      )
    }
    assert.equal(resolveFor('kovo-worker-1', 'kovo-worker-1').nodeName, 'kovo-worker-1')
  })

  it('real process: pool-scheduler remote-gate --host <broker alias> exits 75 before any ssh', async t => {
    const dir = tmp()
    const marker = join(dir, 'ssh-called')
    const shim = join(dir, 'ssh')
    writeFileSync(shim, `#!/bin/sh\ntouch '${marker}'\nexit 0\n`)
    chmodSync(shim, 0o755)
    const { status: code, stderr } = await spawnAsync(
      t,
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'), 'remote-gate', '--host', 'home-alias'],
      {
        cwd: dir,
        env: {
          ...process.env,
          ...poolEnv(),
          KOVO_STATE_DIR: dir,
          KOVO_SSH_BIN: shim,
          KOVO_SCP_BIN: shim,
          KOVO_POOL_LEASES_OFF: '1',
        },
        timeout: 20_000,
      },
    )
    assert.equal(code, 75, stderr)
    assert.match(stderr, new RegExp(`${BROKER_NODE_FORBIDDEN}: node "home-broker" is a brokerNode`))
    assert.equal(existsSync(marker), false)
  })
})
