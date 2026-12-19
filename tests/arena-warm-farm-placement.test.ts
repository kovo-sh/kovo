/**
 * arena-race warm-farm placement (pmr-42dc475d1eb4): with a topology that pins no app home, a `default`-engine bench
 * cell is planned `any_node` and, at run time, runs on the verified rootless node a peak-RSS anyNode lease admits
 * (never `null` = a silent local run); no admitted node fails the cell closed; `--local` stays here, unleased.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'
import { buildArenaPlan, parseArenaArgs } from '../scripts/arena-race.ts'
import { withArenaPlacement } from '../scripts/lib/arena-placement.ts'
import { seedPassingRuntimeSmoke } from './helpers/runtime-smoke-seed.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-placement-'))
after(() => rmSync(dir, { recursive: true, force: true }))

type Topology = { source: 'file' | 'fallback' }
const topoLib = (await import(
  pathToFileURL(join(import.meta.dirname, '../scripts/lib/warm-farm-topology.mjs')).href
)) as {
  loadWarmFarmTopology(o?: { env: NodeJS.ProcessEnv }): Topology
  homeNodeFor(topology: unknown, target: string): string | null
}

const topoPath = join(dir, 'topology.json')
writeFileSync(
  topoPath,
  JSON.stringify({
    schema: 'warm-farm-topology/v1',
    nodes: { 'kovo-worker-1': { apps: ['pinned-app'], role: 'headless' } },
  }),
)
const env: NodeJS.ProcessEnv = {
  ...process.env,
  KOVO_WARM_FARM_TOPOLOGY: topoPath,
  KOVO_STATE_DIR: dir,
  KOVO_POOL_EVENTS_OFF: '1',
  KOVO_POOL_NODE: '',
  KOVO_COMPUTE_POOL: JSON.stringify([
    { name: 'box-rootful', host: 'box-rootful', sandboxRuntime: 'docker_rootful' },
    { name: 'kovo-worker-4', host: 'w3.lan', sandboxRuntime: 'podman_rootless_delegated' },
  ]),
}
seedPassingRuntimeSmoke(env, ['kovo-worker-4'])
const topology = topoLib.loadWarmFarmTopology({ env })
const probeNode = (name: string, host: string) => ({
  name,
  host,
  online: true,
  load1: 0,
  nproc: 32,
  memTotalKb: 256 * 1024 * 1024,
  memAvailKb: 240 * 1024 * 1024,
  hasDocker: true,
  diskAvailGb: 500,
  activeContainers: 0,
})
const lease = (nodes: ReturnType<typeof probeNode>[], measured: string[]) => ({
  power: null,
  leaseOpts: { path: join(dir, 'pool-leases.json'), env },
  probe: async () => ({ nodes }),
  measurePeakRss: async (n: string, app: string) => (measured.push(`${n}:${app}`), 1024 ** 3),
})
const plan = (argv: string[]) =>
  buildArenaPlan(parseArenaArgs(['--engines', 'default', ...argv]), topoLib, topology)

describe('arena-race warm-farm placement', () => {
  it('an unpinned app resolves the anyNode-leased node (not null) and holds its peak-RSS lease', async () => {
    const [step] = plan(['--apps', 'graphapp-twin'])
    assert.deepEqual(step!.placement, { kind: 'any_node' })
    const measured: string[] = []
    const nodes = [probeNode('box-rootful', 'box-rootful'), probeNode('kovo-worker-4', 'w3.lan')]
    const ctx = { target: step!.target, topology, env, waitMs: 0, lease: lease(nodes, measured) }
    const ran = await withArenaPlacement(step!.placement, ctx, async node => node)
    assert.equal(ran, 'w3.lan', 'the bench ssh-es to the verified node, never the rootful one')
    assert.deepEqual(measured, ['kovo-worker-4:graphapp'])
    const leases = JSON.parse(readFileSync(join(dir, 'pool-leases.json'), 'utf8')).leases
    assert.deepEqual(leases, [], 'the lease is released after the cell')
  })

  it('no admitted node fails the cell closed instead of running it on this host', async () => {
    const [step] = plan(['--apps', 'graphapp'])
    let ran = false
    const ctx = { target: 'graphapp', topology, env, waitMs: 0, lease: lease([], []) }
    await assert.rejects(
      withArenaPlacement(step!.placement, ctx, async () => (ran = true)),
      /warm_farm_slot_unavailable/,
    )
    assert.equal(ran, false)
  })

  it('a pinned home keeps its node; --local and in-process cells stay here unleased', async () => {
    assert.deepEqual(plan(['--apps', 'pinned-app'])[0]!.placement, {
      kind: 'home',
      node: 'kovo-worker-1',
    })
    const [local] = plan(['--apps', 'graphapp', '--local'])
    assert.deepEqual(local!.placement, { kind: 'local' })
    const ctx = { target: 'graphapp', topology, env, waitMs: 0, lease: {} }
    assert.equal(await withArenaPlacement(local!.placement, ctx, async node => node), null)
  })
})
