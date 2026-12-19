/**
 * Deferred sharded-gate placement (scripts/lib/remote-sharded-gate.mts `runShardedRemoteGate`): a plan the pool
 * refused for capacity places shard 1 first (`req.placeFirst`) on node A, then the start placement runs with A held,
 * so the REAL production placement (`defaultShardedGateDeps().placeNodes` over stub probe rows + ledger) never leases
 * A a second time as another shard of the same gate. Hermetic, < 1s: no shard process spawns (the plan falls back
 * right after placement), and every lease taken is released.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  defaultShardedGateDeps,
  poolLibs,
  runShardedRemoteGate,
  type ShardNode,
  type ShardedGateDeps,
} from '../scripts/lib/remote-sharded-gate.mts'

type Libs = Awaited<ReturnType<NonNullable<Parameters<typeof defaultShardedGateDeps>[0]>>>

/** Probe rows the REAL pool-headroom `selectNode` scores: idle 32-core nodes, RAM never the bottleneck. */
const probeNode = (name: string) => ({
  name,
  host: `h-${name}`,
  online: true,
  local: false,
  interactive: false,
  nproc: 32,
  load1: 0,
  memTotalKb: 64 * 1024 * 1024,
  memAvailKb: 64 * 1024 * 1024,
  diskFreeGb: 500,
})

/** Production placement libs over stub probe rows and a stub ledger that records every lease it grants. */
async function stubLibs(names: readonly string[], leased: string[], released: string[]) {
  const real = await poolLibs()
  let n = 0
  const libs: Libs = {
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: names.map(probeNode) }),
    transactPlacement: ({ select }) => {
      const decision = select({ lastPlacedAt: {}, leases: [], inflightByNode: {} }) as {
        action: string
        node?: string
      }
      if (decision.action === 'place') leased.push(decision.node ?? '?')
      return { decision, lease: decision.action === 'place' ? { id: `L${++n}` } : null }
    },
    releasePlacementLease: (id: string) => {
      released.push(id)
      return true
    },
    startLeaseHeartbeat: () => () => {},
  }
  return libs
}

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sharded-deferred-held-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

for (const lane of ['graph', 'full'] as const)
  test(`deferred plan (${lane}): shard 1 placed first on node A is held, placement never leases A again`, async t => {
    const dir = tempDir(t)
    const leased: string[] = []
    const released: string[] = []
    const prod = defaultShardedGateDeps(async () =>
      stubLibs(['kovo-worker-a', 'kovo-worker-b', 'kovo-worker-c'], leased, released),
    )
    const first: ShardNode = {
      name: 'kovo-worker-a',
      host: 'h-kovo-worker-a',
      leaseId: 'F1',
      capacity: 8,
    }
    const files = Array.from({ length: 8 }, (_, i) => `tests/d${i}.test.ts`)
    const asked: { max: number; held: string[] }[] = []
    const placements: string[][] = []
    const deps: ShardedGateDeps = {
      ...prod,
      placeNodes: async (l, max, held) => {
        asked.push({ max, held: held.map(h => h.name) })
        const p = await prod.placeNodes(l, max, held)
        placements.push(p.nodes.map(n => n.name))
        return p
      },
      release: n => void released.push(n.leaseId),
      heartbeat: () => () => {},
      selectFiles: async () => ({
        kind: 'deferred',
        reason: 'plan node refused for capacity',
        planOn: async () => ({
          kind: 'selected',
          lane,
          reason: 'test',
          files,
          total: files.length,
        }),
        planned: () => null,
      }),
      planShards: async () => ({ kind: 'fallback', reason: 'placement-only test' }),
      log: () => {},
    }
    const r = await runShardedRemoteGate(
      {
        repo: dir,
        baseSha: 'a'.repeat(40),
        tipSha: 'b'.repeat(40),
        baseRef: 'main',
        label: 'deferred-held',
        logPath: join(dir, 'gate.log'),
        gateCmd: 'bash scripts/worker-gate.sh',
        timingsPath: join(dir, 'gate-test-timings.json'),
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
        placeFirst: async () => ({ kind: 'remote', node: first }),
      },
      deps,
    )
    assert.equal(r, null, 'the plan fell back after placement (single-node gate)')
    assert.deepEqual(asked, [{ max: files.length - 1, held: ['kovo-worker-a'] }])
    assert.equal(placements.length, 1)
    assert.ok(
      !placements[0].includes('kovo-worker-a'),
      `shard 1's node leased twice: ${JSON.stringify(placements)}`,
    )
    assert.ok(!leased.includes('kovo-worker-a'), `ledger leased A again: ${JSON.stringify(leased)}`)
    assert.deepEqual([...placements[0]].sort(), ['kovo-worker-b', 'kovo-worker-c'])
    await new Promise(resolve => setImmediate(resolve))
    assert.deepEqual([...released].sort(), ['F1', 'L1', 'L2'])
  })

test('deferred full lane whose only eligible remote is shard 1: still solo (single-node gate), nothing leased', async () => {
  const leased: string[] = []
  const released: string[] = []
  const prod = defaultShardedGateDeps(async () => stubLibs(['kovo-worker-a'], leased, released))
  const placed = await prod.placeNodes('full', 8, [
    { name: 'kovo-worker-a', host: 'h-kovo-worker-a', leaseId: 'F1', capacity: 8 },
  ])
  assert.ok('solo' in placed, JSON.stringify(placed))
  assert.deepEqual(leased, [])
})
