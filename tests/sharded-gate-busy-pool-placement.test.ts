/**
 * Gate p90: a merge gate's shard count K is the number of eligible headless nodes that can take a shard, not the
 * number whose CPU headroom happens to clear SHARD_GATE_MIN_HEADROOM at placement time
 * (scripts/lib/remote-sharded-gate.mts `placeHeadlessNodes`: headroom picks, then `selectShardFloorNode` floor picks,
 * every lane). Workers near full CPU (cpu_busy 0.7-0.9) used to cap a scoped gate at K=2 (one headroom pick + one
 * late joiner) or freeze K at the 2 nodes that passed; shards run in kovo-gates.slice (CPUWeight 400 over workers),
 * so a busy node still shortens the gate and the tail queue balances it.
 * Hermetic, < 5s: production placement over stub probe rows + a stub ledger transaction (the REAL selectNode /
 * selectShardFloorNode / gateDemandRemotes decide) and real shard child processes.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  defaultShardedGateDeps,
  poolLibs,
  runShardedRemoteGate,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'

const GB = 1024 * 1024
const FILES = Array.from(
  { length: 16 },
  (_, i) => `tests/busy-${String(i).padStart(2, '0')}.test.ts`,
)

/** A fake shard: passes its head with the worker-gate summary lines the aggregator reads. */
const SHARD_JS = `
const [spec, files] = process.argv.slice(1)
console.log('worker-gate shard: ' + spec + ' (static/tsc/unwired run only on shard 1)')
console.log('Fast-test summary (0.1s): ' + files + '/' + files + ' files passed, 0 failed ' +
  '(4/4 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)')
console.log('worker-gate: PASS (1s)')
`

/** A 32-core worker probe row (27.2 usable cores). load1 27 = cpu_busy ~0.85: below the shard headroom floor. */
const worker = (name: string, load1: number, extra: Record<string, unknown> = {}) => ({
  name,
  host: `h-${name}`,
  online: true,
  local: false,
  interactive: false,
  nproc: 32,
  load1,
  memTotalKb: 64 * GB,
  memAvailKb: 40 * GB,
  diskFreeGb: 500,
  ...extra,
})
/** The coordinator desktop, idle. */
const LOCAL = { ...worker('local', 0.2), local: true, interactive: true }
type Row = ReturnType<typeof worker>
const BUSY = ['kw1', 'kw2', 'kw3', 'kw4'].map(n => worker(n, 27))

/** Production placement deps over stub rows; the stub ledger feeds `inflight` (gate counts) to every select. */
async function placement(rows: readonly Row[], inflight: Record<string, { gates: number }> = {}) {
  const real = await poolLibs()
  const released: string[] = []
  let n = 0
  const prod = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: [...rows] }),
    transactPlacement: ({ select }) => {
      const decision = select({ lastPlacedAt: {}, leases: [], inflightByNode: inflight }) as {
        action: string
      }
      return { decision, lease: decision.action === 'place' ? { id: `L${++n}` } : null }
    },
    releasePlacementLease: (id: string) => {
      released.push(id)
      return true
    },
    startLeaseHeartbeat: () => () => {},
  }))
  return { prod, released }
}

/** A graph-lane gate of `files` over production placement; shards are real fake-shard processes. */
async function runGate(t: TestContext, rows: readonly Row[], files: readonly string[] = FILES) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-busy-pool-shard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const p = await placement(rows)
  const logs: string[] = []
  const caps: number[][] = []
  let firstCalls = 0
  const deps: ShardedGateDeps = {
    ...p.prod,
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'test',
      files,
      total: FILES.length,
    }),
    planShards: async (_req, capacities, selection) => {
      caps.push([...capacities])
      const k = capacities.length
      const lists = Object.fromEntries(
        capacities.map((_, i) => [`${i + 1}/${k}`, selection.files.filter((_, j) => j % k === i)]),
      )
      const n = selection.files.length
      return {
        kind: 'planned',
        lane: 'graph',
        reason: 'test',
        files: n,
        total: FILES.length,
        lists,
        batches: [],
      }
    },
    shardArgv: (_req, shard) => [
      process.execPath,
      '-e',
      SHARD_JS,
      shard.spec,
      String(shard.files.length),
    ],
    sleep: async () => {},
    log: m => void logs.push(m),
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'busy-pool',
    logPath: join(dir, 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath: join(dir, 'gate-test-timings.json'),
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () => {
      firstCalls++
      return assert.fail(
        'eligible busy remotes were leased at start: never the single-node placement',
      )
    },
  }
  const r = await runShardedRemoteGate(req, deps)
  await new Promise(res => setImmediate(res))
  const log = readFileSync(req.logPath, { encoding: 'utf8', flag: 'a+' })
  return { r, log, logs: logs.join('\n'), caps, firstCalls, ...p }
}

test('busy workers (cpu_busy ~0.85, none passes shard headroom) + an idle local: scoped gate shards K=4', async t => {
  const g = await runGate(t, [...BUSY, LOCAL])
  assert.deepEqual([g.r?.ok, g.r?.rc, g.r?.unavailable], [true, 0, false], g.log)
  assert.deepEqual(g.r?.host.replace('sharded:', '').split('+').sort(), [
    'kw1',
    'kw2',
    'kw3',
    'kw4',
  ])
  assert.equal(g.firstCalls, 0)
  assert.deepEqual(
    g.caps.map(c => c.length),
    [4],
    'K = every eligible busy worker (>= 3), no late join',
  )
  assert.doesNotMatch(g.logs, /late-joins/)
  assert.match(g.log, /^GATE_TIMING .* K=4 weights=/m)
  assert.deepEqual(g.released.sort(), ['L1', 'L2', 'L3', 'L4'])
})

test('2 workers pass shard headroom, 2 are busy: K=4 (headroom picks first, then floor picks), not K=2', async () => {
  const rows = [worker('kw1', 27), worker('kw2', 4), worker('kw3', 27), worker('kw4', 8), LOCAL]
  const placed = await (await placement(rows)).prod.placeNodes('graph', FILES.length, [])
  assert.ok(!('solo' in placed))
  assert.deepEqual(
    placed.nodes.map(n => n.name),
    ['kw2', 'kw4', 'kw1', 'kw3'],
  )
  assert.equal(placed.demand, false)
  const [free, roomy] = placed.nodes.map(n => n.capacity)
  assert.ok(
    free >= roomy && roomy > placed.nodes[2].capacity,
    'floor picks weigh below headroom picks',
  )
})

test('the floor respects billed RAM, not a gate count; K never exceeds the selected files', async t => {
  const rows = [...BUSY.slice(0, 3), worker('kw4', 27, { memAvailKb: GB }), LOCAL]
  const capped = await (
    await placement(rows, { kw2: { gates: 2 } })
  ).prod.placeNodes('graph', 16, [])
  assert.deepEqual(
    capped.nodes.map(n => n.name),
    ['kw1', 'kw2', 'kw3'],
    'kw2 at 2 live gates still takes a shard (no count cap), kw4 short of the billed RAM',
  )
  // 3 selected files over 4 eligible workers: K=3, never the files < shards single-node fallback.
  const g = await runGate(t, [...BUSY, LOCAL], FILES.slice(0, 3))
  assert.deepEqual([g.r?.ok, g.caps.map(c => c.length)], [true, [3]], g.log)
  assert.doesNotMatch(g.logs, /sharded gate skipped/)
})
