/**
 * Merge gates of every lane shard across every eligible remote (scripts/lib/remote-sharded-gate.mts placement over
 * pool-headroom `selectShardFloorNode`), and a speculative batch's wait for the batches ahead of it is its own
 * LANDING_TIMING `pipeline_wait` phase (lib/merge-train-speculative.mts -> merge-batch.mjs -> merge-batch-landing-timing).
 * Hermetic, < 5s: production placement over stub probe rows + a stub ledger transaction (the REAL selectNode /
 * selectShardFloorNode / gateDemandRemotes decide), real shard child processes, and a real temp-repo merge train.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  defaultShardedGateDeps,
  poolLibs,
  runShardedRemoteGate,
  type ShardLane,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const GB = 1024 * 1024
const FILES = Array.from(
  { length: 12 },
  (_, i) => `tests/full-${String(i).padStart(2, '0')}.test.ts`,
)

/** A fake shard: passes its head (`files` = head size) with the worker-gate summary lines the aggregator reads. */
const SHARD_JS = `
const [spec, files] = process.argv.slice(1)
console.log('worker-gate shard: ' + spec + ' (static/tsc/unwired run only on shard 1)')
console.log('Fast-test summary (0.1s): ' + files + '/' + files + ' files passed, 0 failed ' +
  '(4/4 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)')
console.log('worker-gate: PASS (1s)')
`

/** Probe rows the REAL selectNode scores: 32 cores (27.2 usable), RAM never the bottleneck; load 31 = saturated. */
const probeNode = (name: string, load1: number, extra: Record<string, unknown> = {}) => ({
  name,
  host: `h-${name}`,
  online: true,
  local: false,
  interactive: false,
  nproc: 32,
  load1,
  memTotalKb: 64 * GB,
  memAvailKb: 64 * GB,
  diskFreeGb: 500,
  ...extra,
})
type Row = ReturnType<typeof probeNode>

/** Production placement deps over stub rows; the stub ledger feeds `inflight` (gate counts) to every select. */
async function placement(rows: Row[], inflight: Record<string, { gates: number }> = {}) {
  const real = await poolLibs()
  const released: string[] = []
  let transactions = 0
  let n = 0
  const prod = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: rows }),
    transactPlacement: ({ select }) => {
      transactions++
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
  return { prod, released, transactions: () => transactions }
}

/** runShardedRemoteGate for `lane` over production placement; shards are real fake-shard processes. */
async function runGate(t: TestContext, rows: Row[], lane: ShardLane) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-full-scope-shard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const p = await placement(rows)
  const logs: string[] = []
  const caps: number[][] = []
  const deps: ShardedGateDeps = {
    ...p.prod,
    selectFiles: async () => ({
      kind: 'selected',
      lane,
      reason: 'test',
      files: FILES,
      total: FILES.length,
    }),
    planShards: async (_req, capacities) => {
      caps.push([...capacities])
      const k = capacities.length
      const lists = Object.fromEntries(
        capacities.map((_, i) => [`${i + 1}/${k}`, FILES.filter((_, j) => j % k === i)]),
      )
      return {
        kind: 'planned',
        lane,
        reason: 'test',
        files: FILES.length,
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
    label: 'full-scope',
    logPath: join(dir, 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath: join(dir, 'gate-test-timings.json'),
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () => assert.fail('an eligible remote was leased at start: never placeFirst'),
  }
  const r = await runShardedRemoteGate(req, deps)
  await new Promise(res => setImmediate(res))
  const log = readFileSync(req.logPath, { encoding: 'utf8', flag: 'a+' })
  return { r, log, logs, caps, ...p }
}

/** Outside the online headless pool: never a shard, never a late-join slot. */
const UNREACHABLE = [
  probeNode('desk', 0, { interactive: true }),
  probeNode('gone', 0, { online: false }),
]
/** Not admitted now: a disk-refused pool node is never placed, but stays a late-join slot (it may free up). */
const DISK_LOW = probeNode('disk-low', 0, { diskAvailGb: 1 })
const EXCLUDED = [...UNREACHABLE, DISK_LOW]

test('full scope + 3 eligible remotes (2 below shard headroom) shards across all 3', async t => {
  const rows = [probeNode('n1', 0), probeNode('n2', 31), probeNode('n3', 31), ...UNREACHABLE]
  const g = await runGate(t, rows, 'full')
  assert.deepEqual([g.r?.ok, g.r?.rc, g.r?.unavailable], [true, 0, false], g.log)
  assert.deepEqual(g.r?.host.replace('sharded:', '').split('+').sort(), ['n1', 'n2', 'n3'])
  assert.equal(g.caps.length, 1)
  assert.equal(g.caps[0].length, 3, 'K = every eligible remote; no late join')
  assert.ok(
    g.caps[0].every(c => c > 0),
    JSON.stringify(g.caps),
  )
  // Floor picks are weighted at the shard headroom floor (the balancer still gives them a head).
  assert.match(g.logs.join('\n'), /FAST_LANE=full .* K=3 weights=n1:1\.00,n2:0\.05,n3:0\.05 /)
  assert.doesNotMatch(g.logs.join('\n'), /late-joins/)
  assert.deepEqual(g.released.sort(), ['L1', 'L2', 'L3'])

  // Live gate leases are no admission cap (pool-admission-order): a remote already running 2 gates still shards.
  const busy = await placement(rows, { n2: { gates: 2 } })
  const placed = await busy.prod.placeNodes('full', FILES.length, [])
  assert.deepEqual(placed.nodes.map(n => n.name).sort(), ['n1', 'n2', 'n3'])

  // A disk-refused pool node is no shard now but a late-join slot (sharded-gate-demand.test.ts: it attaches later).
  const low = await (await placement([...rows, DISK_LOW])).prod.placeNodes('full', FILES.length, [])
  assert.deepEqual(
    [low.nodes.map(n => n.name).sort(), low.unplaced],
    [['n1', 'n2', 'n3'], ['disk-low']],
  )
})

test('full scope + 1 eligible remote stays solo: nothing leased, GATE_PLACEMENT reason=solo_only_one_eligible', async t => {
  const g = await runGate(t, [probeNode('n1', 0), ...EXCLUDED], 'full')
  assert.equal(g.r, null, 'the single-node gate runs it')
  assert.equal(g.transactions(), 0, 'no shard lease taken')
  assert.deepEqual(g.released, [])
  assert.match(
    g.log.split('\n')[0],
    /^GATE_PLACEMENT node=n1 host=h-n1 reason=solo_only_one_eligible scores=none$/,
  )
  assert.match(g.logs.join('\n'), /GATE_PLACEMENT node=n1 .*reason=solo_only_one_eligible/)
})

test('scoped lanes take the same floor picks as full (one rule), and never go solo', async () => {
  const rows = [probeNode('n1', 0), probeNode('n2', 31), probeNode('n3', 31), ...EXCLUDED]
  for (const lane of ['graph', 'scripts-only'] as const) {
    const p = await placement(rows)
    const placed = await p.prod.placeNodes(lane, FILES.length, [])
    assert.ok(!('solo' in placed))
    assert.deepEqual(
      [placed.nodes.map(n => n.name), placed.demand],
      [['n1', 'n2', 'n3'], false],
      lane,
    )
    const one = await (
      await placement([probeNode('n1', 0), ...EXCLUDED])
    ).prod.placeNodes(lane, FILES.length, [])
    assert.ok(!('solo' in one), `${lane}: one eligible remote is still shard 1 of a late join`)
    assert.deepEqual(
      one.nodes.map(n => n.name),
      ['n1'],
    )
  }
})

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pipeline-wait-test',
  GIT_AUTHOR_EMAIL: 'pipeline@test.local',
  GIT_COMMITTER_NAME: 'pipeline-wait-test',
  GIT_COMMITTER_EMAIL: 'pipeline@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const LINE_RE =
  /^LANDING_TIMING group=\d+ sha=\S+ total=(\S+) phases=(\S+) detail=\S+ branches=(\S+)$/gm
const kv = (field: string) =>
  Object.fromEntries(field.split(',').map(p => [p.split(':')[0], Number(p.split(':')[1])]))

test('speculative batch 2: its gate PASS -> batch 1 settled is pipeline_wait, and other stays small', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-pipeline-wait-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pipeline-wait-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const b of ['agents/head', 'agents/late']) {
    git('checkout', '-q', '-b', b, 'main')
    mkdirSync(join(repo, 'docs'), { recursive: true })
    writeFileSync(join(repo, 'docs', `${b.replace('/', '-')}.txt`), b)
    git('add', '-A')
    git('commit', '-q', '-m', b)
  }
  git('checkout', '-q', 'main')
  const file = join(stateDir, 'merge-train-queue.json')
  const enqueue = (b: string) => q.enqueueBranch({ branch: b, sha: git('rev-parse', b) }, { file })
  enqueue('agents/head')

  const HOLD_MS = 1500 // the head gate outlasts the speculative PASS by this much
  let specPassed: () => void = () => {}
  const passed = new Promise<void>(res => (specPassed = res))
  let calls = 0
  const gate = async () => {
    calls += 1
    if (calls === 1) {
      enqueue('agents/late') // claimed as speculative batch 2 while the head gate runs
      await passed
      await new Promise(res => setTimeout(res, HOLD_MS))
    } else specPassed()
    return { ok: true, host: 'mock' }
  }
  const chunks: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((c: string | Uint8Array) => (
    chunks.push(String(c)),
    true
  )) as typeof write
  let s: { merged: string[] }
  try {
    s = await mb.runQueuedBatch(
      { base: 'main', repo, remoteGate: 'off', stateDir, opusReview: false },
      {
        gate,
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        skipSync: true,
        speculative: { pollMs: 2, log: () => {} },
      },
      { file },
    )
  } finally {
    process.stderr.write = write
  }
  assert.deepEqual(s.merged, ['agents/head', 'agents/late'], chunks.join(''))
  assert.equal(calls, 2, 'batch 2 reused its speculative verdict')
  const lines = [...chunks.join('').matchAll(LINE_RE)]
  const late = lines.find(m => m[3] === 'agents/late')
  assert.ok(late, chunks.join(''))
  const total = Number(late[1])
  const ph = kv(late[2])
  assert.ok(ph.pipeline_wait >= (HOLD_MS - 200) / 1000, `pipeline_wait ${late[2]}`)
  assert.ok(ph.other < 0.1 * total, `other ${ph.other}s of total ${total}s (${late[2]})`)
  const sum = Object.values(ph).reduce((a, b) => a + b, 0)
  assert.ok(
    Math.abs(sum - total) <= 0.1 * Object.keys(ph).length,
    `phases partition total: ${late[2]}`,
  )
  const head = lines.find(m => m[3] === 'agents/head')
  assert.ok(head)
  assert.equal(kv(head[2]).pipeline_wait, 0, 'the head batch has no batch ahead of it')
})
