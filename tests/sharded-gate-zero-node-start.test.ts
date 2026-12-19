/**
 * Sharded merge gate with ZERO headless nodes passing shard headroom at start (scripts/merge-batch.mjs makeDefaultGate
 * -> lib/remote-sharded-gate.mts `placeFirst` -> lib/sharded-gate-first-shard.mts): shard 1 starts where the
 * single-node gate would have run (here the scheduler's `local` pick: merge-batch's own tip worktree gate), every
 * other file is queued, and a remote node passing shard headroom later attaches as shard 2. Hermetic, < 5s: the real
 * makeDefaultGate placement + local worktree, a committed fake `scripts/worker-gate.sh` that runs the REAL shard-side
 * stream helper, batches written in place for the local shard and through an ssh shim for the remote one, the REAL
 * pool-leases ledger (temp file), selectNode / SHARD_GATE_MIN_HEADROOM over stub probe rows, and the real planner.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  defaultShardedGateDeps,
  poolLibs,
  runShardedRemoteGate,
  type Shard,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { GATE_TIMINGS_FILE } from '../scripts/lib/gate-shard-balance.mts'
import { createTipPlans } from '../scripts/lib/merge-tip-plan.mts'
/** A sharded-gate stub paired with its own tip plans (makeDefaultGate `io.planned`). */
const plannedGate = <G>(shardedGate: G) => ({
  shardedGate,
  tipPlans: createTipPlans(),
})

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** Fake shard: the REAL unit pool + gate batch source over a stub unit runner (FAKE_TIMINGS ms). */
const FAKE_SHARD = join(ROOT, 'tests', 'helpers', 'fake-stream-shard.ts')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const GB = 1024 * 1024

/** worker-gate's shard contract in the tip worktree: `--shard k/K --shard-files <head> --shard-batches <token>`. */
const WORKER_GATE_SH = `#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  case "$1" in
    --shard) spec=$2; shift 2;;
    --shard-files) files=$2; shift 2;;
    --shard-batches) token=$2; shift 2;;
    *) shift;;
  esac
done
echo "worker-gate shard: $spec (static/tsc/unwired run only on shard 1)"
echo "LOCAL_SHARD child=$KOVO_GATE_SHARD_CHILD tip=$KOVO_MERGE_BATCH_TIP cwd=$PWD"
node "$FAKE_SHARD" --token "$token" --head-csv "$files" && echo 'worker-gate: PASS (1s)'
`

const FILES = Array.from(
  { length: 16 },
  (_, i) => `tests/zero-${String(i).padStart(2, '0')}.test.ts`,
)
const MS = Object.fromEntries(FILES.map((f, i) => [f, 6 + i]))

/** Probe rows the real `selectNode` scores: 32 cores; load 31 is below SHARD_GATE_MIN_HEADROOM. */
const probeNode = (name: string, load1: number) => ({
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
})

/** A node no shard can take (every lane): CPU saturated AND billed merge-gate RAM short (headroom + floor refuse). */
const starved = (name: string) => ({ ...probeNode(name, 31), memAvailKb: GB })

function setEnv(t: TestContext, set: Record<string, string | undefined>) {
  const prior = Object.fromEntries(Object.keys(set).map(k => [k, process.env[k]]))
  for (const [k, v] of Object.entries(set))
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  t.after(() => {
    for (const [k, v] of Object.entries(prior))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
}

/** Temp repo (base + tip, the fake worker-gate committed), real ledger, ssh shim, timings, env restored after. */
function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-zero-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const timingsPath = join(stateDir, GATE_TIMINGS_FILE)
  writeFileSync(timingsPath, JSON.stringify({ version: 1, files: MS }))
  const runner = FAKE_SHARD
  const shim = join(dir, 'ssh-shim.sh')
  writeFileSync(shim, '#!/usr/bin/env bash\nexec bash -c "${@: -1}"\n', { mode: 0o755 })
  const ledger = join(dir, 'pool-leases.json')
  setEnv(t, {
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_SSH_BIN: shim,
    KOVO_TSC_CACHE_DIR: join(dir, 'tsc-cache'),
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_BATCH_GATE_CMD: undefined,
    FAKE_TIMINGS: timingsPath,
    FAKE_SHARD,
  })
  const git = (...a: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...a], {
      encoding: 'utf8',
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: 't',
        GIT_AUTHOR_EMAIL: 't@t',
        GIT_COMMITTER_NAME: 't',
        GIT_COMMITTER_EMAIL: 't@t',
      },
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'worker-gate.sh'), WORKER_GATE_SH, { mode: 0o755 })
  git('add', '.')
  git('commit', '-qm', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'b.txt'), 'b')
  git('add', '.')
  git('commit', '-qm', 'tip')
  return { dir, repo, stateDir, ledger, runner, baseSha, tipSha: git('rev-parse', 'HEAD') }
}

const readLedger = (path: string) =>
  JSON.parse(readFileSync(path, 'utf8')) as { gateDemand: unknown; leases: unknown[] }

/** A late remote shard: its own node dir running the real stream helper (batches arrive via the ssh shim). */
function remoteShardArgv(dir: string, runner: string, shard: Shard): string[] {
  const root = join(dir, `node-${shard.node.name}`)
  mkdirSync(root, { recursive: true })
  const script =
    `cd ${root} && echo 'worker-gate shard: ${shard.spec} (static/tsc/unwired run only on shard 1)' && ` +
    `node ${runner} --token ${shard.token} --head-csv ${shard.files.join(',')} && ` +
    `echo 'worker-gate: PASS (1s)'`
  return ['bash', '-c', script]
}

/**
 * makeDefaultGate over the fixture: the scheduler pick (`pick`) and the headless rescue (always a wait) are stubbed,
 * the sharded gate runs with production placement / attach / planner / delivery over `rows()` (re-read per probe).
 * Every attach-probe wait runs `onSleep(round)` and really waits 15ms.
 */
async function zeroStart(
  t: TestContext,
  pick: Record<string, unknown>,
  rows: () => ReturnType<typeof probeNode>[],
  onSleep: (round: number, ledger: string) => void = () => {},
) {
  const fx = fixture(t)
  const real = await poolLibs()
  const prod = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: rows() }),
    startLeaseHeartbeat: () => () => {},
  }))
  const sched: string[][] = []
  const spawned: string[] = []
  let round = 0
  const gate = mb.makeDefaultGate(
    { repo: fx.repo, base: 'main', remoteGate: 'auto', stateDir: fx.stateDir, dryRun: true },
    {
      spawnSync: (_cmd: string, argv: string[]) => {
        sched.push(argv.slice(1))
        return argv[1] === 'pick'
          ? { status: 0, stdout: `${JSON.stringify(pick)}\n`, stderr: '' }
          : { status: 0, stdout: '{}', stderr: '' }
      },
      headlessRescue: async () => ({
        action: 'wait',
        host: '',
        leaseId: '',
        node: '',
        reason: 'x',
        scores: [],
      }),
      renewLease: () => null,
      planned: plannedGate((req: ShardedGateRequest) =>
        runShardedRemoteGate(req, {
          ...prod,
          // A scoped lane: the full lane never starts solo beside a second eligible remote.
          selectFiles: async () => ({
            kind: 'selected',
            lane: 'graph',
            reason: 'merge gate graph-scoped: selected fast tests',
            files: FILES,
            total: FILES.length,
          }),
          sleep: async () => {
            onSleep(++round, fx.ledger)
            await delay(15)
          },
          shardArgv: (_req, shard) => {
            spawned.push(`${shard.spec}@${shard.node.name}`)
            return remoteShardArgv(fx.dir, fx.runner, shard)
          },
          log: () => {},
        }),
      ),
    },
  )
  const r = await gate({
    baseSha: fx.baseSha,
    tipSha: fx.tipSha,
    label: 'zero',
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    hint: 'any',
  })
  await delay(20)
  return { ...fx, r, sched, spawned, log: readFileSync(r.logPath, 'utf8') }
}

/** Selected file -> how many GATE_FILE_MS entries ran it, across the shard logs. */
function ranCounts(logPath: string, shards: number): Map<string, number> {
  const seen = new Map<string, number>()
  for (let k = 1; k <= shards; k++)
    for (const m of readFileSync(`${logPath}.shard-${k}`, 'utf8').matchAll(
      /^GATE_FILE_MS (\{.*\})$/gm,
    ))
      for (const f of Object.keys(JSON.parse(m[1]))) seen.set(f, (seen.get(f) ?? 0) + 1)
  return seen
}

function assertExactCover(seen: Map<string, number>) {
  assert.deepEqual([...seen.keys()].sort(), FILES)
  assert.ok(
    [...seen.values()].every(n => n === 1),
    JSON.stringify([...seen]),
  )
}

const LOCAL_PICK = {
  action: 'place',
  local: true,
  node: 'local',
  leaseId: 'LL',
  reason: 'no_remote_eligible',
}

test('zero nodes at start: shard 1/3 runs in the local tip worktree and drains every file; demand cleared after', async t => {
  const demands: unknown[] = []
  const h = await zeroStart(
    t,
    LOCAL_PICK,
    () => [starved('n1'), starved('n2')],
    (_round, ledger) =>
      void demands.push((readLedger(ledger).gateDemand as { label?: string } | null)?.label),
  )
  assert.deepEqual([h.r.ok, h.r.host, h.r.rc], [true, 'sharded:local', 0], h.log)
  assert.doesNotMatch(h.log, /sharded gate skipped|single-node gate/)
  const shard1 = readFileSync(`${h.r.logPath}.shard-1`, 'utf8')
  // Both starved nodes are eligible (online, admitted): provisional K = local + 2 unplaced late-join slots.
  assert.match(shard1, /^worker-gate shard: 1\/3 /m)
  const env = /^LOCAL_SHARD child=(\S*) tip=(\S*) cwd=(\S*)$/m.exec(shard1)
  assert.ok(env, shard1)
  assert.deepEqual([env[1], env[2]], ['1', h.tipSha], 'the local gate env + the shard child marker')
  assert.notEqual(resolve(env[3]), resolve(h.repo), 'shard 1 runs in a throwaway tip worktree')
  assertExactCover(ranCounts(h.r.logPath, 1))
  const m = /^GATE_TIMING .* K=3 weights=local:1\.00 .* batches=(\d+)\/(\d+) (.*)$/m.exec(h.log)
  assert.ok(m, h.log)
  assert.equal(m[1], m[2], 'shard 1 ran every tail batch')
  assert.equal(m[3], 'SHARD_GATE_DEMAND nodes=0 shard1=local late_join_ms=never')
  assert.match(h.log, /^GATE_PLACEMENT node=sharded:local /m)
  assert.ok(demands.length > 0, 'the attach probe ran while shard 1 worked')
  assert.ok(
    demands.every(d => d === 'merge-gate'),
    `fewer than 2 shards run: the gate demand is recorded (${JSON.stringify(demands)})`,
  )
  assert.deepEqual(readLedger(h.ledger), { ...readLedger(h.ledger), gateDemand: null, leases: [] })
  assert.ok(
    h.sched.some(a => a[0] === 'release' && a.includes('LL')),
    'the held local pick lease is released when the gate ends',
  )
  assert.deepEqual(h.spawned, [], 'no remote shard ever spawned')
})

test('zero at start, then a node frees: remote shard 2/2 attaches beside local shard 1 with an exact cover', async t => {
  let freed = false
  const h = await zeroStart(
    t,
    LOCAL_PICK,
    () => [freed ? probeNode('n1', 0) : starved('n1')],
    round => void (round === 2 && (freed = true)),
  )
  assert.deepEqual([h.r.ok, h.r.host], [true, 'sharded:local+n1'], h.log)
  assert.deepEqual(h.spawned, ['2/2@n1'])
  assert.match(
    h.log,
    /^\[sharded-gate\] SHARD_GATE_LATE_JOIN shard=2\/2@n1 late_join_ms=\d+ head=\d+$/m,
  )
  assertExactCover(ranCounts(h.r.logPath, 2))
  const m =
    /^GATE_TIMING .* batches=(\d+)\/(\d+) SHARD_GATE_DEMAND nodes=0 shard1=local late_join_ms=(\d+)$/m.exec(
      h.log,
    )
  assert.ok(m, h.log)
  assert.equal(m[1], m[2], 'every remaining tail batch ran')
  assert.match(h.log, /^\[sharded-gate\] PASS$/m)
  const after = readLedger(h.ledger)
  assert.deepEqual(
    [after.gateDemand, after.leases],
    [null, []],
    'the attach cleared the demand; leases released',
  )
})

test('zero nodes at start and a remote pick: shard 1 runs on that node, its lease owned by the sharded gate', async t => {
  const pick = {
    action: 'place',
    local: false,
    node: 'w9',
    host: 'h-w9',
    leaseId: 'L9',
    reason: 'placed',
  }
  const h = await zeroStart(t, pick, () => [starved('n1')])
  assert.deepEqual([h.r.ok, h.r.host], [true, 'sharded:w9'], h.log)
  assert.deepEqual(h.spawned, ['1/2@w9'])
  assertExactCover(ranCounts(h.r.logPath, 1))
  assert.match(h.log, /SHARD_GATE_DEMAND nodes=0 shard1=w9 late_join_ms=never$/m)
  assert.ok(
    !h.sched.some(a => a[0] === 'release'),
    'merge-batch hands the remote pick lease to the sharded gate (released through the ledger, never twice)',
  )
})
