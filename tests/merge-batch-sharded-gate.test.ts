/**
 * merge-batch K-node sharded remote gate (scripts/lib/remote-sharded-gate.mts), hermetic, < 5s:
 * real shard child processes (process groups, barrier-proven parallel fan-out, real cancellation),
 * the real aggregation over `remote-sharded-gate.mjs`, and the makeDefaultGate wiring in merge-batch.mjs.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  defaultShardedGateDeps,
  poolLibs,
  remoteShardArgv,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardPlan,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { balanceShardsByCapacity } from '../scripts/lib/gate-shard-balance.mts'
import { soloFanoutSlots } from '../scripts/lib/merge-batch-solo-fanout.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { createTipPlans } from '../scripts/lib/merge-tip-plan.mts'
/** A sharded-gate stub paired with its own tip plans (makeDefaultGate `io.planned`). */
const plannedGate = <G>(shardedGate: G) => ({
  shardedGate,
  tipPlans: createTipPlans(),
})

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const GATE = 'bash scripts/worker-gate.sh'
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)

/** A fake shard: records its pid, waits until every sibling started (parallel barrier), then acts. */
const SHARD_JS = `
const fs = require('node:fs')
const [dir, spec, files, mode, total] = process.argv.slice(1)
const tag = spec.replace('/', '_')
fs.writeFileSync(dir + '/pid-' + tag, String(process.pid))
const t0 = Date.now()
const started = () => fs.readdirSync(dir).filter(f => f.startsWith('pid-')).length
const go = () => {
  if (started() < Number(total)) {
    if (Date.now() - t0 > 3000) { console.log('barrier timeout: shards ran serially'); process.exit(9) }
    return setTimeout(go, 10)
  }
  if (mode === 'hang') return setInterval(() => {}, 1000)
  if (mode === 'unreachable') process.exit(75)
  if (mode === 'fail') {
    console.log('Failing test files (unlisted failures):')
    console.log('  FAIL tests/shard-two-broken.test.ts (1 unlisted / 4 cases, 12ms) — assertion')
    console.log('worker-gate: FAIL (3s)')
    process.exit(1)
  }
  console.log('worker-gate shard: ' + spec + ' (static/tsc/unwired run only on shard 1)')
  console.log('Fast-test summary (1.0s): ' + files + '/' + files + ' files passed, 0 failed ' +
    '(10/10 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)')
  console.log('  PASS         1.0s  fast behavioral suites / quarantine / orphan check')
  console.log('')
  console.log('worker-gate: PASS (1s)')
}
go()
`

const nodeOf = (i: number): ShardNode => ({
  name: `kovo-worker-${i}`,
  host: `w${i}`,
  leaseId: `L${i}`,
  capacity: 8,
})

interface HarnessOpts {
  nodes: number
  modes?: string[]
  plan?: ShardPlan
  /** Plan by the real capacity-weighted packer over this many uniform-timing files (shards print their count). */
  balanceFiles?: number
}

function harness(t: TestContext, opts: HarnessOpts) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sharded-gate-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const barrier = join(dir, 'barrier')
  spawnSync('mkdir', [barrier])
  const nodes = Array.from({ length: opts.nodes }, (_, i) => nodeOf(i + 1))
  const released: string[] = []
  const heartbeats: string[] = []
  const stopped: string[] = []
  const argvs: string[][] = []
  const planned: number[] = []
  const capacities: number[][] = []
  const predictedMs: number[][] = []
  const logs: string[] = []
  const lists = Object.fromEntries(
    nodes.map((_, i) => [
      `${i + 1}/${opts.nodes}`,
      [`tests/s${i + 1}a.test.ts`, `tests/s${i + 1}b.test.ts`],
    ]),
  )
  const balanced = Array.from({ length: opts.balanceFiles ?? 0 }, (_, i) => `tests/u${i}.test.ts`)
  // The selection every plan covers exactly (the coordinator proves heads + finished batches == selection).
  const selected =
    opts.balanceFiles !== undefined
      ? balanced
      : Object.values(opts.plan?.kind === 'planned' ? opts.plan.lists : lists).flat()
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({ nodes, unplaced: [], demand: false }),
    release: n => void released.push(n.leaseId),
    heartbeat: n => {
      heartbeats.push(n.leaseId)
      return () => void stopped.push(n.leaseId)
    },
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'full',
      reason: 'touches code/config path: tsconfig.json',
      files: selected,
      total: selected.length,
    }),
    planShards: async (_req, caps) => {
      const total = caps.length
      planned.push(total)
      capacities.push([...caps])
      if (opts.balanceFiles !== undefined) {
        const files = balanced
        const shards = balanceShardsByCapacity(files, caps, new Map())
        predictedMs.push(shards.map(s => s.expectedMs))
        const spec = (i: number) => `${i + 1}/${total}`
        return {
          kind: 'planned',
          lane: 'full',
          reason: 'touches code/config path: tsconfig.json',
          files: files.length,
          total: files.length,
          lists: Object.fromEntries(shards.map((s, i) => [spec(i), s.files])),
          batches: [],
        }
      }
      const n = 2 * total
      return (
        opts.plan ?? {
          kind: 'planned',
          lane: 'graph',
          reason: `merge gate graph-scoped: ${n}/${n + 1} fast tests`,
          files: n,
          total: n + 1,
          lists,
          batches: [],
        }
      )
    },
    shardArgv: (req: ShardedGateRequest, shard: Shard) => {
      argvs.push(remoteShardArgv(req, shard))
      const i = Number(shard.spec.split('/')[0]) - 1
      const mode = opts.modes?.[i] ?? 'pass'
      return [
        process.execPath,
        '-e',
        SHARD_JS,
        barrier,
        shard.spec,
        opts.balanceFiles === undefined ? '2' : String(shard.files.length),
        mode,
        String(nodes.length),
      ]
    },
    log: m => void logs.push(m),
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: SHA_A,
    tipSha: SHA_B,
    baseRef: 'main',
    label: 'batch',
    logPath: join(dir, 'gate.log'),
    gateCmd: GATE,
    timingsPath: join(dir, 'gate-test-timings.json'),
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () =>
      assert.fail('a shard node was leased at start: shard 1 is never placed'),
  }
  const pidOf = (spec: string) =>
    Number(readFileSync(join(barrier, `pid-${spec.replace('/', '_')}`), 'utf8'))
  const h = { deps, req, released, heartbeats, stopped, argvs, planned, logs, pidOf }
  return { ...h, capacities, predictedMs }
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

test('3 healthy nodes fan out --shard 1/3, 2/3, 3/3 in parallel; only the worker-gate shard contract splits work', async t => {
  const h = harness(t, { nodes: 3 })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.ok(r, 'sharded gate ran')
  assert.deepEqual(
    [r.ok, r.rc, r.host],
    [true, 0, 'sharded:kovo-worker-1+kovo-worker-2+kovo-worker-3'],
  )
  assert.deepEqual(h.planned, [3])
  const cmds = h.argvs.map(a => a[a.indexOf('--gate-cmd') + 1])
  assert.deepEqual(
    cmds.map(c => c.replace(/^.*worker-gate\.sh /, '').replace(/[0-9a-f]{12}-(\d)$/, 'TOKEN-$1')),
    [1, 2, 3].map(
      k =>
        `--shard ${k}/3 --shard-files tests/s${k}a.test.ts,tests/s${k}b.test.ts --shard-batches TOKEN-${k}`,
    ),
    'static/tsc/unwired are worker-gate --shard 1/K only; shards run their head, then pull tail batches',
  )
  for (const c of cmds)
    assert.match(c, /KOVO_GATE_SHARD_CHILD=1 KOVO_GATE_SHARD_NODES=0 bash scripts\/worker-gate\.sh/)
  assert.deepEqual(
    h.argvs.map(a => [
      a[2],
      a[a.indexOf('--host') + 1],
      a[a.indexOf('--sha') + 1],
      a.includes('--full'),
    ]),
    [1, 2, 3].map(i => ['remote-gate', `w${i}`, SHA_B, false]),
    'shards never re-force the full lane: the merged tree decided it once',
  )
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(log, /\[sharded-gate\] PASS/)
  assert.match(
    log.split('\n')[0],
    /^\[sharded-gate\] FAST_LANE=graph selected=6\/7 \(merge gate graph-scoped: 6\/7 fast tests\) K=3 weights=kovo-worker-1:1\.00,kovo-worker-2:1\.00,kovo-worker-3:1\.00 dynamic=heads:6,batches:0$/,
    'the authoritative lane + selected/total head the gate log',
  )
  assert.match(
    h.logs.join('\n'),
    /sharded gate for batch: FAST_LANE=graph selected=6\/7 .*-> 1\/3@/,
  )
  assert.match(
    log,
    /^GATE_TIMING phases=fast-behavioral-suites-quarantine-orphan-check:1\.0 selected=6\/7 shards=1000,1000,1000 K=3 weights=\S+ walls_ms=\d+,\d+,\d+ spread_ms=\d+ batches=0\/0$/m,
  )
  assert.doesNotMatch(log, /barrier timeout/, 'every shard started before any finished')
  assert.deepEqual(h.released.sort(), ['L1', 'L2', 'L3'])
  assert.deepEqual(h.stopped.sort(), ['L1', 'L2', 'L3'])
})

test('only a custom gate command or a lane without shardable fast suites keeps the single-node gate', async t => {
  const custom = harness(t, { nodes: 3 })
  assert.equal(await runShardedRemoteGate({ ...custom.req, gateCmd: 'true' }, custom.deps), null)
  assert.deepEqual(custom.released, [], 'a custom gate command never places shard nodes')
  const narrow = harness(t, {
    nodes: 2,
    plan: { kind: 'fallback', reason: "gate scope 'tests' is not full" },
  })
  assert.equal(await runShardedRemoteGate(narrow.req, narrow.deps), null)
  assert.deepEqual([narrow.argvs.length, narrow.released.sort()], [0, ['L1', 'L2']])
})

test('shard 2 failure cancels sibling shards and surfaces the exact failing test in the combined log', async t => {
  const h = harness(t, { nodes: 3, modes: ['hang', 'fail', 'hang'] })
  const t0 = Date.now()
  const r = await runShardedRemoteGate(h.req, h.deps)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'shard-fail-cancels-siblings',
    ms: Date.now() - t0,
    budgetMs: 4000,
  })
  assert.ok(r)
  assert.deepEqual([r.ok, r.rc], [false, 1])
  assert.ok(!alive(h.pidOf('1/3')) && !alive(h.pidOf('3/3')), 'sibling shard processes are gone')
  const log = readFileSync(h.req.logPath, 'utf8')
  const head = log.split('\n==== ')[0]
  assert.match(head, /FAIL: shard 2\/3 @ kovo-worker-2 exited 1; siblings cancelled/)
  assert.match(head, /FAIL tests\/shard-two-broken\.test\.ts \(1 unlisted \/ 4 cases/)
  assert.match(log, /==== shard 1\/3 @ kovo-worker-1 \(exit \d+, cancelled\)/)
  assert.deepEqual(h.released.sort(), ['L1', 'L2', 'L3'])
})

test('an unreachable shard node (exit 75) cancels siblings and falls back to the single-node gate', async t => {
  const h = harness(t, { nodes: 2, modes: ['hang', 'unreachable'] })
  assert.equal(await runShardedRemoteGate(h.req, h.deps), null)
  assert.ok(!alive(h.pidOf('1/2')))
  assert.match(readFileSync(h.req.logPath, 'utf8'), /shard 2\/2 node kovo-worker-2 unreachable/)
  assert.deepEqual(h.released.sort(), ['L1', 'L2'])
})

test('a shard that exits 0 without its planned fast-test count fails closed (aggregateGateShards)', async t => {
  const h = harness(t, {
    nodes: 2,
    plan: {
      kind: 'planned',
      lane: 'full',
      reason: 'touches code/config path: tsconfig.json',
      files: 5,
      total: 5,
      batches: [],
      lists: {
        '1/2': ['tests/a.test.ts', 'tests/b.test.ts'],
        '2/2': ['tests/c.test.ts', 'tests/d.test.ts', 'tests/e.test.ts'],
      },
    },
  })
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, r?.rc], [false, 1])
  assert.match(
    readFileSync(h.req.logPath, 'utf8'),
    /FAIL shard 2\/2@kovo-worker-2: ran 2 of 3 planned/,
  )
})

function gitRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-sharded-gate-repo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...a: string[]) =>
    spawnSync('git', ['-C', repo, ...a], { env, encoding: 'utf8' }).stdout.trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a')
  git('add', '.')
  git('commit', '-qm', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'b.txt'), 'b')
  git('add', '.')
  git('commit', '-qm', 'tip')
  return { repo, baseSha, tipSha: git('rev-parse', 'HEAD') }
}

test('makeDefaultGate: every gate tries the sharded gate first; null keeps the single-node gate on the same pin', async t => {
  for (const [k, v] of [
    ['KOVO_GATE_CACHE_BYPASS', '1'],
    ['KOVO_MERGE_BATCH_GATE_CMD', undefined],
  ] as const) {
    const prev = process.env[k]
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
    t.after(() => (prev === undefined ? delete process.env[k] : (process.env[k] = prev)))
  }
  const { repo, baseSha, tipSha } = gitRepo(t)
  const opts = {
    repo,
    base: 'main',
    remoteGate: 'auto',
    stateDir: join(repo, '.state'),
    dryRun: true,
  }
  const pick = { action: 'place', local: false, host: 'w9', leaseId: 'L9' }
  const spawnSyncFake = (_cmd: string, argv: string[]) =>
    argv[1] === 'pick'
      ? { status: 0, stdout: `${JSON.stringify(pick)}\n` }
      : { status: 0, stdout: '' }
  const calls: ShardedGateRequest[] = []
  const shardedGate = async (req: ShardedGateRequest) => {
    calls.push(req)
    return { ok: true, host: 'sharded:a+b', rc: 0, logPath: req.logPath }
  }
  const g = mb.makeDefaultGate(opts, {
    spawnSync: spawnSyncFake,
    runLogged: async () => 0,
    planned: plannedGate(shardedGate),
  })
  const r = await g({
    baseSha,
    tipSha,
    label: 'lbl',
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    hint: 'any',
  })
  assert.deepEqual([r.ok, r.host], [true, 'sharded:a+b'])
  assert.deepEqual([calls[0].baseSha, calls[0].tipSha, calls[0].gateCmd], [baseSha, tipSha, GATE])
  assert.equal(
    typeof calls[0].placeFirst,
    'function',
    'a zero-node start places shard 1 like this gate',
  )
  const pinned = await g({
    baseSha,
    tipSha,
    label: 'lbl',
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    hint: 'remote',
    host: 'w9',
  })
  assert.deepEqual([pinned.host, calls.length], ['sharded:a+b', 2], 'a pinned gate shards too')
  const single = mb.makeDefaultGate(opts, {
    spawnSync: spawnSyncFake,
    runLogged: async () => 0,
    planned: plannedGate(async () => null),
  })
  assert.equal(
    (
      await single({
        baseSha,
        tipSha,
        label: 'lbl',
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
        hint: 'any',
      })
    ).host,
    'w9',
  )
  assert.equal(
    (
      await single({
        baseSha,
        tipSha,
        label: 'lbl',
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
        hint: 'remote',
        host: 'w9',
      })
    ).host,
    'w9',
  )
})

test('full-lane solo fan-out legs take the sharded gate: shard 1 on each slot pin, one log per leg', async t => {
  for (const [k, v] of [
    ['KOVO_GATE_CACHE_BYPASS', '1'],
    ['KOVO_MERGE_BATCH_GATE_CMD', undefined],
  ] as const) {
    const prev = process.env[k]
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
    t.after(() => (prev === undefined ? delete process.env[k] : (process.env[k] = prev)))
  }
  const { repo, baseSha, tipSha } = gitRepo(t)
  const opts = {
    repo,
    base: 'main',
    remoteGate: 'auto',
    stateDir: join(repo, '.state'),
    dryRun: true,
  }
  const picks: string[] = []
  const spawnSyncFake = (_cmd: string, argv: string[]) => {
    if (argv[1] !== 'pick') return { status: 0, stdout: '' }
    const node = argv.includes('--node-name') ? argv[argv.indexOf('--node-name') + 1] : 'any'
    picks.push(node)
    const pick =
      node === 'local'
        ? { action: 'place', local: true, node: 'local', host: '', leaseId: 'LL' }
        : { action: 'place', local: false, node, host: node, leaseId: `L-${node}` }
    return { status: 0, stdout: `${JSON.stringify(pick)}\n` }
  }
  // The real sharded gate over a FULL-lane selection with zero shard nodes at start: shard 1 = req.placeFirst().
  const firsts: string[] = []
  const shardedGate = (req: ShardedGateRequest) =>
    runShardedRemoteGate(req, {
      ...defaultShardedGateDeps(),
      selectFiles: async () => ({
        kind: 'selected',
        lane: 'full',
        reason: 'touches code/config path: tsconfig.json',
        files: ['tests/a.test.ts'],
        total: 1,
      }),
      placeNodes: async () => ({ nodes: [], unplaced: [], demand: false }),
      // Stop right after shard 1 is placed (a 1-file plan cannot cover the provisional K): no shard spawns.
      planShards: async (_req, caps) => {
        firsts.push(req.label)
        return { kind: 'fallback', reason: `planned ${caps.length} shards` }
      },
      heartbeat: () => () => {},
      release: () => {},
      clearDemand: () => {},
      log: () => {},
    })
  let single = 0
  const g = mb.makeDefaultGate(opts, {
    spawnSync: spawnSyncFake,
    runLogged: async () => {
      single++
      return 0
    },
    renewLease: () => null,
    planned: plannedGate(async (req: ShardedGateRequest) => {
      const r = await shardedGate({
        ...req,
        placeFirst: async () => {
          const first = await req.placeFirst()
          if (first.kind === 'local') first.release()
          return first
        },
      })
      return r ?? { ok: true, host: `sharded:${req.label}`, rc: 0, logPath: req.logPath }
    }),
  })
  const slots = soloFanoutSlots(['kovo-worker-4', 'local'])
  const legs = await Promise.all(
    slots.map((slot, i) =>
      g({
        baseSha,
        tipSha,
        label: `merge-batch-1-leg${i}`,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
        hint: slot.hint,
        host: slot.host,
      }),
    ),
  )
  assert.deepEqual(
    firsts.sort(),
    ['merge-batch-1-leg0', 'merge-batch-1-leg1'],
    'both legs took the sharded path',
  )
  assert.deepEqual(
    picks.sort(),
    ['kovo-worker-4', 'local'],
    'shard 1 placed on each slot pin, never unpinned',
  )
  assert.deepEqual(
    legs.map(r => r.host),
    ['sharded:merge-batch-1-leg0', 'sharded:merge-batch-1-leg1'],
  )
  assert.equal(single, 0, 'no leg ran the unsharded single-node gate')
  assert.equal(new Set(legs.map(r => r.logPath)).size, 2, 'every leg owns its log')
  for (const [i, r] of legs.entries())
    assert.match(
      readFileSync(r.logPath, 'utf8'),
      new RegExp(`^GATE_START label=merge-batch-1-leg${i} pin=`, 'm'),
    )
})

type LibsLoader = NonNullable<Parameters<typeof defaultShardedGateDeps>[0]>
type Libs = Awaited<ReturnType<LibsLoader>>
const LOCK_BUSY = 'pool-leases: lock busy for 5000ms (leases.json.lock)'

/** Collect unhandled rejections for the rest of the test (a listener keeps Node from exiting on them). */
function watchRejections(t: TestContext) {
  const seen: unknown[] = []
  const on = (reason: unknown) => void seen.push(reason)
  process.on('unhandledRejection', on)
  t.after(() => process.off('unhandledRejection', on))
  return async () => {
    for (let i = 0; i < 5; i++) await new Promise(r => setImmediate(r))
    return seen
  }
}

test('a lock-busy lease release after the gate is logged, never an unhandled rejection', async t => {
  const settle = watchRejections(t)
  const tried: string[] = []
  const real = await poolLibs()
  const libs: LibsLoader = async () => ({
    ...real,
    releasePlacementLease: (id: string): boolean => {
      tried.push(id)
      throw new Error(LOCK_BUSY)
    },
    startLeaseHeartbeat: () => () => {},
  })
  const h = harness(t, { nodes: 3 })
  const prod = defaultShardedGateDeps(libs)
  const r = await runShardedRemoteGate(h.req, {
    ...h.deps,
    release: prod.release,
    heartbeat: prod.heartbeat,
  })
  assert.deepEqual([r?.ok, r?.rc], [true, 0], 'the green verdict survives the release failure')
  assert.deepEqual(await settle(), [])
  assert.deepEqual(tried.sort(), ['L1', 'L2', 'L3'])
  const lone = await runShardedRemoteGate(h.req, {
    ...h.deps,
    placeNodes: async () => ({ nodes: [nodeOf(1)], unplaced: [], demand: false }),
    selectFiles: async () => ({
      kind: 'fallback',
      reason: "gate scope 'docs' runs no fast suites",
    }),
    release: defaultShardedGateDeps(async () => Promise.reject(new Error('import failed'))).release,
  })
  assert.equal(lone, null)
  assert.deepEqual(await settle(), [], 'a failed lib import is logged too')
})

test('a ledger throw mid-placement releases every picked lease; shard 1 goes to the single-node placement', async t => {
  const settle = watchRejections(t)
  const real = await poolLibs()
  const released: string[] = []
  let calls = 0
  const stub: Libs = {
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({
      nodes: ['n1', 'n2', 'n3'].map(name => ({ name, online: true, local: false })),
    }),
    transactPlacement: () => {
      calls++
      if (calls === 3) throw new Error(LOCK_BUSY)
      const node = `n${calls}`
      const decision = {
        action: 'place',
        node,
        host: `h-${node}`,
        local: false,
        effectiveFreeRatio: 1,
        headroom: { usableCores: 8 },
      }
      return { decision, lease: { id: `L${calls}` } }
    },
    releasePlacementLease: (id: string) => {
      released.push(id)
      if (id === 'L1') throw new Error(LOCK_BUSY) // a failing release must not skip the others
      return true
    },
  }
  const prod = defaultShardedGateDeps(async () => stub)
  assert.deepEqual(
    await prod.placeNodes('graph', 64, []),
    { nodes: [], unplaced: ['n1', 'n2', 'n3'], demand: false },
    'a busy ledger keeps the pool width: its nodes stay late-join slots',
  )
  assert.deepEqual(released, ['L1', 'L2'])
  const h = harness(t, { nodes: 3 })
  calls = 0
  released.length = 0
  const placed: string[] = []
  const r = await runShardedRemoteGate(
    {
      ...h.req,
      placeFirst: async () => {
        placed.push('first')
        return { kind: 'unavailable', host: 'no-headless-node', rc: 75 }
      },
    },
    { ...h.deps, placeNodes: prod.placeNodes },
  )
  assert.deepEqual(
    placed,
    ['first'],
    '0 picks: shard 1 asks the single-node placement, never a skip',
  )
  assert.deepEqual([r?.ok, r?.unavailable, r?.host, r?.rc], [false, true, 'no-headless-node', 75])
  assert.doesNotMatch(h.logs.join('\n'), /sharded gate skipped/)
  assert.deepEqual([h.argvs.length, h.planned], [0, []])
  assert.deepEqual(await settle(), [])
})

/** Probe rows the REAL pool-headroom `selectNode` scores: 32 cores (27.2 usable), RAM never the bottleneck. */
const probeNode = (name: string, load1: number, extra: Record<string, unknown> = {}) => ({
  name,
  host: `h-${name}`,
  online: true,
  local: false,
  interactive: false,
  nproc: 32,
  load1,
  memTotalKb: 64 * 1024 * 1024,
  memAvailKb: 64 * 1024 * 1024,
  diskFreeGb: 500,
  ...extra,
})

/** Production placement over stub probe + ledger (the real selectNode / SHARD_GATE_MIN_HEADROOM decide). */
async function stubPlacementLibs(rows: ReturnType<typeof probeNode>[], released: string[]) {
  const real = await poolLibs()
  let n = 0
  const libs: Libs = {
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: rows }),
    transactPlacement: ({ select }) => {
      const decision = select({ lastPlacedAt: {}, leases: [], inflightByNode: {} }) as {
        action: string
      }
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

test('every headless node passing shard headroom shards (K=4); a half-capacity node gets about half the predicted ms', async t => {
  const released: string[] = []
  const rows = [
    probeNode('n1', 0),
    probeNode('n2', 0),
    probeNode('busy', 13.6), // 13.6 of 27.2 usable cores free: effective headroom 0.5
    probeNode('n4', 0),
    // (A saturated-but-admitted node would be `unplaced`, a late-join slot: tests/sharded-gate-widen-late-join.)
    probeNode('desk', 0, { interactive: true }),
    probeNode('gone', 0, { online: false }),
  ]
  const prod = defaultShardedGateDeps(async () => stubPlacementLibs(rows, released))
  const h = harness(t, { nodes: 4, balanceFiles: 70 })
  const r = await runShardedRemoteGate(h.req, {
    ...h.deps,
    placeNodes: prod.placeNodes,
    release: prod.release,
  })
  assert.deepEqual([r?.ok, r?.rc], [true, 0], readFileSync(h.req.logPath, 'utf8'))
  assert.match(r?.host ?? '', /^sharded:(n1|n2|n4|busy)(\+(n1|n2|n4|busy)){3}$/)
  assert.deepEqual(h.planned, [4], 'K = every online headless node passing the headroom floor')
  const names = (r?.host ?? '').replace('sharded:', '').split('+')
  const busy = names.indexOf('busy')
  const caps = h.capacities[0]
  assert.ok(Math.abs(caps[busy] / Math.max(...caps) - 0.5) < 1e-9, JSON.stringify(caps))
  const predicted = h.predictedMs[0]
  const others = predicted.filter((_, i) => i !== busy)
  for (const o of others) {
    const ratio = predicted[busy] / o
    assert.ok(
      ratio > 0.4 && ratio < 0.6,
      `busy ${predicted[busy]}ms vs ${o}ms (${JSON.stringify(predicted)})`,
    )
  }
  assert.equal(
    predicted.reduce((a, b) => a + b, 0),
    70_000,
  )
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(log.split('\n')[0], / K=4 weights=\S*busy:0\.50/)
  assert.match(log, /^GATE_TIMING .* K=4 weights=\S*busy:0\.50\S* walls_ms=/m)
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(released.sort(), ['L1', 'L2', 'L3', 'L4'])

  // A node no shard fits (RAM short) never becomes one: one pick (shard 1 of a late join, sharded-gate-demand.test.ts).
  const starved = probeNode('saturated', 31, { memAvailKb: 1024 * 1024 })
  const one = defaultShardedGateDeps(async () =>
    stubPlacementLibs([probeNode('n1', 0), starved], []),
  )
  assert.deepEqual(
    (await one.placeNodes('graph', 64, [])).nodes.map(n => n.name),
    ['n1'],
  )
})

test('a pick without a probed capacity fails placement closed: every lease released, single-node gate', async () => {
  const released: string[] = []
  let n = 0
  const libs: Libs = {
    ...(await stubPlacementLibs([probeNode('n1', 0), probeNode('n2', 0)], released)),
    transactPlacement: () => {
      n++
      const decision = { action: 'place', node: `n${n}`, host: `h-n${n}`, local: false }
      return {
        decision:
          n === 1 ? { ...decision, effectiveFreeRatio: 1, headroom: { usableCores: 4 } } : decision,
        lease: { id: `L${n}` },
      }
    },
  }
  assert.deepEqual(await defaultShardedGateDeps(async () => libs).placeNodes('graph', 64, []), {
    nodes: [],
    unplaced: ['n1', 'n2'],
    demand: false,
  })
  assert.deepEqual(released, ['L2', 'L1'])
})
