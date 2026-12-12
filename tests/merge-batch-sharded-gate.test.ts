/**
 * merge-batch K-node sharded remote gate (scripts/lib/remote-sharded-gate.mts), hermetic, < 5s:
 * real shard child processes (process groups, barrier-proven parallel fan-out, real cancellation),
 * the real aggregation over `remote-sharded-gate.mjs`, and the makeDefaultGate wiring in merge-batch.mjs.
 */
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
  const expected = Object.fromEntries(nodes.map((_, i) => [`${i + 1}/${opts.nodes}`, 2]))
  const lists = Object.fromEntries(
    nodes.map((_, i) => [
      `${i + 1}/${opts.nodes}`,
      [`tests/s${i + 1}a.test.ts`, `tests/s${i + 1}b.test.ts`],
    ]),
  )
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({ nodes, demand: false }),
    release: n => void released.push(n.leaseId),
    heartbeat: n => {
      heartbeats.push(n.leaseId)
      return () => void stopped.push(n.leaseId)
    },
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'full',
      reason: 'touches code/config path: tsconfig.json',
      files: ['tests/s1a.test.ts', 'tests/s1b.test.ts'],
      total: 2,
    }),
    planShards: async (_req, caps) => {
      const total = caps.length
      planned.push(total)
      capacities.push([...caps])
      if (opts.balanceFiles !== undefined) {
        const files = Array.from({ length: opts.balanceFiles }, (_, i) => `tests/u${i}.test.ts`)
        const shards = balanceShardsByCapacity(files, caps, new Map())
        predictedMs.push(shards.map(s => s.expectedMs))
        const spec = (i: number) => `${i + 1}/${total}`
        return {
          kind: 'planned',
          lane: 'full',
          reason: 'touches code/config path: tsconfig.json',
          files: files.length,
          total: files.length,
          expected: Object.fromEntries(shards.map((s, i) => [spec(i), s.files.length])),
          lists: Object.fromEntries(shards.map((s, i) => [spec(i), s.files])),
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
          expected,
          lists,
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
    cmds.map(c => c.replace(/^.*worker-gate\.sh /, '')),
    [1, 2, 3].map(k => `--shard ${k}/3 --shard-files tests/s${k}a.test.ts,tests/s${k}b.test.ts`),
    'static/tsc/unwired are worker-gate --shard 1/K only; shards run the coordinator-balanced file lists',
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
    /^\[sharded-gate\] FAST_LANE=graph selected=6\/7 \(merge gate graph-scoped: 6\/7 fast tests\) K=3 weights=kovo-worker-1:1\.00,kovo-worker-2:1\.00,kovo-worker-3:1\.00$/,
    'the authoritative lane + selected/total head the gate log',
  )
  assert.match(
    h.logs.join('\n'),
    /sharded gate for batch: FAST_LANE=graph selected=6\/7 .*-> 1\/3@/,
  )
  assert.match(
    log,
    /^GATE_TIMING phases=fast-behavioral-suites-quarantine-orphan-check:1\.0 selected=6\/7 shards=1000,1000,1000 K=3 weights=\S+$/m,
  )
  assert.doesNotMatch(log, /barrier timeout/, 'every shard started before any finished')
  assert.deepEqual(h.released.sort(), ['L1', 'L2', 'L3'])
  assert.deepEqual(h.stopped.sort(), ['L1', 'L2', 'L3'])
})

test('1 healthy node falls back cleanly to the single-node gate (lease released, nothing spawned)', async t => {
  const h = harness(t, { nodes: 1 })
  assert.equal(await runShardedRemoteGate(h.req, h.deps), null)
  assert.deepEqual([h.released, h.planned, h.argvs.length, h.heartbeats], [['L1'], [], 0, []])
  assert.match(h.logs.join('\n'), /sharded gate skipped .*1 headless node\(s\).*single-node gate/)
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
  assert.ok(Date.now() - t0 < 4000, 'siblings were cancelled, not awaited')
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
      expected: { '1/2': 2, '2/2': 3 },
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

test('makeDefaultGate: unpinned gates try the sharded gate first; bisect pins and null keep the single-node gate', async t => {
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
    shardedGate,
  })
  const r = await g({ baseSha, tipSha, label: 'lbl', hint: 'any' })
  assert.deepEqual([r.ok, r.host], [true, 'sharded:a+b'])
  assert.deepEqual([calls[0].baseSha, calls[0].tipSha, calls[0].gateCmd], [baseSha, tipSha, GATE])
  const pinned = await g({ baseSha, tipSha, label: 'lbl', hint: 'remote', host: 'w9' })
  assert.deepEqual([pinned.host, calls.length], ['w9', 1], 'bisect-pinned halves never shard')
  const single = mb.makeDefaultGate(opts, {
    spawnSync: spawnSyncFake,
    runLogged: async () => 0,
    shardedGate: async () => null,
  })
  assert.equal((await single({ baseSha, tipSha, label: 'lbl', hint: 'any' })).host, 'w9')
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
    placeNodes: async () => ({ nodes: [nodeOf(1)], demand: false }),
    release: defaultShardedGateDeps(async () => Promise.reject(new Error('import failed'))).release,
  })
  assert.equal(lone, null)
  assert.deepEqual(await settle(), [], 'a failed lib import is logged too')
})

test('a ledger throw mid-placement releases every picked lease and falls back to the single-node gate', async t => {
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
  assert.deepEqual(await prod.placeNodes(), { nodes: [], demand: false })
  assert.deepEqual(released, ['L1', 'L2'])
  const h = harness(t, { nodes: 3 })
  calls = 0
  released.length = 0
  const r = await runShardedRemoteGate(h.req, { ...h.deps, placeNodes: prod.placeNodes })
  assert.equal(r, null, 'merge-batch runs its single-node gate instead of erroring')
  assert.match(h.logs.join('\n'), /sharded gate skipped .*0 headless node\(s\)/)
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
    probeNode('saturated', 31), // below SHARD_GATE_MIN_HEADROOM: never a shard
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
  const ms = h.predictedMs[0]
  const others = ms.filter((_, i) => i !== busy)
  for (const o of others) {
    const ratio = ms[busy] / o
    assert.ok(ratio > 0.4 && ratio < 0.6, `busy ${ms[busy]}ms vs ${o}ms (${JSON.stringify(ms)})`)
  }
  assert.equal(
    ms.reduce((a, b) => a + b, 0),
    70_000,
  )
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(log.split('\n')[0], / K=4 weights=\S*busy:0\.50/)
  assert.match(log, /^GATE_TIMING .* K=4 weights=\S*busy:0\.50\S*$/m)
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(released.sort(), ['L1', 'L2', 'L3', 'L4'])

  // One node passing headroom keeps the single-node gate unchanged (its lease is released, nothing spawned).
  const lone: string[] = []
  const one = defaultShardedGateDeps(async () =>
    stubPlacementLibs([probeNode('n1', 0), probeNode('saturated', 31)], lone),
  )
  const h1 = harness(t, { nodes: 1 })
  const r1 = await runShardedRemoteGate(h1.req, {
    ...h1.deps,
    placeNodes: one.placeNodes,
    release: one.release,
  })
  assert.equal(r1, null)
  assert.deepEqual([h1.planned, h1.argvs.length], [[], 0])
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(lone, ['L1'])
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
  assert.deepEqual(await defaultShardedGateDeps(async () => libs).placeNodes(), {
    nodes: [],
    demand: false,
  })
  assert.deepEqual(released, ['L2', 'L1'])
})
