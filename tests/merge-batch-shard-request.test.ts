/**
 * Merge-gate selection as data (scripts/lib/merge-batch-shard-request.mts), hermetic, < 5s: a residual gate (delta /
 * attested hit, FAST_IMPACT_P0) and a base-move re-gate reach the sharded gate as ONE typed request; a residual is
 * split across the K shard nodes with exact cover, a re-gate's KOVO_GATE_SELECT_BASE_REF reaches every shard's real
 * worker-gate env, and a plan that is not an exact disjoint cover of the selection fails closed.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  DEFAULT_SHARD_REQUEST,
  type ShardRequest,
} from '../scripts/lib/merge-batch-shard-request.mts'
import { planRegate } from '../scripts/lib/merge-batch-regate.mts'
import {
  defaultShardedGateDeps,
  remoteShardArgv,
  runShardedRemoteGate,
  type GateSelection,
  type ShardPlan,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { createTipPlans } from '../scripts/lib/merge-tip-plan.mts'
/** A sharded-gate stub paired with its own tip plans (makeDefaultGate `io.planned`). */
const plannedGate = <G>(shardedGate: G) => ({
  shardedGate,
  tipPlans: createTipPlans(),
})

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const GATE = 'bash scripts/worker-gate.sh'
/** The tip's own fast-test selection (print-plan); `tests/b0` reads build/ (test shard 1's head). */
const TIP = ['tests/b0.test.ts', ...Array.from({ length: 7 }, (_, i) => `tests/t${i}.test.ts`)]
const RESIDUAL = ['tests/b0.test.ts', 'tests/t1.test.ts', 'tests/t4.test.ts', 'tests/t6.test.ts']

/** A real worker-gate stand-in: records its env + head, prints the shard verdict contract the aggregator reads. */
const STUB_WORKER_GATE = `#!/usr/bin/env bash
spec=; files=
while [ $# -gt 0 ]; do
  case "$1" in --shard) spec=$2; shift 2;; --shard-files) files=$2; shift 2;; *) shift;; esac
done
n=$(printf '%s' "$files" | tr ',' '\\n' | grep -c .)
printf '%s select=%s full=%s files=%s\\n' "$spec" "\${KOVO_GATE_SELECT_BASE_REF:-unset}" \\
  "\${KOVO_GATE_FULL:-0}" "$files" >>"$(dirname "$0")/../record"
echo "worker-gate shard: $spec (static/tsc/unwired run only on shard 1)"
echo "Fast-test summary (1.0s): $n/$n files passed, 0 failed (10/10 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)"
echo "  PASS         1.0s  fast behavioral suites / quarantine / orphan check"
echo ""
echo "worker-gate: PASS (1s)"
`

function withEnv(t: TestContext, vars: Record<string, string | undefined>) {
  for (const [k, v] of Object.entries(vars)) {
    const prev = process.env[k]
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
    t.after(() => (prev === undefined ? delete process.env[k] : (process.env[k] = prev)))
  }
}

function gitRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-shard-request-'))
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
  const commit = (file: string, msg: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), msg)
    git('add', '.')
    git('commit', '-qm', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const baseSha = commit('a.txt', 'base')
  return { repo, git, commit, baseSha }
}

/**
 * Sharded deps over 2 leased nodes: the tip selection `TIP`, a round-robin plan over the selection it is handed
 * (`plan` overrides), and real shard processes running the request's `--gate-cmd` (exactly what remote-gate runs on a
 * node) against STUB_WORKER_GATE in a scratch checkout.
 */
function shardedHarness(t: TestContext, plan?: (sel: readonly string[], k: number) => ShardPlan) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-request-run-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(join(dir, 'scripts', 'worker-gate.sh'), STUB_WORKER_GATE)
  chmodSync(join(dir, 'scripts', 'worker-gate.sh'), 0o755)
  const seen = {
    selection: [] as string[][],
    placed: 0,
    released: [] as string[],
    logs: [] as string[],
  }
  const nodes = [1, 2].map(i => ({ name: `n${i}`, host: `h${i}`, leaseId: `L${i}`, capacity: 4 }))
  // K = the planner's shard count (the check lane plans its K test shards with one capacity each).
  const roundRobin = (sel: readonly string[], k: number): ShardPlan => ({
    kind: 'planned',
    lane: 'residual',
    reason: 'test',
    files: sel.length,
    total: TIP.length,
    lists: Object.fromEntries(
      Array.from({ length: k }, (_, s) => [`${s + 1}/${k}`, sel.filter((_, i) => i % k === s)]),
    ),
    batches: [],
  })
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => {
      seen.placed += 1
      return { nodes, unplaced: [], demand: false }
    },
    heartbeat: () => () => {},
    release: n => void seen.released.push(n.leaseId),
    clearDemand: () => {},
    selectFiles: async (): Promise<GateSelection> => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'graph-scoped',
      files: TIP,
      total: 20,
      buildConsumers: ['tests/b0.test.ts'],
    }),
    planShards: async (_req, _caps, selection) => {
      seen.selection.push([...selection.files])
      const p = (plan ?? roundRobin)(selection.files, _caps.length)
      // As planSelection: the plan carries the selection's lane, reason and inventory size.
      const { lane, reason, total } = selection
      return p.kind === 'planned' ? { ...p, lane, reason, total } : p
    },
    shardArgv: (req, shard) => {
      const argv = remoteShardArgv(req, shard)
      return ['bash', '-c', `cd ${dir} && ${argv[argv.indexOf('--gate-cmd') + 1]}`]
    },
    log: m => void seen.logs.push(m),
  }
  const req = (shardRequest: ShardRequest): ShardedGateRequest => ({
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'batch',
    logPath: join(dir, `gate-${seen.selection.length}.log`),
    gateCmd: GATE,
    shardRequest,
    timingsPath: join(dir, 'timings.json'),
    priorityLane: 'landing',
    placeFirst: async () => assert.fail('2 nodes were leased at start: shard 1 is never placed'),
  })
  const record = () => {
    try {
      return readFileSync(join(dir, 'record'), 'utf8').trim().split('\n').sort()
    } catch {
      return []
    }
  }
  return { deps, req, seen, record }
}

test('a delta / attested residual with 2 eligible nodes splits the residual across both shards, exact cover', async t => {
  const h = shardedHarness(t)
  const residual: ShardRequest = { kind: 'residual', files: RESIDUAL }
  const r = await runShardedRemoteGate(h.req(residual), h.deps)
  assert.ok(r, 'the residual gate shards (it no longer drops to one node)')
  assert.deepEqual([r.ok, r.rc, r.host], [true, 0, 'sharded:n1+n2'])
  assert.deepEqual(
    h.seen.selection,
    [RESIDUAL],
    'the test shards plan the residual (build consumer included), never the whole tip selection',
  )
  const ran = h.record().map(l => l.replace(/ select=.*files=/, ' '))
  // `tests/b0` reads build/: the check-only shard (0/1) runs no test; the one test shard (1/1, prebuilds) runs all.
  assert.deepEqual(ran, [
    '0/1 ',
    '1/1 tests/b0.test.ts,tests/t1.test.ts,tests/t4.test.ts,tests/t6.test.ts',
  ])
  const files = ran.flatMap(l => l.split(' ')[1]!.split(',')).filter(Boolean)
  assert.deepEqual([...files].sort(), [...RESIDUAL].sort(), 'every residual file runs exactly once')
  const log = readFileSync(r.logPath, 'utf8')
  // `residual`, never `full`: a residual PASS still owes the post-merge full sweep (post-merge-full-sweep-mark).
  assert.match(
    log,
    /^\[sharded-gate\] FAST_LANE=residual selected=4\/20 \(4 residual of graph 8: /m,
  )
  assert.deepEqual(h.seen.released.sort(), ['L1', 'L2'])
})

test('makeDefaultGate hands a residual to the sharded gate as data; a 1-file residual stays on one node', async t => {
  withEnv(t, { KOVO_GATE_CACHE_BYPASS: '1', KOVO_MERGE_BATCH_GATE_CMD: undefined })
  const g = gitRepo(t)
  withEnv(t, { KOVO_STATE_DIR: join(g.repo, '.state') })
  const tipSha = g.commit('src/x.ts', 'tip')
  const h = shardedHarness(t)
  const pick = { action: 'place', local: false, host: 'w9', leaseId: 'L9' }
  const calls: ShardedGateRequest[] = []
  const singles: string[][] = []
  const gate = mb.makeDefaultGate(
    { repo: g.repo, base: 'main', remoteGate: 'auto', stateDir: join(g.repo, '.state') },
    {
      spawnSync: (_c: string, argv: string[]) => ({
        status: 0,
        stdout: argv[1] === 'pick' ? `${JSON.stringify(pick)}\n` : '',
      }),
      renewLease: () => {},
      runLogged: async (_c: string, a: string[]) => (singles.push(a), 0),
      fastImpactPlan: async () => ({
        kind: 'fast_impact_p0',
        tests: RESIDUAL,
        closure: 4,
        reason: 'p0',
      }),
      planned: plannedGate(async (req: ShardedGateRequest) => {
        calls.push(req)
        return runShardedRemoteGate(req, { ...h.deps, log: () => {} })
      }),
    },
  )
  const r = await gate({
    baseSha: g.baseSha,
    tipSha,
    label: 'lbl',
    hint: 'any',
    branches: ['agents/p0'],
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
  })
  assert.deepEqual([r.ok, r.host], [true, 'sharded:n1+n2'])
  assert.deepEqual(
    calls.map(c => c.shardRequest),
    [{ kind: 'residual', files: RESIDUAL }],
  )
  assert.deepEqual(singles, [], 'no single-node gate ran')
  // < 2 residual files: the same request runs on one node (`--shard 1/1 --shard-files-from`).
  const solo = await runShardedRemoteGate(
    h.req({ kind: 'residual', files: ['tests/t2.test.ts'] }),
    h.deps,
  )
  assert.equal(solo, null)
  assert.equal(h.seen.placed, 1, 'a 1-file residual leases no shard node')
})

test('a base-move re-gate shards: planRegate -> default gate -> every shard runs with KOVO_GATE_SELECT_BASE_REF', async t => {
  withEnv(t, { KOVO_GATE_CACHE_BYPASS: '1', KOVO_MERGE_BATCH_GATE_CMD: undefined })
  const g = gitRepo(t)
  const from = g.baseSha
  const to = g.commit('moved/m.ts', 'external') // a non-tooling base move: incremental
  const lines: string[] = []
  const plan = planRegate({
    reason: 'external_base_move',
    from,
    to,
    sameGroup: true,
    priorMs: 0,
    git: args => {
      const r = spawnSync('git', ['-C', g.repo, ...args], { encoding: 'utf8' })
      return { ok: r.status === 0, out: r.stdout.trim() }
    },
    tickets: () => [],
    say: l => void lines.push(l),
  })
  assert.deepEqual(plan.request, { kind: 'select_base', selectBaseRef: from })
  const tipSha = g.commit('src/y.ts', 'group')
  const h = shardedHarness(t)
  const singles: string[][] = []
  const pick = { action: 'place', local: false, host: 'w9', leaseId: 'L9' }
  let sharded = true
  const gate = mb.makeDefaultGate(
    {
      repo: g.repo,
      base: 'main',
      remoteGate: 'auto',
      stateDir: join(g.repo, '.state'),
      dryRun: true,
    },
    {
      spawnSync: (_c: string, argv: string[]) => ({
        status: 0,
        stdout: argv[1] === 'pick' ? `${JSON.stringify(pick)}\n` : '',
      }),
      renewLease: () => {},
      runLogged: async (_c: string, a: string[]) => (singles.push(a), 0),
      planned: plannedGate(async (req: ShardedGateRequest) =>
        sharded ? runShardedRemoteGate(req, { ...h.deps, log: () => {} }) : null,
      ),
    },
  )
  const req = { baseSha: to, tipSha, label: 'lbl', hint: 'any', priorityLane: 'landing' }
  const r = await gate({ ...req, shardRequest: plan.request })
  assert.deepEqual(
    [r.ok, r.host],
    [true, 'sharded:n1+n2'],
    'the re-gate no longer drops to one node',
  )
  assert.deepEqual(h.seen.selection, [TIP], 'a re-gate covers its own (base-ref) selection')
  const shards = h.record()
  assert.equal(shards.length, 2)
  for (const s of shards) assert.match(s, new RegExp(`^[01]/1 select=${from} full=0 `))
  // < 2 eligible nodes (the sharded gate declines): the same request runs on one node with the same env.
  sharded = false
  await gate({ ...req, shardRequest: plan.request })
  const cmd = singles[0]![singles[0]!.indexOf('--gate-cmd') + 1]
  assert.equal(cmd, `export KOVO_GATE_SELECT_BASE_REF='${from}'; ${GATE}`)
  await assert.rejects(
    gate({ ...req, shardRequest: undefined as never }),
    /shardRequest is off-contract/,
  )
})

test('an exact-cover mismatch fails closed: no shard spawns, a FAIL verdict, every lease released', async t => {
  const residual: ShardRequest = { kind: 'residual', files: RESIDUAL }
  for (const [name, plan] of [
    ['drops a residual file', (sel: readonly string[]) => sel.slice(1)],
    ['runs a file outside the residual', (sel: readonly string[]) => [...sel, 'tests/t0.test.ts']],
    ['runs a residual file twice', (sel: readonly string[]) => [...sel, sel[0]!]],
  ] as const) {
    const h = shardedHarness(t, (sel, k) => {
      const files = plan(sel)
      const lists: Record<string, readonly string[]> =
        k === 1 ? { '1/1': files } : { '1/2': files.slice(0, 2), '2/2': files.slice(2) }
      return {
        kind: 'planned',
        lane: 'residual',
        reason: 'x',
        files: 4,
        total: 8,
        lists,
        batches: [],
      }
    })
    const r = await runShardedRemoteGate(h.req(residual), h.deps)
    assert.ok(r, name)
    assert.deepEqual([r.ok, r.rc, r.unavailable], [false, 1, false], name)
    assert.match(
      readFileSync(r.logPath, 'utf8'),
      /\[sharded-gate\] FAIL: shard plan is not an exact disjoint cover/,
    )
    assert.deepEqual(h.record(), [], `${name}: no shard ran`)
    assert.deepEqual(h.seen.released.sort(), ['L1', 'L2'], name)
  }
  // A residual file the tip selection does not hold cannot be proven covered: single-node gate, nothing leased.
  const h = shardedHarness(t)
  const outside: ShardRequest = { kind: 'residual', files: [...RESIDUAL, 'tests/zz.test.ts'] }
  assert.equal(await runShardedRemoteGate(h.req(outside), h.deps), null)
  assert.equal(h.seen.placed, 0)
  assert.match(
    h.seen.logs.join('\n'),
    /1 residual file\(s\) outside the tip's graph selection \(tests\/zz\.test\.ts\)/,
  )
})
