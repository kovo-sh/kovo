/**
 * merge-train-local-pins-e42af462: with the pool registry parking `local`, merge-gate tip planning (sharded-gate
 * selection, tree-attestation required tests, FAST_IMPACT_P0 admission ports) and the post-merge full sweep run on a
 * pool node (`pool-scheduler.mjs pick --exclude-node local` + `remote-gate` at the tip), never in a local tip
 * worktree; with no node placeable the plan misses / falls back and the sweep is ledgered `unplaced` (still owed).
 * Real processes: the real scheduler over loopback ssh / scp shims (zero network), the real sweep runner CLI.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { planFastImpactInTip } from '../scripts/lib/post-merge-full-sweep.mts'
import { requiredGateTests } from '../scripts/lib/pre-enqueue-tree-attestation.mts'
import { DEFAULT_GATE_CMD } from '../scripts/lib/merge-batch-landing.mts'
import {
  defaultShardedGateDeps,
  planOnPoolTip,
  runShardedRemoteGate,
  tipExecutor,
  type ShardedGateDeps,
} from '../scripts/lib/remote-sharded-gate.mts'
import { probeFixture, IDLE_PROBE, HALF_LOADED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(REPO_ROOT, 'scripts/lib/post-merge-full-sweep.mts')
const NODE = 'kovo-worker-1'
const LOCAL_DISABLED = JSON.stringify([{ name: 'local', disabled: true }, { name: NODE }])
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** A merge host, not a CI runner: a runner's `CI=true` / `KOVO_POOL_OFF=1` would turn the pool off (`poolOffByEnv`). */
const POOL_ON = { CI: '', KOVO_POOL_OFF: '' }
/** The stub `--print-plan` answer: a graph lane over `scoped`. */
const planOf = (scoped: readonly string[]) => ({
  mode: 'graph',
  reason: 'stub',
  fastTestMode: 'scoped',
  scopedTestFiles: scoped,
})
const INVENTORY = { ok: true, shardFiles: ['tests/a.test.ts', 'tests/b.test.ts'] }

/**
 * The merge host's repo (base -> tip; `scripts/lib` links this checkout's real modules, stub worker-gate /
 * run-fast-tests log where they ran), the node's clone, and the env of a host whose registry parks `local`.
 */
function fixture(
  t: TestContext,
  o: {
    /** The node's probe line (null = offline). */
    readonly probe: string | null
    /** The tip's `--print-plan` graph selection; `crash`: the plan step dies without an answer. */
    readonly plan?: readonly string[] | 'crash'
  },
) {
  const plan = o.plan ?? ['tests/a.test.ts']
  const printPlan =
    plan === 'crash'
      ? `echo 'print-plan: boom' >&2; exit 3`
      : `echo '${JSON.stringify(planOf(plan))}'`
  const dir = mkdtempSync(join(tmpdir(), 'kovo-local-pins-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'host-repo')
  const ran = join(dir, 'ran.log')
  const sshLog = join(dir, 'ssh.log')
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } }).trim()
  const put = (rel: string, body: string, mode = 0o644) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
    chmodSync(join(repo, rel), mode)
  }
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  symlinkSync(join(REPO_ROOT, 'scripts', 'lib'), join(repo, 'scripts', 'lib'))
  const where = `echo "$PWD $(git rev-parse HEAD) \${KOVO_MERGE_BATCH_TIP:-} \${KOVO_GATE_BASE_REF:-}" >> '${ran}'`
  put(
    'scripts/worker-gate.sh',
    `#!/usr/bin/env bash\n${where}\ncase "$1" in\n` +
      `  --print-plan) ${printPlan} ;;\n  --print-build-consumers) cat >/dev/null ;;\nesac\n`,
    0o755,
  )
  put(
    'scripts/run-fast-tests.sh',
    `#!/usr/bin/env bash\necho '${JSON.stringify(INVENTORY)}'\n`,
    0o755,
  )
  put('scripts/kernel-manifest.json', '{"version":1,"files":["src/server/kernel/k.ts"]}\n')
  put('src/server/kernel/k.ts', 'export const k = 1\n')
  for (const f of [
    'a',
    'b',
    'kernel-parity-pin',
    'merge-infra-verdict-guard',
    'sys-contract-canary',
  ])
    put(`tests/${f}.test.ts`, `// ${f}\n`)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-qm', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  put('tests/a.test.ts', '// a changed\n')
  git(repo, 'commit', '-qam', 'tip')
  const tip = git(repo, 'rev-parse', 'HEAD')
  const remoteHome = join(dir, 'node-home')
  mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
  git(dir, 'clone', '-q', repo, join(remoteHome, 'guardian-lab', 'repo'))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const strip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  writeFileSync(
    join(bin, 'ssh'),
    // remote-gate sends its script on stdin (`ssh <host> sh -s`); other ssh calls carry a short argv script.
    `#!/usr/bin/env bash\nset -euo pipefail\n${strip}\nshift; SCRIPT="$*"\n` +
      `if [[ "$SCRIPT" == "sh -s" ]]; then IN='${dir}/ssh-stdin.'$$; cat > "$IN"\n` +
      `  if grep -q "remote_worktree add" "$IN"; then echo gate >> '${sshLog}'; fi\n` +
      `  HOME='${remoteHome}' exec /bin/sh -s < "$IN"; fi\n` +
      `HOME='${remoteHome}' /bin/sh -c "$SCRIPT"\n`,
  )
  writeFileSync(
    join(bin, 'scp'),
    `#!/usr/bin/env bash\nset -euo pipefail\n${strip}\ncp "\${1#*:}" "\${2#*:}"\n`,
  )
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  const state = join(dir, 'state')
  mkdirSync(state)
  const env: Record<string, string> = {
    ...GIT_ENV,
    ...POOL_ON,
    KOVO_COMPUTE_POOL: LOCAL_DISABLED,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({
      local: HALF_LOADED_PROBE,
      [NODE]: o.probe,
    }),
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
  }
  mkdirSync(env.KOVO_TMPDIR!)
  const lines = (f: string) => (existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n') : [])
  return {
    dir,
    repo,
    base,
    tip,
    state,
    env,
    git,
    ran: () => lines(ran),
    sshRuns: () => lines(sshLog),
  }
}
type Fixture = ReturnType<typeof fixture>

/** Run `fn` with `fx.env` over process.env (in-process callers read the registry / scheduler env from it). */
async function withEnv<T>(
  t: TestContext,
  env: Record<string, string>,
  fn: () => Promise<T>,
): Promise<T> {
  const saved = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]))
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
  Object.assign(process.env, env)
  return fn()
}

/** Every stub run happened in a pool node's tip checkout (never the host repo or a host plan worktree). */
function assertRanOnNode(fx: Fixture, rows: readonly string[]) {
  assert.ok(rows.length > 0, 'the plan ran nowhere')
  for (const row of rows) {
    const [cwd, head, tipEnv, baseEnv] = row.split(' ')
    assert.ok(!cwd!.startsWith(fx.repo), `ran in the host repo: ${cwd}`)
    assert.ok(
      !/kovo-(sharded-gate-plan|tree-attest)-/.test(cwd!),
      `ran in a host plan worktree: ${cwd}`,
    )
    assert.equal(head, fx.tip, 'the node checkout is at the tip')
    assert.equal(tipEnv, fx.tip)
    assert.equal(baseEnv, fx.base)
  }
}

const gateReq = (fx: Fixture) => ({
  repo: fx.repo,
  baseSha: fx.base,
  tipSha: fx.tip,
  baseRef: 'main',
  label: 'batch',
  logPath: join(fx.dir, 'gate.log'),
  gateCmd: 'unused',
  timingsPath: join(fx.dir, 'timings.json'),
  priorityLane: 'landing' as const,
  shardRequest: DEFAULT_SHARD_REQUEST,
  placeFirst: () => Promise.reject(new Error('unused')),
})

test('executor: the registry decides; an unreadable registry is unplaced (never local)', () => {
  assert.equal(
    tipExecutor({ ...process.env, ...POOL_ON, KOVO_COMPUTE_POOL: LOCAL_DISABLED }).kind,
    'pool',
  )
  assert.equal(
    tipExecutor({ ...process.env, ...POOL_ON, KOVO_COMPUTE_POOL: `local,${NODE}` }).kind,
    'local',
  )
  assert.equal(
    tipExecutor({ ...process.env, ...POOL_ON, KOVO_COMPUTE_POOL: '{"nodes": 3}' }).kind,
    'unplaced',
  )
})

test('local disabled: sharded-gate selection + tree-attestation plan run on the pool node at the tip', async t => {
  const fx = fixture(t, { probe: IDLE_PROBE })
  const [selection, required] = await withEnv(t, fx.env, async () => [
    await defaultShardedGateDeps().selectFiles(gateReq(fx)),
    await requiredGateTests({ ...gateReq(fx), git: () => ({ ok: true, out: '' }) }),
  ])
  assert.deepEqual(selection, {
    kind: 'selected',
    lane: 'graph',
    reason: 'stub',
    files: ['tests/a.test.ts'],
    total: 2,
    buildConsumers: [],
  })
  assert.deepEqual(required, {
    ok: true,
    lane: 'scoped',
    tests: ['tests/a.test.ts'],
    reason: 'plan mode=graph fast=scoped',
  })
  assertRanOnNode(fx, fx.ran())
  assert.equal(fx.sshRuns().length, 2, 'one remote-gate run per plan')
})

test('local disabled: FAST_IMPACT_P0 admission ports on the pool node decide as the local checkout would', async t => {
  const fx = fixture(t, { probe: IDLE_PROBE })
  writeFileSync(
    join(fx.state, 'merge-train-queue.json'),
    JSON.stringify({
      schema: 'kovo.merge-train-queue/v1',
      entries: [{ branch: 'agents/p0', priority: 'critical', sha: 'x', state: 'in_flight' }],
    }),
  )
  const req = { repo: fx.repo, baseSha: fx.base, tipSha: fx.tip, branches: ['agents/p0'] }
  const local = await withEnv(t, { ...fx.env, KOVO_COMPUTE_POOL: `local,${NODE}` }, () =>
    planFastImpactInTip(req),
  )
  assert.equal(fx.sshRuns().length, 0, 'local enabled: no node run')
  const pooled = await withEnv(t, fx.env, () => planFastImpactInTip(req))
  assert.equal(fx.sshRuns().length, 1, 'local disabled: the ports ran on the node')
  assert.deepEqual(pooled, local)
  assert.equal(pooled.kind, 'fast_impact_p0', JSON.stringify(pooled))
})

test('local disabled, no node placeable: the gate plan defers to shard 1, the attestation plan misses, nothing runs', async t => {
  const fx = fixture(t, { probe: null })
  const [selection, required] = await withEnv(t, fx.env, async () => [
    await defaultShardedGateDeps().selectFiles(gateReq(fx)),
    await requiredGateTests({ ...gateReq(fx), git: () => ({ ok: true, out: '' }) }),
  ])
  // An offline node is a pool-headroom capacity wait (`nodes_unavailable`): shard 1's own placement decides.
  assert.equal(selection.kind, 'deferred')
  assert.match(
    String((selection as { reason: string }).reason),
    /^pool gate plan: pick: nodes_unavailable/,
  )
  assert.equal(required.ok, false)
  assert.match(String((required as { reason: string }).reason), /^pool_plan_failed:pick:/)
  assert.deepEqual(fx.ran(), [])
  assert.deepEqual(fx.sshRuns(), [])
})

test('local disabled: a pool plan needs both a clean exit and a readable answer', async t => {
  const fx = fixture(t, { probe: IDLE_PROBE })
  const req = gateReq(fx)
  await withEnv(t, fx.env, async () => {
    for (const [cmd, reason] of [
      [`echo 'KOVO_TIP_PLAN {}'; exit 75`, /infra fault/],
      ['echo no-answer', /exited 0 without a verdict/],
      [`echo 'KOVO_TIP_PLAN {'`, /plan line unreadable/],
    ] as const) {
      const plan = await planOnPoolTip({ ...req, cmd })
      assert.equal(plan.kind, 'failed')
      assert.match(plan.reason, reason)
    }
  })
  assert.equal(fx.sshRuns().length, 3)
})

/** Load 64 on 64 cores: no merge-gate headroom, the plan pick waits (`pool_saturated`, a capacity cause). */
const GATE_SATURATED_PROBE = '64.00 64.00 64 268435456 268435456 1 1 1 0'

/** A fake shard: passes its head with the worker-gate summary lines the aggregator reads. */
const SHARD_JS = `
const [spec, files] = process.argv.slice(1)
console.log('worker-gate shard: ' + spec + ' (static/tsc/unwired run only on shard 1)')
console.log('Fast-test summary (0.1s): ' + files + '/' + files + ' files passed, 0 failed ' +
  '(1/1 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)')
console.log('worker-gate: PASS (1s)')
`

/**
 * The production sharded gate over the real pool plan path (pick + `remote-gate` on the node over the ssh shim):
 * the busy pool leases no shard node at start (one more online node may free later), `placeFirst` hands back the
 * node the single-node gate's own pick placed, and shards are fake-shard processes; every file heads shard 1.
 */
async function poolGate(t: TestContext, fx: Fixture) {
  const logs: string[] = []
  const released: string[] = []
  const caps: number[][] = []
  let firstCalls = 0
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({ nodes: [], unplaced: [NODE, 'kovo-worker-2'], demand: false }),
    attachNode: async () => ({ node: null, demand: false }),
    attachPollMs: async () => 10,
    clearDemand: () => {},
    sleep: async () => {},
    release: n => void released.push(n.name),
    heartbeat: () => () => {},
    planShards: async (_req, capacities, selection) => {
      caps.push([...capacities])
      const lists = Object.fromEntries(
        capacities.map((_, i) => [`${i + 1}/${capacities.length}`, i === 0 ? selection.files : []]),
      )
      const n = selection.files.length
      return {
        kind: 'planned',
        lane: selection.lane,
        reason: 'stub',
        files: n,
        total: n,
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
    log: m => void logs.push(m),
  }
  const req = {
    ...gateReq(fx),
    gateCmd: DEFAULT_GATE_CMD,
    placeFirst: async () => {
      firstCalls++
      return { kind: 'remote' as const, node: { name: NODE, host: NODE, leaseId: '', capacity: 4 } }
    },
  }
  const r = await withEnv(t, fx.env, () => runShardedRemoteGate(req, deps))
  return { r, logs: logs.join('\n'), released, caps, firstCalls: () => firstCalls }
}

test("pool_saturated gate plan: planned on shard 1's node, the gate still shards (shard 1 + a late-join slot)", async t => {
  const fx = fixture(t, {
    probe: GATE_SATURATED_PROBE,
    plan: ['tests/a.test.ts', 'tests/b.test.ts'],
  })
  const g = await poolGate(t, fx)
  assert.deepEqual([g.r?.ok, g.r?.rc, g.r?.unavailable], [true, 0, false], g.logs)
  assert.equal(g.firstCalls(), 1, 'shard 1 placed once, before the lane')
  assert.match(
    g.logs,
    /gate plan for batch deferred to shard 1 \(kovo-worker-1\): pool gate plan: pick: pool_saturated/,
  )
  assert.match(
    g.logs,
    /sharded gate for batch: FAST_LANE=graph selected=2\/2 .* -> 1\/2@kovo-worker-1=2 \+ 2\/2 late-joins/,
  )
  assert.doesNotMatch(g.logs, /sharded gate skipped|single-node gate/)
  assert.deepEqual(
    g.caps.map(c => c.length),
    [2],
    'K = shard 1 + one late-join slot',
  )
  assertRanOnNode(fx, fx.ran())
  assert.equal(
    fx.sshRuns().length,
    1,
    'one remote-gate run: the plan on the held shard 1 node (no second pick)',
  )
  assert.deepEqual(g.released, [NODE])
})

test("pool_saturated gate plan that crashes on shard 1's node: the single-node gate runs (fail closed)", async t => {
  const fx = fixture(t, { probe: GATE_SATURATED_PROBE, plan: 'crash' })
  const g = await poolGate(t, fx)
  assert.equal(g.r, null)
  assert.equal(g.firstCalls(), 1)
  assert.match(
    g.logs,
    /sharded gate skipped for batch \(gate plan unreadable [^\n]*\); single-node gate/,
  )
  assert.deepEqual(g.caps, [], 'no shard plan')
  assert.deepEqual(g.released, [NODE], 'shard 1 released for the single-node gate')
})

test('a faulted (non-capacity) pool plan pick still falls back without placing shard 1', async t => {
  const fx = fixture(t, { probe: IDLE_PROBE })
  const draining = JSON.stringify([
    { name: 'local', disabled: true },
    { name: NODE, state: 'draining' },
  ])
  const g = await poolGate(t, { ...fx, env: { ...fx.env, KOVO_COMPUTE_POOL: draining } })
  assert.equal(g.r, null)
  assert.equal(g.firstCalls(), 0)
  assert.match(
    g.logs,
    /sharded gate skipped for batch \(pool gate plan: pick: no_eligible_node\); single-node gate/,
  )
  assert.deepEqual(fx.sshRuns(), [])
})

/** The real sweep runner owing a sweep of the tip (local `main` at the tip). */
function sweep(fx: Fixture) {
  fx.git(fx.repo, 'update-ref', 'refs/heads/main', fx.tip)
  const row = { at: new Date().toISOString(), sha: fx.tip, event: 'scheduled', base: 'main' }
  writeFileSync(join(fx.state, 'post-merge-full-sweep.jsonl'), `${JSON.stringify(row)}\n`)
  const swept = join(fx.dir, 'swept.log')
  const cmd = `echo "$PWD $(git rev-parse HEAD) $KOVO_GATE_BASE_REF $KOVO_MERGE_STREAM_BASE" >> '${swept}'`
  const r = spawnSync(
    process.execPath,
    [RUNNER, 'run', '--repo', fx.repo, '--base', 'main', '--state-dir', fx.state],
    {
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, ...fx.env, KOVO_POST_MERGE_SWEEP_CMD: cmd },
    },
  )
  const ledger = readFileSync(join(fx.state, 'post-merge-full-sweep.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as { event: string; sha: string; detail?: string })
  const ran = existsSync(swept) ? readFileSync(swept, 'utf8').trim().split('\n') : []
  return { r, ledger, ran }
}

test('local disabled: the post-merge full sweep runs on the pool node and settles the obligation', t => {
  const fx = fixture(t, { probe: IDLE_PROBE })
  const { r, ledger, ran } = sweep(fx)
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(
    ledger.map(e => e.event),
    ['scheduled', 'started', 'passed'],
  )
  assert.equal(ran.length, 1, r.stderr)
  const [cwd, head, gateBase, streamBase] = ran[0]!.split(' ')
  assert.ok(
    !cwd!.startsWith(fx.repo) && !cwd!.includes('kovo-post-merge-sweep-'),
    `swept on host: ${cwd}`,
  )
  assert.deepEqual([head, gateBase, streamBase], [fx.tip, fx.tip, 'main'])
})

test('local disabled, no node placeable: the sweep is ledgered unplaced, stays owed, and runs nowhere', t => {
  const fx = fixture(t, { probe: null })
  const { r, ledger, ran } = sweep(fx)
  assert.equal(r.status, 75, r.stderr)
  assert.deepEqual(
    ledger.map(e => e.event),
    ['scheduled', 'started', 'unplaced'],
  )
  assert.match(ledger.at(-1)!.detail!, /^pick:/)
  assert.match(r.stderr, /POST_MERGE_FULL_SWEEP_UNPLACED/)
  assert.deepEqual(ran, [])
  assert.deepEqual(fx.sshRuns(), [])
})
