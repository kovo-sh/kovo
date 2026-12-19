/**
 * Track C, hermetic, < 5s:
 *   1. sharded-gate check lane: with a build consumer and >= 2 held nodes, worker-gate's check-only role (`--shard 0/K`, no files, no
 *      `--shard-batches`) runs on the freest node and K = N-1 `--shard k/K --shard-role tests` shards run the whole
 *      selection (build consumers on test shard 1, which prebuilds); the gate passes only when the check shard PASSes
 *      and the test shards exactly cover the selection (the check node's tail rejoin: sharded-gate-check-node-rejoin);
 *   2. remote-bundle-fetch: the shared build/ links for a verified ancestor stamp with no build-input change since,
 *      and fails closed (rebuild) on an input change, an unknown / non-ancestor commit, or a malformed stamp;
 *   3. dynamic-test-slots: a merge-gate shard child keeps its reserved cores under host-wide non-gate CPU pressure.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  checkLaneProblems,
  decideCheckLane,
  freestFirst,
  shardSlot,
  type CheckLane,
  type ShardRan,
} from '../scripts/lib/sharded-gate-check-lane.mts'
import { DEFAULT_GATE_CMD } from '../scripts/lib/merge-batch-landing.mts'
import {
  runShardedRemoteGate,
  shardGateCmd,
  type ShardPlan,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { remoteSharedBuildLinkLines } from '../scripts/lib/remote-bundle-fetch.mts'
import {
  CPU_SAMPLE_MS,
  createLiveSlotGovernor,
  gateShardReservedCores,
  type CpuProbe,
  type CpuTimes,
} from '../scripts/lib/dynamic-test-slots.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = (t: TestContext, name: string) => {
  const d = mkdtempSync(join(tmpdir(), `kovo-check-lane-${name}-`))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

// --- 1. check lane --------------------------------------------------------------------------------------------------

const CONSUMER = 'tests/ui/b0.test.ts'
const SELECTION = [CONSUMER, ...Array.from({ length: 6 }, (_, i) => `tests/t${i}.test.ts`)]

/** worker-gate stand-in: records spec / head / batch token / prebuild skip, prints the shard verdict contract. */
const STUB_GATE = `#!/usr/bin/env bash
spec=; files=; tok=none; role=none
while [ $# -gt 0 ]; do
  case "$1" in --shard) spec=$2; shift 2;; --shard-files) files=$2; shift 2;; --shard-batches) tok=$2; shift 2;;
    --shard-role) role=$2; shift 2;; *) shift;; esac
done
n=$(printf '%s' "$files" | tr ',' '\\n' | grep -c .)
printf '%s role=%s skip=%s tok=%s files=%s\\n' "$spec" "$role" "\${KOVO_GATE_SKIP_PREBUILD:-0}" "$tok" "$files" \
  >>"$(dirname "$0")/../record"
echo "worker-gate shard: $spec (role stub)"
if [ "\${spec%%/*}" = 0 ] && [ -f "$(dirname "$0")/../fail-check" ]; then
  echo "worker-gate: FAILED_PHASES=tsc"; echo ""; echo "worker-gate: FAIL (1s)"; exit 1
fi
echo "Fast-test summary (1.0s): $n/$n files passed, 0 failed (1/1 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)"
echo "  PASS         1.0s  fast behavioral suites / quarantine / orphan check"
echo ""
echo "worker-gate: PASS (1s)"
`

/** 3 held nodes (n2 the freest), real shard processes running each shard's gate command against STUB_GATE. */
function harness(t: TestContext) {
  const dir = scratch(t, 'gate')
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(join(dir, 'scripts', 'worker-gate.sh'), STUB_GATE)
  chmodSync(join(dir, 'scripts', 'worker-gate.sh'), 0o755)
  const nodes = [
    { name: 'n1', host: 'h1', leaseId: 'L1', capacity: 4 },
    { name: 'n2', host: 'h2', leaseId: 'L2', capacity: 9 },
    { name: 'n3', host: 'h3', leaseId: 'L3', capacity: 6 },
  ]
  const planned: { caps: number[]; files: string[] }[] = []
  const placed: string[] = []
  const deps: ShardedGateDeps = {
    placeNodes: async () => ({ nodes: [...nodes], unplaced: [], demand: false }),
    attachNode: async () => ({ node: null, demand: false }),
    attachPollMs: async () => 1_000,
    clearDemand: () => {},
    sleep: async () => {},
    now: () => Date.now(),
    release: () => {},
    heartbeat: () => () => {},
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'full',
      reason: 'test',
      files: SELECTION,
      total: SELECTION.length,
      buildConsumers: [CONSUMER],
    }),
    // Round-robin over the K shards it is asked for (no tail batches: the stub gate pulls none).
    planShards: async (_req, caps, sel): Promise<ShardPlan> => {
      planned.push({ caps: [...caps], files: [...sel.files] })
      const k = caps.length
      const lists = Object.fromEntries(
        caps.map((_, s) => [`${s + 1}/${k}`, sel.files.filter((_, i) => i % k === s)]),
      )
      return {
        kind: 'planned',
        lane: sel.lane,
        reason: sel.reason,
        files: sel.files.length,
        total: sel.total,
        lists,
        batches: [],
      }
    },
    shardArgv: (req, shard) => {
      placed.push(`${shard.spec}@${shard.node.name}`)
      return ['bash', '-c', `cd ${dir} && ${shardGateCmd(req, shard)}`]
    },
    spawnShard: (argv, logPath) => {
      const r = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8' })
      writeFileSync(logPath, `${r.stdout}${r.stderr}`)
      return { done: Promise.resolve(r.status ?? 1), cancel: () => {} }
    },
    deliverBatch: async () => true,
    log: () => {},
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'batch',
    logPath: join(dir, 'gate.log'),
    gateCmd: DEFAULT_GATE_CMD,
    shardRequest: DEFAULT_SHARD_REQUEST,
    timingsPath: join(dir, 'timings.json'),
    priorityLane: 'landing',
    placeFirst: async () => assert.fail('3 nodes were leased at start'),
  }
  const record = () =>
    existsSync(join(dir, 'record'))
      ? readFileSync(join(dir, 'record'), 'utf8').trim().split('\n').sort()
      : []
  return { dir, deps, req, planned, placed, record }
}

test('check lane: --shard 0/K on the freest node runs checks only; K --shard-role tests shards cover the selection', async t => {
  const h = harness(t)
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.ok(r)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.deepEqual([r.ok, r.rc, r.unavailable], [true, 0, false], log)
  assert.deepEqual(
    h.placed,
    ['0/2@n2', '1/2@n1', '2/2@n3'],
    'the freest node (capacity 9) hosts the 0/K check shard',
  )
  assert.deepEqual(
    h.planned,
    [{ caps: [4, 6], files: SELECTION }],
    'K=2 test shards plan the whole selection',
  )
  const rows = h.record()
  assert.equal(
    rows[0],
    '0/2 role=none skip=0 tok=none files=',
    'check shard: no files, no tail token, prebuilds',
  )
  assert.match(rows[1], /^1\/2 role=tests skip=0 tok=[0-9a-f]+-2 files=tests\/ui\/b0\.test\.ts,/)
  assert.match(rows[2], /^2\/2 role=tests skip=1 tok=[0-9a-f]+-3 files=tests\/t\d/)
  const ran = rows.slice(1).flatMap(row => row.split('files=')[1].split(','))
  assert.deepEqual(ran.sort(), [...SELECTION].sort(), 'the test shards run every file exactly once')
  assert.match(log, /^\[sharded-gate\] CHECK_LANE=dedicated$/m)
  // No queued batch when the check shard PASSes: its node does not rejoin the tail (no `3/3` slot spawns).
  assert.match(log, /^\[sharded-gate\] SHARD_GATE_WIDEN_STOP joined=0\/1 queued_ms=0 next_ms=0 /m)
  assert.doesNotMatch(log, /SHARD_GATE_LATE_JOIN/)
  assert.match(log, /^\[sharded-gate\] PASS$/m)
})

test('check lane FAIL fails the gate closed (conclusive FAIL, siblings cancelled)', async t => {
  const h = harness(t)
  writeFileSync(join(h.dir, 'fail-check'), '')
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.ok(r)
  assert.deepEqual([r.ok, r.unavailable], [false, false])
  assert.match(
    readFileSync(h.req.logPath, 'utf8'),
    /\[sharded-gate\] FAIL: shard 0\/2 @ n2 exited 1/,
  )
})

test('checkLaneProblems: PASS + exact test cover is sound; a failed, batch-pulling or dropped-file run is not', () => {
  const lane: CheckLane = { kind: 'dedicated' }
  const pass = 'worker-gate shard: 0/2\nworker-gate: PASS (4s)\n'
  const verify = (all: readonly string[], shards: readonly (readonly string[])[]) => {
    const ran = shards.flat()
    const missing = all.filter(f => !ran.includes(f))
    const duplicated = ran.filter((f, i) => ran.indexOf(f) !== i)
    const extraneous = ran.filter(f => !all.includes(f))
    return {
      ok: missing.length + duplicated.length + extraneous.length === 0,
      missing,
      duplicated,
      extraneous,
    }
  }
  const ok: ShardRan[] = [
    { spec: '0/2', head: [], batches: [], output: pass },
    { spec: '1/2', head: SELECTION.slice(0, 3), batches: [SELECTION.slice(5)], output: pass },
    { spec: '2/2', head: SELECTION.slice(3, 5), batches: [], output: pass },
  ]
  assert.deepEqual(checkLaneProblems(lane, SELECTION, ok, verify), [])
  const failed = [{ ...ok[0], output: 'worker-gate: FAIL (4s)\n' }, ...ok.slice(1)]
  assert.match(
    checkLaneProblems(lane, SELECTION, failed, verify).join('\n'),
    /no worker-gate PASS verdict/,
  )
  const pulled = [{ ...ok[0], batches: [['tests/t5.test.ts']] }, ok[1], { ...ok[2] }]
  assert.match(checkLaneProblems(lane, SELECTION, pulled, verify).join('\n'), /pulled 1 test batch/)
  const tested = [{ ...ok[0], head: [CONSUMER] }, ...ok.slice(1)]
  assert.match(
    checkLaneProblems(lane, SELECTION, tested, verify).join('\n'),
    /ran 1 test file\(s\)/,
  )
  const dropped = [ok[0], { ...ok[1], batches: [] }, ok[2]]
  assert.match(
    checkLaneProblems(lane, SELECTION, dropped, verify).join('\n'),
    /test shards are not an exact cover of the test selection \(missing=2,/,
  )
  assert.deepEqual(
    checkLaneProblems({ kind: 'shared', reason: 'x' }, SELECTION, dropped, verify),
    [],
  )
  assert.deepEqual(decideCheckLane([CONSUMER], 3), { kind: 'dedicated' })
  assert.deepEqual(decideCheckLane([], 3), { kind: 'shared', reason: 'no_build_consumer' })
  assert.deepEqual(decideCheckLane([CONSUMER], 1), { kind: 'shared', reason: 'one_held_node' })
  const nodes = [{ capacity: 2 }, { capacity: 5 }, { capacity: 5 }]
  freestFirst(nodes)
  assert.deepEqual(
    nodes.map(n => n.capacity),
    [5, 2, 5],
  )
})

test('shardGateCmd: the 0/K check shard and --shard-role tests shards match worker-gate-roles.sh', () => {
  const dedicated: CheckLane = { kind: 'dedicated' }
  const shared: CheckLane = { kind: 'shared', reason: 'one_held_node' }
  assert.deepEqual(
    [0, 1, 2].map(i => shardSlot(dedicated, i, 3)),
    [
      { spec: '0/2', role: 'checks' },
      { spec: '1/2', role: 'tests' },
      { spec: '2/2', role: 'tests' },
    ],
  )
  assert.deepEqual(shardSlot(shared, 0, 2), { spec: '1/2', role: 'shared' })
  const node = { name: 'n', host: 'h', leaseId: 'L', capacity: 1 }
  const req = {
    gateCmd: 'G',
    priorityLane: 'landing' as const,
    shardRequest: DEFAULT_SHARD_REQUEST,
  }
  const cmd = (
    spec: string,
    role: 'checks' | 'tests' | 'shared',
    files: string[],
    token: string | null,
  ) => shardGateCmd(req, { node, spec, role, logPath: '', files, token })
  const pre = 'KOVO_GATE_SHARD_CHILD=1 KOVO_GATE_SHARD_NODES=0 G'
  assert.equal(
    cmd('0/2', 'checks', [], null),
    `${pre} --shard 0/2`,
    'check-only: no files, no batches, prebuilds',
  )
  assert.equal(
    cmd('1/2', 'tests', [CONSUMER], 't-2'),
    `${pre} --shard 1/2 --shard-role tests --shard-files ${CONSUMER} --shard-batches t-2`,
  )
  assert.equal(
    cmd('2/2', 'tests', ['tests/t1.test.ts'], 't-3'),
    `KOVO_GATE_SKIP_PREBUILD=1 ${pre} --shard 2/2 --shard-role tests --shard-files tests/t1.test.ts --shard-batches t-3`,
  )
  assert.equal(
    cmd('1/2', 'shared', ['tests/t1.test.ts'], 't-1'),
    `${pre} --shard 1/2 --shard-files tests/t1.test.ts --shard-batches t-1`,
    'the shared layout keeps the legacy 1/N lead (no role flag)',
  )
})

// --- 2. ancestor-stamped build/ reuse --------------------------------------------------------------------------------

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}

test('shared build/ links for a verified clean ancestor stamp, rebuilds on any other stamp', t => {
  const dir = scratch(t, 'build')
  const wt = join(dir, 'wt')
  mkdirSync(wt)
  // One shell for the whole history: main = src/a.ts (stampOld) -> docs/x.md (docsOnly) -> src/b.ts (srcTip); side
  // branches off stampOld (sibling: never an ancestor of main).
  const setup = `set -eu; cd "$1"; git init -q --template= -b main
c() { mkdir -p "$(dirname "$1")"; echo "$1" >"$1"; git add -A; git commit -qm "$1"; git rev-parse HEAD; }
c src/a.ts; c docs/x.md; git checkout -q -b side HEAD~1; c docs/side.md; git checkout -q main; c src/b.ts`
  const shas = execFileSync('sh', ['-c', setup, 'sh', wt], { env: GIT_ENV, encoding: 'utf8' })
    .trim()
    .split('\n')
  const [stampOld, docsOnly, sibling, srcTip] = shas
  const repo = join(dir, 'remote')
  const run = (stamp: string, sha: string) => {
    rmSync(repo, { recursive: true, force: true })
    mkdirSync(join(repo, 'build', 'server'), { recursive: true })
    mkdirSync(join(repo, 'build', 'client'))
    writeFileSync(join(repo, 'build', 'server', 'server.js'), '//\n')
    writeFileSync(join(repo, 'build', '.kovo-build-sha'), `${stamp}\n`)
    rmSync(join(wt, 'build'), { force: true })
    const script = ['set -eu', ...remoteSharedBuildLinkLines()].join('\n')
    const r = spawnSync('sh', ['-c', script], {
      env: { ...process.env, REMOTE_REPO: repo, WT: wt, SHA: sha },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    const linked = existsSync(join(wt, 'build')) && lstatSync(join(wt, 'build')).isSymbolicLink()
    assert.match(r.stdout, linked ? /^BUILD_REUSE=linked /m : /^BUILD_REUSE=rebuild /m)
    return linked
  }
  assert.equal(run(docsOnly, docsOnly), true, 'stamp == SHA')
  assert.equal(run(stampOld, docsOnly), true, 'verified ancestor, no build input since: reuse')
  assert.equal(run(stampOld, srcTip), false, 'ancestor but src/ changed since: rebuild')
  assert.equal(run(sibling, docsOnly), false, 'not an ancestor: rebuild')
  assert.equal(run('f'.repeat(40), docsOnly), false, 'unknown commit: rebuild')
  assert.equal(run(`${stampOld.slice(0, 12)}-dirty`, docsOnly), false, 'malformed stamp: rebuild')
})

// --- 3. reserved-core floor ------------------------------------------------------------------------------------------

/** 32 cores, 30 of them busy with non-gate work every window. */
function noisyHost(reserved: number): CpuProbe {
  let at = 0
  let times: CpuTimes = { busy: 0, total: 0 }
  return {
    cores: () => 32,
    cpuTimes: () => {
      at += CPU_SAMPLE_MS
      times = { busy: times.busy + 3000, total: times.total + 3200 }
      return times
    },
    load1: () => 30,
    now: () => at,
    reservedCores: () => reserved,
  }
}

test('a merge-gate shard keeps its reserved cores under host-wide non-gate CPU pressure', () => {
  const reserved = gateShardReservedCores({ KOVO_GATE_SHARD_CHILD: '1' })
  assert.ok(reserved > 2, `merge-gate reserves more than the 2-slot floor (${reserved})`)
  assert.equal(gateShardReservedCores({}), 0)
  assert.throws(
    () => gateShardReservedCores({ KOVO_GATE_SHARD_CHILD: 'yes' }),
    /illegal KOVO_GATE_SHARD_CHILD/,
  )
  const gate = createLiveSlotGovernor(16, noisyHost(reserved))
  const other = createLiveSlotGovernor(16, noisyHost(0))
  for (let i = 0; i < 4; i++) {
    const g = gate(0)
    const o = other(0)
    assert.equal(g.slots, Math.min(16, reserved), JSON.stringify(g))
    assert.equal(o.slots, 2, `no reservation: the live clamp floor (${JSON.stringify(o)})`)
  }
  assert.equal(createLiveSlotGovernor(3, noisyHost(reserved))(0).slots, 3, 'never above requested')
  // Real CLI process as a shard child: the reservation reaches the printed plan.
  const cli = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/lib/dynamic-test-slots.mts'), '--requested', '64'],
    {
      env: { ...process.env, KOVO_GATE_SHARD_CHILD: '1' },
      encoding: 'utf8',
      timeout: 30_000,
    },
  )
  assert.equal(cli.status, 0, cli.stderr)
  const plan = JSON.parse(cli.stdout) as { slots: number; cores: number; reservedCores: number }
  // The printed reservation is the effective floor: capped at --requested (64) and this node's cores (a 4-core CI
  // runner floors an 8-core reservation at 4).
  assert.equal(plan.reservedCores, Math.min(64, plan.cores, reserved), cli.stdout)
  assert.ok(plan.slots >= plan.reservedCores, cli.stdout)
})
