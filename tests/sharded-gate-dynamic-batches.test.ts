/**
 * Sharded merge gate, dynamic batch distribution (scripts/lib/gate-batch-dispatch.mts + sharded-gate-run.mts +
 * fast-test-file-stream.mts + gate-shard-balance.mts `planDynamicShards`), hermetic:
 *   - two real shard processes, one 3x slower, each running the REAL shard-side stream helper (head, then WANT /
 *     batch / DONE until END) with batches delivered by the REAL ssh deliverer through a PATH-free ssh shim
 *     (KOVO_SSH_BIN): they finish within one batch wall of each other and every file runs exactly once;
 *   - a shard killed after claiming a batch leaves the gate inconclusive (`unavailable`), never a pass and never a
 *     blamed FAIL;
 *   - the planner: heads + batches are an exact cover, and a huge learned shard-1 pre-load no longer starves
 *     shard 1 (the static packer gave it one file);
 *   - `run-fast-tests.sh --files-stream` end to end (real runner, real files, one pool).
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { balanceShardsByCapacity, planDynamicShards } from '../scripts/lib/gate-shard-balance.mts'
import { createBatchDispatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { buildHermeticTestEnv, prepareHermeticTestDir } from '../scripts/runtime-profile.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** Fake shard: the REAL unit pool + gate batch source over a stub unit runner (FAKE_TIMINGS ms x factor). */
const FAKE_SHARD = join(ROOT, 'tests', 'helpers', 'fake-stream-shard.ts')
const GATE = 'bash scripts/worker-gate.sh'

/** Fake shard node: its own worktree dir; worker-gate's markers around the fake shard (REAL pool + stream). */
function shardCmd(dir: string, shard: Shard, factor: number, runner: string): string[] {
  const root = join(dir, `node-${shard.spec.replace('/', '_')}`)
  mkdirSync(root, { recursive: true })
  const head = shard.files.join(',')
  const script =
    `cd ${root} && echo 'worker-gate shard: ${shard.spec} (static/tsc/unwired run only on shard 1)' && ` +
    `node ${runner} --token ${shard.token} --head-csv ${head} --factor ${factor} && ` +
    `echo 'worker-gate: PASS (1s)'`
  return ['bash', '-c', script]
}

/** Shard that WANTs batch 1 with a valid inbox, waits for it, then `act`s: SIGKILL itself, or exit 0 silently. */
const CLAIMER_JS = `
const fs = require('node:fs')
const [root, token, act] = process.argv.slice(1)
const inbox = root + '/.kovo/gate-batches/' + token
fs.mkdirSync(inbox, { recursive: true })
console.log('worker-gate shard: 2/2 (static/tsc/unwired run only on shard 1)')
console.log('[gate-batch] WANT ' + token + ' 1 ' + inbox)
const wait = () => {
  if (!fs.existsSync(inbox + '/1')) return setTimeout(wait, 20)
  if (act === 'kill') process.kill(process.pid, 'SIGKILL')
  console.log('worker-gate: PASS (1s)')
  process.exit(0)
}
wait()
`

const node = (i: number): ShardNode => ({
  name: `kovo-worker-${i}`,
  host: `w${i}`,
  leaseId: `L${i}`,
  capacity: 8,
})

/** 48 files, 10..104 ms each (2736 ms predicted), known to the gate timings store the planner reads. */
const FILES = Array.from(
  { length: 48 },
  (_, i) => `tests/dyn-${String(i).padStart(2, '0')}.test.ts`,
)
const MS = new Map(FILES.map((f, i) => [f, 10 + 2 * i]))

function harness(t: TestContext, argvOf: (dir: string, shard: Shard) => string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dyn-batches-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const timingsPath = join(dir, 'gate-test-timings.json')
  writeFileSync(timingsPath, JSON.stringify({ version: 1, files: Object.fromEntries(MS) }))
  const runner = FAKE_SHARD
  const shim = join(dir, 'ssh-shim.sh')
  writeFileSync(shim, '#!/usr/bin/env bash\nexec bash -c "${@: -1}"\n', { mode: 0o755 })
  const prev = { ssh: process.env.KOVO_SSH_BIN, timings: process.env.FAKE_TIMINGS }
  process.env.KOVO_SSH_BIN = shim
  process.env.FAKE_TIMINGS = timingsPath
  t.after(() => {
    for (const [k, v] of [
      ['KOVO_SSH_BIN', prev.ssh],
      ['FAKE_TIMINGS', prev.timings],
    ] as const)
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
  const released: string[] = []
  const deps: ShardedGateDeps = {
    ...defaultShardedGateDeps(),
    placeNodes: async () => ({ nodes: [node(1), node(2)], unplaced: [], demand: false }),
    release: n => void released.push(n.leaseId),
    heartbeat: () => () => {},
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'full',
      reason: 'touches code/config path: tsconfig.json',
      files: FILES,
      total: FILES.length,
    }),
    shardArgv: (_req, shard) => argvOf(dir, shard),
    log: () => {},
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'dyn',
    logPath: join(dir, 'gate.log'),
    gateCmd: GATE,
    timingsPath,
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () =>
      assert.fail('a shard node was leased at start: shard 1 is never placed'),
  }
  return { dir, deps, req, runner, shim, released }
}

const shardLogs = (req: ShardedGateRequest) =>
  [1, 2].map(k => readFileSync(`${req.logPath}.shard-${k}`, 'utf8'))

test('two shards, one 3x slower: they finish within one batch wall and every file runs exactly once', async t => {
  let runner = ''
  const h = harness(t, (dir, shard) => shardCmd(dir, shard, shard.spec === '2/2' ? 3 : 1, runner))
  runner = h.runner
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.deepEqual([r?.ok, r?.rc, r?.unavailable], [true, 0, false], log)
  const logs = shardLogs(h.req)
  // Exactly once: every selected file appears in exactly one GATE_FILE_MS entry across both shards.
  const seen = new Map<string, number>()
  for (const text of logs)
    for (const m of text.matchAll(/^GATE_FILE_MS (\{.*\})$/gm))
      for (const f of Object.keys(JSON.parse(m[1]))) seen.set(f, (seen.get(f) ?? 0) + 1)
  assert.deepEqual([...seen.keys()].sort(), FILES)
  assert.ok(
    [...seen.values()].every(n => n === 1),
    JSON.stringify([...seen]),
  )
  // Within one batch wall: the spread of shard walls is at most the slowest tail batch run (+ spawn slack).
  const timing = /^GATE_TIMING .* walls_ms=(\d+),(\d+) spread_ms=(\d+) batches=(\d+)\/(\d+)$/m.exec(
    log,
  )
  assert.ok(timing, log)
  const [walls1, walls2, spread, done, planned] = timing.slice(1).map(Number)
  assert.equal(spread, Math.abs(walls1 - walls2))
  assert.equal(done, planned, 'every tail batch ran')
  // One pool per shard: the spread is bounded by the slowest single unit, not by a per-batch drain.
  const unitWalls = logs.flatMap(text =>
    [...text.matchAll(/^UNIT_WALL (\d+) /gm)].map(m => Number(m[1])),
  )
  const maxBatch = Math.max(...unitWalls)
  t.diagnostic(
    `walls_ms=${walls1},${walls2} spread_ms=${spread} slowest_unit_ms=${maxBatch} batches=${done}`,
  )
  // Wall-clock spreads are perf budgets (recorded; asserted only under KOVO_PERF_LANE=1). The logical fact the
  // dynamic plan guarantees is below: the fast shard pulled more batches than the 3x slower one.
  const file = import.meta.filename
  checkPerfBudget({ file, name: 'spread-vs-slowest-batch', ms: spread, budgetMs: maxBatch + 750 })
  // The static split of the same plan would have left the slow shard ~2.7s behind (1368ms x (3 - 1)).
  checkPerfBudget({ file, name: 'spread', ms: spread, budgetMs: 1000 })
  const pulled = logs.map(text => [...text.matchAll(/^\[gate-batch\] DONE /gm)].length)
  assert.ok(pulled[0] > pulled[1], `the fast shard pulled more batches (${pulled})`)
  assert.match(log, /^\[sharded-gate\] FAST_LANE=full .* dynamic=heads:\d+,batches:\d+$/m)
  assert.deepEqual(h.released.sort(), ['L1', 'L2'])
})

test('a shard killed after claiming a batch fails the gate closed as inconclusive (unavailable)', async t => {
  let runner = ''
  const h = harness(t, (dir, shard) =>
    shard.spec === '2/2'
      ? [process.execPath, '-e', CLAIMER_JS, join(dir, 'node-2'), shard.token ?? '', 'kill']
      : shardCmd(dir, shard, 0.25, runner),
  )
  runner = h.runner
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.deepEqual([r?.ok, r?.unavailable], [false, true], log)
  assert.match(
    log,
    /^\[sharded-gate\] INCONCLUSIVE \(crash\): shard 2\/2 @ kovo-worker-2: killed by /m,
  )
  assert.doesNotMatch(log, /^\[sharded-gate\] PASS/m)
})

test('planner: exact cover, ~40% heads, shrinking tail; a huge learned pre-load no longer starves shard 1', () => {
  const plan = planDynamicShards(FILES, [1, 1], MS)
  const all = [...plan.heads.flatMap(s => s.files), ...plan.batches.flat()]
  assert.deepEqual([...all].sort(), FILES)
  assert.equal(new Set(all).size, FILES.length)
  const total = FILES.reduce((n, f) => n + (MS.get(f) ?? 0), 0)
  const headMs = plan.heads.reduce((n, s) => n + s.expectedMs, 0)
  assert.ok(headMs >= 0.4 * total && headMs < 0.5 * total, `${headMs}/${total}`)
  const batchMs = plan.batches.map(b => b.reduce((n, f) => n + (MS.get(f) ?? 0), 0))
  const floorMs = total / 32 // 1 / (16 x K) of the selection
  for (let i = 1; i < batchMs.length; i++)
    assert.ok(
      batchMs[i] <= Math.max(batchMs[i - 1], 2 * floorMs),
      `shrinking to the floor: ${batchMs}`,
    )
  assert.ok(Math.max(...batchMs.slice(-2)) < total / 16, `final batches are small: ${batchMs}`)

  // Evidence (2026-12-12): tsc ran in 26s but the learned pre-load was large -> shard 1 got ONE file.
  const preload = 10 * total
  assert.equal(balanceShardsByCapacity(FILES, [1, 1, 1], MS, preload)[0].files.length, 1)
  const fixed = planDynamicShards(FILES, [1, 1, 1], MS, preload)
  const fair =
    fixed.heads.reduce(
      (n, s) => n + s.expectedMs - (s === fixed.heads[0] ? fixed.preloadMs : 0),
      0,
    ) / 3
  assert.ok(fixed.preloadMs < preload)
  assert.ok(fixed.heads[0].expectedMs - fixed.preloadMs >= 0.4 * fair, JSON.stringify(fixed.heads))
})

test('run-fast-tests.sh --files-stream: one real runner pool runs the head and a pulled batch, then stops at END', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-files-stream-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  // Hermetic runner env (the stream pool is under test, not the scheduler's host-derived inputs): its own
  // KOVO_CACHE_DIR, so its children never queue on the host-wide test-slots pool every concurrent gate shares; no
  // host timing history read or written; no synchronous prune of the shared host compile cache (seconds on a busy
  // host); one process per file, so no repo-wide guard scan (a ~10 s TypeScript walk of the tree on a cold per-host
  // cache) decides batching; no `git diff main...HEAD` affected-first reorder; and no inherited NODE_TEST_CONTEXT.
  const sandbox = prepareHermeticTestDir(dir, 'env-')
  const env = buildHermeticTestEnv(sandbox, {
    extraEnv: {
      KOVO_GATE_BATCH_SIGNAL: join(dir, 'signal.log'),
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_NODE_COMPILE_CACHE: '0',
      KOVO_FAST_TEST_BATCH_SIZE: '0',
      KOVO_AFFECTED_FIRST: '0',
    },
  })
  const token = `ftfs${process.pid}-1`
  const head = 'tests/gate-shard-preload.test.ts'
  const batch = 'tests/gate-shard-slice-priority.test.ts'
  const args = [
    'scripts/run-fast-tests.sh',
    '--suites-only',
    '--quarantine',
    'tests/QUARANTINE.json',
  ]
  const { child } = spawnDisposable(t, 'bash', [...args, '--file', head, '--files-stream', token], {
    cwd: ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stdout?.on('data', c => (out += c))
  child.stderr?.on('data', c => (out += c))
  const done = new Promise<number>(res => child.on('close', code => res(code ?? 1)))
  const delivered: Array<[number, string]> = []
  const shard = { token, logPath: env.KOVO_GATE_BATCH_SIGNAL ?? '', host: 'h' }
  const dispatch = createBatchDispatch([shard], [[batch]], async (_s, inbox, n, files) => {
    delivered.push([n, files ? files.join(',') : 'END'])
    writeFileSync(`${inbox}/${n}.tmp`, files ? `${files.join('\n')}\n` : 'END\n')
    renameSync(`${inbox}/${n}.tmp`, `${inbox}/${n}`)
    return true
  })
  let exited = false
  void done.then(() => (exited = true))
  while (!exited) {
    assert.deepEqual(await dispatch.poll(), [])
    await new Promise(r => setTimeout(r, 50))
  }
  assert.equal(await done, 0, out)
  assert.deepEqual(await dispatch.poll(), []) // the final DONE lands just before the runner exits
  assert.deepEqual(delivered, [
    [1, batch],
    [2, 'END'],
  ])
  assert.deepEqual(dispatch.ledgers[0].done, [{ n: 1, files: [batch] }])
  // ONE pool: a single runner summary over the head plus the streamed batch.
  assert.equal([...out.matchAll(/^Fast-test summary .*: 2\/2 files passed/gm)].length, 1, out)
  assert.match(out, new RegExp(`^\\[gate-batch\\] END ${token} 2 t=\\d+$`, 'm'))
  assert.match(out, new RegExp(`^\\[gate-batch\\] DONE ${token} 1 files=1 rc=0 t=\\d+$`, 'm'))
  // Idle telemetry from the real runner: one GATE_POOL_TIMING line whose idle buckets partition the idle slot time.
  const timing = /^GATE_POOL_TIMING (\{.*\})$/m.exec(out)
  assert.ok(timing, out)
  const pool = JSON.parse(timing[1]) as Record<string, number | string>
  assert.equal(pool.token, token)
  assert.equal(pool.units, 2)
  assert.equal(
    pool.idleWorkerMs,
    Number(pool.waitBatchMs) +
      Number(pool.drainMs) +
      Number(pool.settleMs) +
      Number(pool.blockedMs),
  )
  // Lookahead: with fewer queued units than slots the pool asked for batch 1 before the head finished.
  assert.ok(
    out.indexOf(`[gate-batch] WANT ${token} 1 `) < out.indexOf(`[gate-batch] HEAD ${token} `),
    out,
  )
})

const SHARD_STREAM_LIB = join(ROOT, 'scripts', 'lib', 'gate-shard-stream.sh')

/** Sources scripts/lib/gate-shard-stream.sh with the gate's globals stubbed; prints the resulting state. */
async function runShardStream(
  t: TestContext,
  prebuildBg: 0 | 1,
  fastRc: string | null,
  lateRc: string | null,
): Promise<string[]> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-stream-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  if (fastRc !== null) writeFileSync(join(dir, 'fast.rc.t'), fastRc)
  if (lateRc !== null) writeFileSync(join(dir, 'fast-late.rc.t'), lateRc)
  // The relay's stdout goes to a file the script waits on, so `finish` runs only after the relay has forwarded the
  // marker (a causal wait, not a fixed sleep that a loaded host can outrun); the file is then replayed to stdout.
  const script = [
    'set -euo pipefail',
    `source ${JSON.stringify(SHARD_STREAM_LIB)}`,
    `SHARD_BATCH_TOKEN=tok-1 GATE_LOG_DIR=${JSON.stringify(dir)} PREBUILD_BG=${prebuildBg} FAST_RUN_LATE=0`,
    'FAST_LATE_ARGS=() FAST_NOW_ARGS=()',
    'exec 3>&1 >"$GATE_LOG_DIR/relay.out"',
    'shard_stream_arm',
    'echo "WANT tok-1 1" >>"$KOVO_GATE_BATCH_SIGNAL"',
    'until grep -qx "WANT tok-1 1" "$GATE_LOG_DIR/relay.out"; do sleep 0.01; done',
    'fast_phase_t="$GATE_LOG_DIR/fast.rc.t"',
    'shard_stream_finish',
    'wait "$BATCH_RELAY_PID" 2>/dev/null || true',
    'exec >&3 3>&-',
    'cat "$GATE_LOG_DIR/relay.out"',
    'kill -0 "$BATCH_RELAY_PID" 2>/dev/null && echo relay=alive || echo relay=stopped',
    'echo "late=$FAST_RUN_LATE late_args=${FAST_LATE_ARGS[*]-} now_args=${FAST_NOW_ARGS[*]-}"',
    'echo "phase=$(basename "$fast_phase_t") span=$(cat "$fast_phase_t" 2>/dev/null || true)"',
  ].join('\n')
  const r = await spawnAsync(t, 'bash', ['-c', script], { cwd: dir, signal: t.signal })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim().split('\n')
}

test('gate-shard-stream.sh: arm routes the stream + relays WANT markers; finish stops the relay and spans head..tail', async t => {
  // Three independent sourced-helper runs (own dirs) overlap; each is bounded by the test's own budget.
  const [late, now, noLate] = await Promise.all([
    runShardStream(t, 1, '100 200\n', '150 400\n'),
    runShardStream(t, 0, null, '150 400\n'),
    runShardStream(t, 0, '100 200\n', null),
  ])
  assert.ok(late.includes('WANT tok-1 1'), `relay forwarded the marker: ${late.join(' | ')}`)
  assert.ok(late.includes('relay=stopped'))
  assert.ok(late.includes('late=1 late_args=--files-stream tok-1 now_args='))
  assert.ok(late.includes('phase=fast-all.rc.t span=100 400'), 'head start .. late end')

  assert.ok(now.includes('late=0 late_args= now_args=--files-stream tok-1'))
  assert.ok(
    now.includes('phase=fast-all.rc.t span=150 400'),
    'no head timing: the late run spans itself',
  )

  assert.ok(
    noLate.includes('phase=fast.rc.t span=100 200'),
    'no tail run: the head phase is unchanged',
  )
})

test('worker-gate.sh sources gate-shard-stream.sh fail-closed and owns no shard-stream body', () => {
  const gate = readFileSync(join(ROOT, 'scripts', 'worker-gate.sh'), 'utf8')
  assert.match(gate, /! source scripts\/lib\/gate-shard-stream\.sh; then[\s\S]{0,200}exit 2/)
  assert.doesNotMatch(gate, /tail -n \+1 -s 0\.1 -f/, 'relay lives in the helper only')
  assert.doesNotMatch(gate, /fast-all\.rc\.t/, 'phase-span merge lives in the helper only')
})
