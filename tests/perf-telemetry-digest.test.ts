/**
 * perf-telemetry-digest (SYSTEMATIC-PERF-CADENCE a): exact 5-layer KPI reductions over synthetic producer lines, the
 * breach evaluator's ok / alert split, and one real-process run of the CLI against a temp state / runs / git repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import {
  evaluateBreaches,
  reduceMergeTrain,
  reducePreEnqueue,
  reduceR305Logs,
  reduceWarmFarm,
  reduceWorkerLogs,
} from '../scripts/lib/perf-telemetry-layers.mts'
import { ENQUEUE_AUTOFIX_SUBJECT } from '../scripts/lib/enqueue-autofix.mts'
import { PRE_ENQUEUE_SHARD_THRESHOLD } from '../scripts/lib/gate-batch-dispatch.mts'
import { GENERATED_RESET_SUBJECT } from '../scripts/lib/merge-train-generated-reset.mts'
import { formatMergeLogClockLine } from '../scripts/lib/merge-log-clock.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CLI = join(ROOT, 'scripts', 'perf-telemetry-digest.mts')
const REGEN = GENERATED_RESET_SUBJECT

const done = (status: string, exit: number, mode: string, dur: string) =>
  `[dispatch-worker] DONE status=${status} exit=${exit} mode=${mode} model=m branch=b head=h dur=${dur} subagents=0 ` +
  `mem_peak=- mem_cap=12G log=/x/y.log`
const BIG = PRE_ENQUEUE_SHARD_THRESHOLD + 1 // eligible to shard
const pre = (ok: boolean, ms: number, sharded: number, guards: number, selected = BIG) =>
  `${ok ? 'PRE_ENQUEUE_CHECK w ok=1' : 'PRE_ENQUEUE_FAIL w reason=tests'} selected=${selected} elapsed_ms=${ms} ` +
  `tsc=1 sharded=${sharded} matched_guards=${guards}`

const WORKER_LOGS = [
  `${done('clean', 0, 'implement', '2m00s')}\n${pre(true, 1000, 2, 4)}`,
  // A small selection runs on one node by design: never a fallback.
  `${done('clean', 0, 'implement', '4m00s')}\n${pre(true, 3000, 0, 2)}\n${pre(true, 3000, 0, 2, 3)}`,
  `${done('clean', 0, 'implement', '6m00s')}\n${pre(false, 5000, 3, 0)}`,
  `safety_stops:1\n${done('handoff', 42, 'implement', '1m00s')}`,
  done('clean', 0, 'research', '30s'),
  `cli_error\n${done('error', 130, 'research', '20m00s')}`,
]

test('worker layer: run-1 pass per mode, nearest-rank duration quantiles, stop counts', () => {
  assert.deepEqual(reduceWorkerLogs([...WORKER_LOGS, 'no done line here']), {
    runs: 6,
    implementRuns: 4,
    researchRuns: 2,
    implementRun1PassPct: 75,
    researchRun1PassPct: 50,
    medianDurationSec: 120,
    p90DurationSec: 1200,
    safetyStops: 1,
    timeoutExit130: 1,
    cliErrors: 1,
  })
  assert.equal(reduceWorkerLogs([]).implementRun1PassPct, null)
  assert.deepEqual(reduceR305Logs(['ok', 'TTL_EXPIRED pending', 'ok', 'ok']), {
    reviews: 4,
    ttlExpired: 1,
    r305TtlExpiryPct: 25,
  })
})

test('pre-enqueue layer: elapsed quantiles, single-node fallback share, guards, opaque tests', () => {
  const r = reducePreEnqueue(WORKER_LOGS, { 'tests/a.test.ts': 1500, 'tests/b.test.ts': 2500 }, [
    'tests/a.test.ts',
    'tests/b.test.ts',
    'tests/c.test.ts',
  ])
  assert.deepEqual(r, {
    checks: 4,
    failures: 1,
    p50ElapsedMs: 3000,
    p90ElapsedMs: 5000,
    shardEligibleChecks: 3,
    preEnqueueSingleNodeFallbackPct: 33.3,
    avgMatchedGuards: 2,
    timedTests: 2,
    opaqueTests: 1,
    timedTestCpuSec: 4,
  })
})

test('merge-train layer: landings, adapt splits, cache hits, flakes, regen share, infra faults', () => {
  const log = [
    'LANDING_TIMING group=g1 sha=aa total=1 phases=a:1 detail=-',
    'LANDING_TIMING group=g2 sha=bb total=1 phases=a:1 detail=-',
    '[merge-batch] BATCH_ADAPT outcome=split adaptive=4->2',
    '[merge-batch] BATCH_ADAPT outcome=passed_first_try adaptive=2->3',
    'SOLO_FANOUT batch=b nodes=2 passed=2 failed=0 wall_ms=10',
    'merge-batch: gate-cache hit (tree abc, base tree def); skipping gate',
    'GATE_START label=x pin=none hint=any',
    'GATE_START label=y pin=none hint=any',
    'GATE_START label=z pin=none hint=any',
    'GENERATED_RESET_FAILED path=p reason=r',
    'MERGE_INFRA_FAULT site=gate fault=ssh branches=a detail=d',
  ].join('\n')
  assert.deepEqual(
    reduceMergeTrain({
      mergeLogTexts: [log],
      unclockedLogTexts: ['GATE_START label=w pin=none hint=any', 'unrelated line'],
      landings: [
        { sha: 's1', batchId: 'b1' },
        { sha: 's2', batchId: 'b1' },
        { sha: 's3', batchId: 'b1' },
        { sha: 's4', batchId: 'b2' },
      ],
      // Two SHAs of batch b1 count once; a never-landed SHA never counts.
      timeoutFlakeShas: new Set(['s1', 's3', 'never-landed']),
      queueWaitMs: [60_000, 5_580_000, 600_000, 9_000_000],
      commitSubjects: [
        'feat: a',
        REGEN,
        'fix: b',
        `${ENQUEUE_AUTOFIX_SUBJECT}: oxfmt 1 file(s)`,
        'merge c',
      ],
    }),
    {
      landings: 2,
      avgBranchesPerLanding: 2,
      batchAdaptOutcomes: 2,
      batchAdaptSplitPct: 50,
      soloFanouts: 1,
      timeoutFlakeBatches: 1,
      trainTimeoutFlakePct: 50,
      queueWaitTickets: 4,
      trainQueueWaitP50Min: 10,
      trainQueueWaitP90Min: 150,
      gates: 4,
      gateReuseHits: 1,
      gateTreeCacheHitPct: 25,
      gateDeltaReusePct: 0,
      generatedResetFailures: 1,
      regenCommits: 2,
      regenCommitSharePct: 40,
      mergeInfraFaults: 1,
      unclockedTokenLines: 1,
    },
  )
})

test('warm-farm layer: phase seconds and reseed share; an unrelated snapshot is unmeasured', () => {
  assert.deepEqual(
    reduceWarmFarm({
      phaseSeconds: { boot: 40, reseed: 120, replay: 300, teardown: 10 },
      reseedsRun: 3,
      reseedsSkipped: 9,
      dutyCyclePct: 62.5,
      idlePct: 37.5,
    }),
    {
      phaseSeconds: { boot: 40, reseed: 120, replay: 300, teardown: 10 },
      reseedsRun: 3,
      reseedsSkipped: 9,
      warmFarmReseedSharePct: 25,
      dutyCyclePct: 62.5,
      idlePct: 37.5,
    },
  )
  assert.equal(reduceWarmFarm({ ceiling: 0.4 }), null)
  assert.equal(reduceWarmFarm(null), null)
})

test('breach evaluator: healthy metrics stay ok, tripped ones are named exactly, null never trips', () => {
  const healthy = {
    preEnqueueSingleNodeFallbackPct: 15,
    gateTreeCacheHitPct: 3,
    trainTimeoutFlakePct: 15,
    implementRun1PassPct: 75,
    r305TtlExpiryPct: 10,
    warmFarmReseedSharePct: 35,
    regenCommitSharePct: 5,
    gateDeltaReusePct: 1.7,
  }
  assert.deepEqual(evaluateBreaches(healthy), [])
  assert.deepEqual(evaluateBreaches({ ...healthy, gateDeltaReusePct: null }), [])
  assert.deepEqual(evaluateBreaches({ ...healthy, gateDeltaReusePct: 0.9 }), [
    { metric: 'gateDeltaReusePct', op: '<', threshold: 1, value: 0.9 },
  ])
  assert.deepEqual(
    evaluateBreaches({ ...healthy, implementRun1PassPct: null, gateTreeCacheHitPct: null }),
    [],
  )
  const tripped = evaluateBreaches({
    ...healthy,
    preEnqueueSingleNodeFallbackPct: 40,
    gateTreeCacheHitPct: 2.9,
  })
  assert.deepEqual(tripped, [
    { metric: 'preEnqueueSingleNodeFallbackPct', op: '>', threshold: 15, value: 40 },
    { metric: 'gateTreeCacheHitPct', op: '<', threshold: 3, value: 2.9 },
  ])
})

function fixture(t: { after: (fn: () => void) => void }) {
  const root = mkdtempSync(join(tmpdir(), 'perf-telemetry-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  const runs = join(root, 'runs')
  const repo = join(root, 'repo')
  for (const d of [
    join(state, 'worker-logs'),
    join(state, 'merge-logs'),
    runs,
    join(repo, 'tests'),
    join(repo, 'scripts'),
  ])
    mkdirSync(d, { recursive: true })
  WORKER_LOGS.forEach((text, i) =>
    writeFileSync(join(state, 'worker-logs', `kovo-dispatch-${i}.log`), text),
  )
  writeFileSync(join(state, 'worker-logs', 'agents_other.log'), done('error', 1, 'implement', '1s'))
  writeFileSync(
    join(state, 'merge-logs', 'merge-queue-daemon-standing.log'),
    `merge-queue: ${formatMergeLogClockLine(Date.now())}\n` +
      'merge-batch: gate-cache hit (tree a, base tree b); skipping g\nGATE_START label=x pin=none hint=any\n',
  )
  const now = new Date().toISOString()
  writeFileSync(
    join(state, 'main-landings.jsonl'),
    ['b1', 'b1', 'b2']
      .map((b, i) => JSON.stringify({ sha: `s${i}`, batchId: b, mergedAt: now }))
      .join('\n') + '\n{torn',
  )
  const flake = (sha: string, why: string) =>
    JSON.stringify({ ts: now, sha, reason: `contention_fail_isolated_pass: ${why}` })
  writeFileSync(
    join(state, 'flake-ledger.jsonl'),
    [
      flake('s0', 'x — test timed out after 20000ms'),
      flake('s1', '<timeout> — TIMEOUT (>55s)'), // batch b1 again: counted once
      flake('never-landed', '<timeout> — TIMEOUT (>55s)'),
      flake('s2', 'x — false !== true'), // not a timeout
    ].join('\n') + '\n',
  )
  const ago = (min: number) => new Date(Date.now() - min * 60_000).toISOString()
  const ticket = (state: string, enqueuedAt: string, updatedAt: string) => ({
    branch: 'agents/x',
    sha: 'a',
    state,
    enqueuedAt,
    updatedAt,
  })
  writeFileSync(
    join(state, 'merge-train-queue.json'),
    JSON.stringify({
      schema: 'kovo.merge-train-queue/v1',
      updatedAt: now,
      entries: [
        ticket('landed', ago(100), ago(10)),
        ticket('landed', ago(200), ago(20)),
        ticket('landed', ago(2000), ago(1000)), // landed before the window
        ticket('queued', ago(500), ago(500)),
      ],
    }),
  )
  writeFileSync(
    join(runs, 'proof-gt-rep12-latest.json'),
    JSON.stringify({ reseedsRun: 4, reseedsSkipped: 4 }),
  )
  writeFileSync(
    join(repo, 'scripts', 'fast-test-timings.json'),
    JSON.stringify({ version: 1, files: { 'tests/a.test.ts': 1000 } }),
  )
  writeFileSync(join(repo, 'tests', 'a.test.ts'), '')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      stdio: 'ignore',
    })
  git('init', '-q', '-b', 'main')
  for (const msg of ['feat: a', REGEN]) git('commit', '-q', '--allow-empty', '-m', msg)
  return { root, state, runs, repo }
}

test('CLI (real process): writes atomic, path-free md + json and flags the tripped breaches', t => {
  const f = fixture(t)
  const started = Date.now()
  const r = spawnSync(
    process.execPath,
    [
      CLI,
      '--state-dir',
      f.state,
      '--runs-dir',
      f.runs,
      '--repo',
      f.repo,
      '--window-hours',
      '12',
      '--json',
    ],
    { encoding: 'utf8', env: { ...process.env, HOME: f.root } },
  )
  assert.equal(r.status, 0, r.stderr)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'cli-digest',
    ms: Date.now() - started,
    budgetMs: 5000,
  })
  const json = readFileSync(join(f.runs, 'perf-telemetry-latest.json'), 'utf8')
  const md = readFileSync(join(f.runs, 'perf-telemetry-latest.md'), 'utf8')
  assert.equal(r.stdout, json)
  const d = JSON.parse(json)
  assert.equal(d.schema, 'kovo.perf-telemetry/v1')
  assert.equal(d.status, 'alert')
  assert.deepEqual(
    d.breaches.map((b: { metric: string }) => b.metric),
    [
      'preEnqueueSingleNodeFallbackPct',
      'trainTimeoutFlakePct',
      'warmFarmReseedSharePct',
      'regenCommitSharePct',
      'gateDeltaReusePct',
    ],
  )
  assert.equal(d.layers.worker.value.runs, 6, 'only kovo-dispatch-*/batch-* logs are read')
  assert.equal(d.layers.mergeTrain.value.gateTreeCacheHitPct, 50)
  assert.equal(d.layers.mergeTrain.value.gateDeltaReusePct, 0)
  assert.equal(d.layers.mergeTrain.value.avgBranchesPerLanding, 1.5)
  assert.equal(d.layers.mergeTrain.value.timeoutFlakeBatches, 1)
  assert.equal(d.layers.mergeTrain.value.trainTimeoutFlakePct, 50)
  assert.equal(d.layers.mergeTrain.value.queueWaitTickets, 2)
  assert.equal(d.layers.mergeTrain.value.trainQueueWaitP50Min, 90)
  assert.equal(d.layers.mergeTrain.value.trainQueueWaitP90Min, 180)
  assert.equal(d.layers.mergeTrain.value.regenCommitSharePct, 50)
  assert.equal(d.layers.preEnqueue.value.opaqueTests, 0)
  assert.equal(d.layers.r305.status, 'unavailable')
  assert.match(md, /\*\*Status: alert\*\* \(5 breaches\)/)
  assert.match(md, /BREACH `regenCommitSharePct` = 50 \(threshold > 5\)/)
  assert.match(md, /BREACH `gateDeltaReusePct` = 0 \(threshold < 1\)/)
  for (const body of [json, md])
    for (const needle of [f.root, tmpdir(), '/x/y.log', 'kovo-dispatch-', 'Bearer', 'agents/'])
      assert.ok(!body.includes(needle), needle)
  for (const name of ['perf-telemetry-latest.json', 'perf-telemetry-latest.md'])
    assert.equal(statSync(join(f.runs, name)).mode & 0o777, 0o600)
  assert.deepEqual(
    readdirSync(f.runs).filter(n => n.endsWith('.tmp')),
    [],
    'no tmp file left behind',
  )
})

test('CLI (real process): empty sources degrade to unavailable + ok; a bad window is a usage error', t => {
  const root = mkdtempSync(join(tmpdir(), 'perf-telemetry-empty-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const args = [
    '--state-dir',
    join(root, 's'),
    '--runs-dir',
    join(root, 'r'),
    '--repo',
    join(root, 'repo'),
  ]
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout, 'perf-telemetry-digest: status=ok breaches=0\n')
  const d = JSON.parse(readFileSync(join(root, 'r', 'perf-telemetry-latest.json'), 'utf8'))
  for (const key of ['worker', 'r305', 'preEnqueue', 'mergeTrain', 'warmFarm'])
    assert.equal(d.layers[key].status, 'unavailable', key)
  const bad = spawnSync(process.execPath, [CLI, ...args, '--window-hours', '0'], {
    encoding: 'utf8',
  })
  assert.equal(bad.status, 2)
})
