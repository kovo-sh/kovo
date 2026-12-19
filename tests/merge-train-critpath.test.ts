/**
 * scripts/lib/merge-train-critpath.mts: real-process runs of the critical-path CLI over small merge-logs fixtures
 * written into a temp state dir (no checked-in fixture files): landing phase shares partition 100%, a phase name the
 * script has never seen is reported, the gate ideal is max(work / test jobs, longest file) with test jobs =
 * Σ min(fast_jobs, host test slots) over shards that ran tests, and every missing or truncated input exits 2 without a CRITPATH verdict line; the shard idle breakdown reads GATE_POOL_TIMING + deliver_ms, counts
 * shards / sections that predate them, and fails closed on a truncated GATE_POOL_TIMING line. The merge-train queue
 * file adds enqueue-to-land: a ticket waiting 17 min before its claim makes `queue_wait` the top phase, tickets with no
 * claimedAt are excluded and counted, and the batch-size distribution comes from LANDING_TIMING `branches=`.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { formatTestSlotStats } from '../scripts/run-fast-tests.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-critpath.mts')
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const SHA_OLD = 'c'.repeat(40)

const landing = (sha: string, total: number, phases: string, branches = 'agents/x') =>
  `LANDING_TIMING group=1 sha=${sha} total=${total} phases=${phases} detail=ff:0.1 branches=${branches}`

/** One queue ticket, times as seconds before now (null = field absent, e.g. an old ticket with no claimedAt). */
interface TicketAt {
  branch: string
  state: string
  enq: number
  claim: number | null
  upd: number
}
/** A waits 6 s then lands 100 s after its claim; B waits 14 s, lands after 50 s; OLD has no claimedAt; C is queued. */
const DEFAULT_QUEUE: readonly TicketAt[] = [
  { branch: 'agents/a', state: 'landed', enq: 600, claim: 594, upd: 494 },
  { branch: 'agents/b', state: 'landed', enq: 300, claim: 286, upd: 236 },
  { branch: 'agents/old', state: 'landed', enq: 400, claim: null, upd: 100 },
  { branch: 'agents/c', state: 'queued', enq: 60, claim: null, upd: 60 },
  { branch: 'agents/ancient', state: 'landed', enq: 300 * 60, claim: 299 * 60, upd: 290 * 60 },
]

function writeQueue(state: string, now: number, tickets: readonly TicketAt[]) {
  const iso = (sec: number) => new Date(now - sec * 1000).toISOString()
  const entries = tickets.map(t => ({
    branch: t.branch,
    sha: 'd'.repeat(40),
    state: t.state,
    enqueuedAt: iso(t.enq),
    ...(t.claim === null ? {} : { claimedAt: iso(t.claim) }),
    updatedAt: iso(t.upd),
  }))
  writeFileSync(
    join(state, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }),
  )
}

function shard(o: {
  cpus: number
  jobs: number
  wall: number
  /** null = no fast suite ran (the check shard): no summary / per-file timing lines. */
  files: object | null
  cpu: object
  omit?: string
  pool?: string
  pre?: readonly string[]
  post?: readonly string[]
}) {
  const rows = [
    ...(o.pre ?? []),
    `parallelism: cpus=${o.cpus} mem=1000MB ci=0 low_cpu=0 fast_jobs=${o.jobs} (pool) tsc_heap=8192MB (auto)`,
    ...(o.files
      ? [
          'Fast-test summary (9.5s): 2/2 files passed, 0 failed (4/4 cases passed)',
          `GATE_FILE_MS ${JSON.stringify(o.files)}`,
          `GATE_FILE_CPU_MS ${JSON.stringify(o.cpu)}`,
        ]
      : []),
    ...(o.post ?? []),
    '== phase summary',
    '  PASS        9.5s  fast behavioral suites / quarantine / orphan check',
    ...(o.pool ? [`GATE_POOL_TIMING ${o.pool}`] : []),
    `worker-gate: PASS (${o.wall}s)`,
  ]
  return `${rows.filter(r => !o.omit || !r.startsWith(o.omit)).join('\n')}\n`
}

function fixture(
  t: { after: (fn: () => void) => void },
  opts: {
    standing?: boolean
    omit?: string
    pool?: readonly [string, string]
    queue?: readonly TicketAt[] | null
  } = {},
) {
  const state = mkdtempSync(join(tmpdir(), 'critpath-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const logs = join(state, 'merge-logs')
  mkdirSync(logs)
  const now = Date.now()
  if (opts.queue !== null) writeQueue(state, now, opts.queue ?? DEFAULT_QUEUE)
  const gate = `merge-batch-1-agents_x-${now - 60_000}.log`
  if (opts.standing !== false) {
    const standing = [
      'merge-queue: daemon woke',
      'merge-batch: sharded gate for merge-batch-1-agents_x: FAST_LANE=full selected=3/3 (touches code/config path: a)',
      landing(SHA_A, 100, 'claim:10.0,gate:60.0,publish:10.0,other:20.0'),
      landing(
        SHA_B,
        50,
        'claim:0.0,gate:30.0,publish:5.0,brand_new_phase:15.0,other:0.0',
        'agents/y,agents/z',
      ),
      landing(SHA_OLD, 999, 'gate:999.0'),
    ]
    writeFileSync(join(logs, 'merge-queue-daemon-standing.log'), `${standing.join('\n')}\n`)
  }
  const reason =
    'touches code/config path: scripts/x.ts; graph selector: script named by an entrypoint: scripts/cli.ts'
  writeFileSync(
    join(logs, gate),
    [
      'GATE_START label=merge-batch-1-agents_x',
      `[sharded-gate] FAST_LANE=full selected=3/3 (${reason}) K=2 weights=n1:1.00 dynamic=heads:3,batches:7`,
      '[sharded-gate] PASS',
      ...(opts.pool
        ? [
            '[sharded-gate] shard 1/2: head=2 batches=1,2 deliver_ms=1:40,2:60,3:500',
            '[sharded-gate] shard 2/2: head=1 batches=- deliver_ms=-',
          ]
        : []),
      landing(SHA_A, 100, 'claim:10.0,gate:60.0,publish:10.0,other:20.0'),
      '',
    ].join('\n'),
  )
  writeFileSync(
    join(logs, `${gate}.shard-1`),
    shard({
      cpus: 4,
      jobs: 2,
      wall: 20,
      files: { 'a.test.ts': 10_000, 'b.test.ts': 2000 },
      cpu: { 'a.test.ts': 8000 },
      pool: opts.pool?.[0],
    }),
  )
  writeFileSync(
    join(logs, `${gate}.shard-2`),
    shard({
      cpus: 4,
      jobs: 2,
      wall: 12,
      files: { 'c.test.ts': 4000 },
      cpu: { 'c.test.ts': 4000 },
      omit: opts.omit,
      pool: opts.pool?.[1],
    }),
  )
  // A scoped gate (counts toward full_share's denominator) and a gate-cache-hit landing log.
  writeFileSync(
    join(logs, `merge-batch-2-agents_y-${now - 30_000}.log`),
    '[sharded-gate] FAST_LANE=graph selected=1/3 (graph-scoped) K=1 dynamic=heads:1,batches:1\n[sharded-gate] PASS\n',
  )
  writeFileSync(
    join(logs, `merge-batch-landing-${SHA_B.slice(0, 12)}-${now - 10_000}.log`),
    `${landing(SHA_B, 50, 'x:50.0')}\n`,
  )
  // Outside a 120 min window: its landing must not count.
  writeFileSync(
    join(logs, `merge-batch-landing-${SHA_OLD.slice(0, 12)}-${now - 200 * 60_000}.log`),
    `${landing(SHA_OLD, 999, 'gate:999.0')}\n`,
  )
  return state
}

const run = (state: string, ...args: string[]) =>
  spawnSync(process.execPath, [CLI, '--state-dir', state, '--window-min', '120', ...args], {
    encoding: 'utf8',
    timeout: 4000,
  })

test('phase shares sum to 100%, an unknown phase is reported, the gate ideal is max(work / jobs, longest file)', t => {
  const state = fixture(t)
  const r = run(state, '--json')
  assert.equal(r.status, 0, r.stdout + r.stderr)
  const rep = JSON.parse(r.stdout)
  assert.equal(rep.landings, 2, 'the out-of-window landing is excluded')
  const shareSum = rep.phases.reduce((s: number, p: { share: number }) => s + p.share, 0)
  assert.ok(Math.abs(shareSum - 100) <= 0.2, `shares sum ${shareSum}`)
  const fresh = rep.phases.find((p: { phase: string }) => p.phase === 'brand_new_phase')
  // 150 s of LANDING_TIMING phases + 20 s of queue_wait: shares are of 170 s.
  assert.deepEqual(fresh, {
    phase: 'brand_new_phase',
    n: 1,
    p50: 15,
    p90: 15,
    mean: 15,
    share: 8.8,
  })
  assert.equal(rep.phases[0].phase, 'gate')
  assert.equal(rep.phases[0].share, 52.9)
  const wait = rep.phases.find((p: { phase: string }) => p.phase === 'queue_wait')
  assert.deepEqual(wait, { phase: 'queue_wait', n: 2, p50: 14, p90: 14, mean: 10, share: 11.8 })
  const e = rep.enqueueToLand
  assert.equal(e.tickets, 2)
  assert.equal(e.excluded, 1, 'the landed ticket without claimedAt is excluded, not guessed')
  assert.deepEqual(e.e2l, { p50: 106, p90: 106 })
  assert.deepEqual(e.claimToLand, { p50: 100, p90: 100 })
  assert.deepEqual(e.sloSec, { p50: 300, p90: 600 })
  assert.equal(e.arrivals, 4, 'A, B, OLD and the queued C (the ancient ticket is out of window)')
  assert.equal(e.landed, 3)
  assert.equal(e.arrivalsPerHour, 2)
  assert.equal(e.landedPerHour, 1.5)
  assert.deepEqual(rep.batches, {
    sizes: [
      { branches: 1, n: 1 },
      { branches: 2, n: 1 },
    ],
    unrecorded: 0,
    soloSharePct: 50,
  })
  assert.equal(rep.gates.length, 1)
  const g = rep.gates[0]
  // work = 16 s over 4 jobs = 4 s < longest file 10 s -> ideal 10 s; slowest shard 20 s -> 2x waste.
  assert.equal(g.idealSec, 10)
  assert.equal(g.longestFile, 'a.test.ts')
  assert.equal(g.slowestShardSec, 20)
  assert.equal(g.cpuFloorSec, 1.5)
  assert.equal(g.batches, 7)
  assert.equal(g.waste, 2)
  assert.deepEqual(rep.lanes, { total: 2, full: 1 })
  // Shards from before the pool telemetry are counted, not failed.
  assert.equal(rep.idle.timedShards, 0)
  assert.equal(rep.idle.untimedShards, 2)
  assert.deepEqual(rep.idle.buckets, [])
  assert.deepEqual(
    rep.fullReasons.map((x: { reason: string }) => x.reason),
    ['touches code/config path', 'graph selector'],
  )
  const text = run(state)
  assert.equal(text.status, 0)
  assert.match(text.stdout, /brand_new_phase\s+n=1/)
  assert.match(
    text.stdout,
    new RegExp(
      '^CRITPATH gate_p90=20s landing_p90=100s top=gate share=52.9% full_share=50% shard_waste=2x ' +
        'e2l_p50=106s e2l_p90=106s wait_p50=14s arrivals_h=2 landed_h=1.5 solo_batch_share=50% excluded=1$',
      'm',
    ),
  )
  assert.match(text.stdout, /^ {2}e2l\s+p50=106s p90=106s \(SLO p50<=300s p90<=600s: met\)$/m)
  assert.match(text.stdout, /^Batch size \(branches per landed batch\): 1:1 2:1 solo_share=50%/m)
})

test('a ticket waiting 17 min before its claim makes queue_wait the top phase in the CRITPATH line', t => {
  const queue: TicketAt[] = [
    { branch: 'agents/a', state: 'landed', enq: 1200, claim: 180, upd: 80 },
    { branch: 'agents/b', state: 'landed', enq: 300, claim: 290, upd: 240 },
  ]
  const state = fixture(t, { queue })
  const r = run(state, '--json')
  assert.equal(r.status, 0, r.stdout + r.stderr)
  const rep = JSON.parse(r.stdout)
  assert.equal(rep.phases[0].phase, 'queue_wait')
  assert.deepEqual(rep.enqueueToLand.queueWait, { p50: 1020, p90: 1020 })
  assert.deepEqual(rep.enqueueToLand.e2l, { p50: 1120, p90: 1120 })
  assert.equal(rep.enqueueToLand.excluded, 0)
  const text = run(state)
  assert.equal(text.status, 0, text.stdout)
  assert.match(text.stdout, /^ {2}e2l\s+p50=1120s p90=1120s \(SLO p50<=300s p90<=600s: MISSED\)$/m)
  assert.match(
    text.stdout,
    /^CRITPATH .* top=queue_wait share=\S+ .* e2l_p50=1120s e2l_p90=1120s wait_p50=1020s .*excluded=0$/m,
  )
})

test('a missing or corrupt queue file exits 2 with no CRITPATH line', t => {
  const missing = run(fixture(t, { queue: null }))
  assert.equal(missing.status, 2)
  assert.match(missing.stdout, /CRITPATH_INCOMPLETE: missing input: .*merge-train-queue\.json/)
  assert.doesNotMatch(missing.stdout, /^CRITPATH /m)
  const state = fixture(t)
  writeFileSync(join(state, 'merge-train-queue.json'), '{"schema":"kovo.merge-train-queue/v1","ent')
  const corrupt = run(state)
  assert.equal(corrupt.status, 2)
  assert.match(
    corrupt.stdout,
    /CRITPATH_INCOMPLETE: .*merge-train-queue\.json: unparseable queue JSON/,
  )
  assert.doesNotMatch(corrupt.stdout, /^CRITPATH /m)
})

test('a missing standing log exits 2 with no CRITPATH line', t => {
  const r = run(fixture(t, { standing: false }))
  assert.equal(r.status, 2)
  assert.match(r.stdout, /CRITPATH_INCOMPLETE: missing input: .*merge-queue-daemon-standing\.log/)
  assert.doesNotMatch(r.stdout, /^CRITPATH /m)
})

test('a settled PASS gate whose shard lost its wall line is truncated: exit 2, no verdict', t => {
  const r = run(fixture(t, { omit: 'worker-gate: PASS' }))
  assert.equal(r.status, 2)
  assert.match(r.stdout, /CRITPATH_INCOMPLETE: .*\.shard-2: missing worker-gate: PASS\|FAIL \(Ns\)/)
  assert.doesNotMatch(r.stdout, /^CRITPATH /m)
})

test('a LANDING_TIMING line whose phases do not add up to its total exits 2', t => {
  const state = fixture(t)
  const standing = join(state, 'merge-logs', 'merge-queue-daemon-standing.log')
  writeFileSync(standing, `${landing(SHA_A, 100, 'claim:10.0,gate:60.0')}\n`)
  const r = run(state)
  assert.equal(r.status, 2)
  assert.match(r.stdout, /phases sum 70s != total 100s/)
  assert.doesNotMatch(r.stdout, /^CRITPATH /m)
})

const POOL_1 = JSON.stringify({
  token: 'g-1',
  slots: 2,
  units: 9,
  wallMs: 10_000,
  busyWorkerMs: 15_000,
  idleWorkerMs: 5000,
  waitBatchMs: 3000,
  drainMs: 1500,
  settleMs: 0,
  blockedMs: 500,
})
const POOL_2 = JSON.stringify({
  token: 'g-2',
  slots: 2,
  units: 4,
  wallMs: 8000,
  busyWorkerMs: 8000,
  idleWorkerMs: 8000,
  waitBatchMs: 1000,
  drainMs: 7000,
  settleMs: 0,
  blockedMs: 0,
})

test('the shard idle breakdown aggregates GATE_POOL_TIMING buckets and deliver_ms (p50 / p90)', t => {
  const state = fixture(t, { pool: [POOL_1, POOL_2] })
  const r = run(state, '--json')
  assert.equal(r.status, 0, r.stdout + r.stderr)
  const idle = JSON.parse(r.stdout).idle
  assert.equal(idle.timedShards, 2)
  assert.equal(idle.untimedShards, 0)
  const b = (name: string) => idle.buckets.find((x: { bucket: string }) => x.bucket === name)
  assert.deepEqual(b('waitBatchMs'), { bucket: 'waitBatchMs', p50: 3, p90: 3 })
  assert.deepEqual(b('drainMs'), { bucket: 'drainMs', p50: 7, p90: 7 })
  assert.deepEqual(b('wallMs'), { bucket: 'wallMs', p50: 10, p90: 10 })
  assert.deepEqual(idle.idleSharePct, { p50: 50, p90: 50 })
  assert.equal(idle.deliveries, 3)
  assert.deepEqual(idle.deliverMs, { p50: 60, p90: 500 })
  assert.equal(idle.untimedSections, 0)
  const text = run(state)
  assert.equal(text.status, 0, text.stdout)
  assert.match(
    text.stdout,
    /^Shard idle breakdown \(2 shard\(s\) with GATE_POOL_TIMING, 0 without\):$/m,
  )
  assert.match(text.stdout, /^ {2}waitBatchMs\s+p50=3s p90=3s$/m)
  assert.match(
    text.stdout,
    /^ {2}deliverMs\s+n=3 p50=60ms p90=500ms \(0 shard section\(s\) without deliver_ms\)$/m,
  )
  assert.match(text.stdout, /^CRITPATH /m)
})

test('a truncated GATE_POOL_TIMING line exits 2 with no CRITPATH line', t => {
  const r = run(fixture(t, { pool: [POOL_1, POOL_2.slice(0, 40)] }))
  assert.equal(r.status, 2)
  assert.match(
    r.stdout,
    /CRITPATH_INCOMPLETE: .*\.shard-2: unparseable GATE_POOL_TIMING line \(truncated\)/,
  )
  assert.doesNotMatch(r.stdout, /^CRITPATH /m)
})

test('the ideal counts only test shards and their host test slots: Σ min(fast_jobs, slots), not every fast_jobs', t => {
  const state = fixture(t)
  const logs = join(state, 'merge-logs')
  const gate = readdirSync(logs).find(n => /^merge-batch-1-agents_x-\d+\.log$/.test(n))
  assert.ok(gate)
  const fiveSec = (prefix: string, n: number) =>
    Object.fromEntries(Array.from({ length: n }, (_, i) => [`${prefix}${i}.test.ts`, 5000]))
  const banner = (k: number, role: string) => `worker-gate shard: ${k}/2 role=${role} (fixture)`
  // The check shard (0 tests, fast_jobs 19) prints no fast-suite lines at all.
  writeFileSync(
    join(logs, `${gate}.shard-0`),
    shard({ cpus: 19, jobs: 19, wall: 8, files: null, cpu: {}, pre: [banner(0, 'checks')] }),
  )
  // 27 cores, no spawn waited: the runner's own sizing floor(0.8 x 27) = 21 slots.
  writeFileSync(
    join(logs, `${gate}.shard-1`),
    shard({
      cpus: 27,
      jobs: 24,
      wall: 15,
      files: fiveSec('a', 40),
      cpu: {},
      pre: [banner(1, 'tests')],
    }),
  )
  // The runner's own slot-wait line names the pool (11 slots) and wins over the cpus-derived floor(0.8 x 16) = 12.
  const slotLine = formatTestSlotStats({
    waited: 3,
    acquisitions: 24,
    waitedMs: 1500,
    maxWaitMs: 900,
    slots: 11,
    dir: '/x/test-slots',
    heavy: 0,
    maxWeight: 0,
    watchErrors: 0,
  })
  assert.ok(slotLine)
  writeFileSync(
    join(logs, `${gate}.shard-2`),
    shard({
      cpus: 16,
      jobs: 14,
      wall: 14,
      files: fiveSec('b', 24),
      cpu: {},
      pre: [banner(2, 'tests')],
      post: [slotLine],
    }),
  )
  const r = run(state, '--json')
  assert.equal(r.status, 0, r.stdout + r.stderr)
  const g = JSON.parse(r.stdout).gates[0]
  // work = 64 x 5 s = 320 s over 21 + 11 = 32 test jobs = 10 s (all-shard 24 + 14 + 19 = 57 jobs gave 5.6 s).
  assert.equal(g.testJobs, 32)
  assert.equal(g.idealSec, 10)
  assert.equal(g.waste, 1.5)
  assert.deepEqual(
    g.perShard.map((s: { role: string; files: number; slots: number; slotSource: string }) => [
      s.role,
      s.files,
      s.slots,
      s.slotSource,
    ]),
    [
      ['checks', 0, 15, 'cpus'],
      ['tests', 40, 21, 'cpus'],
      ['tests', 24, 11, 'test-slots'],
    ],
  )
  const text = run(state)
  assert.equal(text.status, 0)
  assert.match(text.stdout, / ideal=10s test_jobs=32 batches=7 waste=1\.5x$/m)
  assert.match(
    text.stdout,
    /^ {4}\S+\.shard-0: role=checks files=0 fast_jobs=19 host_slots=15 \(cpus\) wall=8s$/m,
  )
  assert.match(text.stdout, /^CRITPATH .* shard_waste=1\.5x /m)
})

test('only a banner-attested check shard may lack GATE_FILE_MS: a role=tests shard without it exits 2', t => {
  const state = fixture(t)
  const logs = join(state, 'merge-logs')
  const gate = readdirSync(logs).find(n => /^merge-batch-1-agents_x-\d+\.log$/.test(n))
  assert.ok(gate)
  writeFileSync(
    join(logs, `${gate}.shard-2`),
    shard({
      cpus: 4,
      jobs: 2,
      wall: 12,
      files: null,
      cpu: {},
      pre: ['worker-gate shard: 2/2 role=tests (x)'],
    }),
  )
  const r = run(state)
  assert.equal(r.status, 2, r.stdout + r.stderr)
  assert.match(
    r.stdout,
    /^CRITPATH_INCOMPLETE: \S+\.shard-2: missing GATE_FILE_MS, GATE_FILE_CPU_MS$/m,
  )
  assert.doesNotMatch(r.stdout, /^CRITPATH /m)
})
