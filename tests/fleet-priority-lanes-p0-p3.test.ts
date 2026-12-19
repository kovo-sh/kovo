/**
 * FLEET-PRIORITY-LANES: `p0|p1|p2|p3` (any case) alias `critical|high|normal|low` in the merge-train queue (lib +
 * real CLI), kovo-dispatch (`--priority` / `--merge-priority` + DAG `priority`, real CLI), and run-batch job
 * `priority` (real CLI). Pool admission: a saturated pool frees capacity P0 > P1 > P2 > P3 across concurrent batches
 * via the shared waiting board (process-local and file-backed), and a bounded age boost (one lane per interval, never
 * above P0) keeps P2/P3 from starving in both pool admission and the merge train. Injected clocks, no real sleeps.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  agedPriority,
  normalizeTicketPriority,
  parseTicketPriority,
  priorityAgeBoostMs,
  selectPriorityBatch,
} from '../scripts/lib/merge-train-priority.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const q = await import(pathToFileURL(QUEUE).href)
const adm = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'run-batch-admission.mjs')).href
)

const MIN = 60_000
const sha = (i: number) => i.toString(16).padStart(40, 'a')

function tempDir(t: TestContext, prefix: string) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('p0..p3 aliases normalize case-insensitively; lane names stay canonical; unknown values throw', () => {
  const cases: Array<[string, string]> = [
    ['p0', 'critical'],
    ['P1', 'high'],
    [' p2 ', 'normal'],
    ['P3', 'low'],
    ['HIGH', 'high'],
    ['Low', 'low'],
  ]
  for (const [raw, lane] of cases) {
    assert.equal(normalizeTicketPriority(raw), lane, raw)
    assert.equal(parseTicketPriority(raw), lane, raw)
  }
  assert.equal(
    normalizeTicketPriority('p4'),
    'p4',
    'unknown values pass through for the caller to report',
  )
  assert.equal(parseTicketPriority(undefined), null)
  assert.throws(
    () => parseTicketPriority('p4'),
    /one of critical\|high\|normal\|low \(got 'p4'\); aliases p0\|p1\|p2\|p3/,
  )
})

test('merge-train CLI --priority P0 stores the critical lane', t => {
  const dir = tempDir(t, 'kovo-fleet-lane-q-')
  const env = { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(dir) }
  const enq = spawnSync(
    process.execPath,
    [
      QUEUE,
      'enqueue',
      '--branch',
      'agents/hot',
      '--sha',
      sha(1),
      '--priority',
      'P0',
      '--critical-reason',
      'merge-infra',
      '--skip-check',
    ],
    { cwd: dir, env, encoding: 'utf8' },
  )
  assert.equal(enq.status, 0, enq.stderr)
  assert.equal(JSON.parse(enq.stdout).priority, 'critical')
  assert.equal(
    q.enqueueBranch(
      { branch: 'agents/bg', sha: sha(2), priority: 'p3' },
      { file: join(dir, 'x.json') },
    ).priority,
    'low',
  )
})

test('kovo-dispatch: --priority / --merge-priority aliases and DAG per-job priority (real process)', t => {
  const root = tempDir(t, 'kovo-fleet-lane-kd-')
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  const env = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }
  const cli = (args: string[]) =>
    spawnSync(process.execPath, [DISPATCH, ...args], { cwd: repo, env, encoding: 'utf8' })
  type PlanJob = { stream: string; mergePriority?: string; runBatchJob: { priority?: string } }
  const plan = (args: string[]) => {
    const r = cli([...args, '--dry-run', '--json'])
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout).jobs as PlanJob[]
  }
  const single = ['--stream', 'fx', '--prompt-file', brief]

  const [p1] = plan([...single, '--priority', 'P1'])
  assert.equal(p1.runBatchJob.priority, 'high', 'pool admission lane')
  assert.equal(p1.mergePriority, 'high', '--priority is the default merge lane')
  const [split] = plan([...single, '--priority=p3', '--merge-priority', 'P0'])
  assert.deepEqual([split.runBatchJob.priority, split.mergePriority], ['low', 'critical'])
  const bad = cli([...single, '--priority', 'p9', '--dry-run'])
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /--priority must be one of critical\|high\|normal\|low \(got "p9"\)/)

  const dag = join(root, 'dag.json')
  writeFileSync(
    dag,
    JSON.stringify([
      { stream: 'fix', promptFile: brief, priority: 'P0' },
      { stream: 'bg', promptFile: brief, priority: 'p3', mergePriority: 'p2' },
      { stream: 'dflt', promptFile: brief },
    ]),
  )
  const lanes = Object.fromEntries(
    plan(['--dag', dag, '--priority', 'p1']).map(j => [
      j.stream,
      [j.runBatchJob.priority, j.mergePriority],
    ]),
  )
  assert.deepEqual(lanes, {
    fix: ['critical', 'critical'],
    bg: ['low', 'normal'],
    dflt: ['high', 'high'],
  })
  writeFileSync(dag, JSON.stringify([{ stream: 'x', promptFile: brief, priority: 'urgent' }]))
  const badDag = cli(['--dag', dag, '--dry-run'])
  assert.equal(badDag.status, 2)
  assert.match(badDag.stderr, /\(x\) priority must be one of critical\|high\|normal\|low/)
})

test('run-batch (real process): saturated --max-parallel 1 starts P0 > P1 > P2 > P3, FIFO within a lane', t => {
  const dir = tempDir(t, 'kovo-fleet-lane-rb-')
  const order = join(dir, 'order.txt')
  const job = (name: string, priority?: string) => ({
    name,
    cmd: `echo ${name} >> ${order}`,
    ...(priority ? { priority } : {}),
  })
  const jobs = join(dir, 'jobs.json')
  writeFileSync(
    jobs,
    JSON.stringify([
      job('bg', 'P3'),
      job('feat'),
      job('fix', 'p0'),
      job('cut', 'high'),
      job('feat2', 'p2'),
    ]),
  )
  const env = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }
  const run = (file: string) =>
    spawnSync(
      process.execPath,
      [
        RUN_BATCH,
        '--pool',
        'off',
        '--max-parallel',
        '1',
        '--log-dir',
        join(dir, 'logs'),
        '--jobs-file',
        file,
      ],
      {
        cwd: dir,
        env,
        encoding: 'utf8',
      },
    )
  const r = run(jobs)
  assert.equal(r.status, 0, r.stderr + r.stdout)
  assert.deepEqual(readFileSync(order, 'utf8').trim().split('\n'), [
    'fix',
    'cut',
    'feat',
    'feat2',
    'bg',
  ])

  writeFileSync(jobs, JSON.stringify([job('x', 'p7')]))
  const bad = run(jobs)
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /job "x" has an invalid priority "p7"/)
})

/** A pool of `free` slots on node n1: place consumes one, an empty pool is a capacity wait. */
function fakeLedger(pool: { free: number }) {
  const placed: string[] = []
  return {
    placed,
    size: 0,
    place(job: { name: string }, { nodes }: { nodes: Array<{ name: string }> }) {
      if (nodes.length && pool.free > 0) {
        pool.free--
        placed.push(job.name)
        return {
          decision: { action: 'place', node: nodes[0].name },
          lease: { id: job.name },
          activeLeases: 1,
        }
      }
      return {
        decision: {
          action: 'wait',
          reason: 'pool_saturated',
          bestNode: nodes[0]?.name,
          bestHeadroom: 0,
        },
        lease: null,
        activeLeases: 1,
      }
    },
  }
}

const VIEW = [{ name: 'n1' }]

function boards(t: TestContext, dir: string | null, now: () => number, boostMs = 20 * MIN) {
  const make = () =>
    adm.createAdmissionBoard({ env: {}, dir, now, boostMs, stderr: process.stderr })
  const all = [make(), make(), make(), make()]
  t.after(() => all.forEach(b => b.close()))
  return all
}

for (const store of ['process-local', 'file-backed'] as const) {
  test(`saturated pool admits P0/P1 before P2/P3 across concurrent batches (${store} board)`, t => {
    const dir =
      store === 'file-backed' ? join(tempDir(t, 'kovo-fleet-lane-board-'), 'waiters') : null
    let clock = 0
    const [b3, b2, b1, b0] = boards(t, dir, () => clock)
    const pool = { free: 0 }
    const ledger = fakeLedger(pool)
    const jobs = {
      p3: { name: 'bg', priority: 'low', pendingSince: 0 },
      p2: { name: 'feat', pendingSince: 0 },
      p1: { name: 'cut', priority: 'high', pendingSince: 0 },
      p0: { name: 'fix', priority: 'critical', pendingSince: 0 },
    }
    // Saturated: every batch's job posts itself on the shared board (lower lanes probe first).
    for (const [b, j] of [
      [b3, jobs.p3],
      [b2, jobs.p2],
      [b1, jobs.p1],
      [b0, jobs.p0],
    ] as const)
      assert.equal(adm.admitPending(ledger, j, VIEW, b).decision.action, 'wait')
    if (dir) assert.equal(readdirSync(dir).length, 4, 'one waiter file per job')

    // One slot frees; the P3 / P2 / P1 batches re-probe FIRST yet yield to the waiting P0.
    pool.free = 1
    clock = 5 * MIN
    for (const [b, j] of [
      [b3, jobs.p3],
      [b2, jobs.p2],
      [b1, jobs.p1],
    ] as const) {
      const { decision } = adm.admitPending(ledger, j, VIEW, b)
      assert.equal(decision.reason, adm.PRIORITY_YIELD_REASON, j.name)
      assert.equal(decision.behind, 'fix:critical')
    }
    assert.equal(adm.admitPending(ledger, jobs.p0, VIEW, b0).decision.action, 'place')
    // Next slot: P1 next, then P2, then P3.
    for (const [winner, b] of [
      [jobs.p1, b1],
      [jobs.p2, b2],
      [jobs.p3, b3],
    ] as const) {
      pool.free = 1
      if (winner !== jobs.p3) {
        const { decision } = adm.admitPending(ledger, jobs.p3, VIEW, b3)
        assert.equal(decision.reason, adm.PRIORITY_YIELD_REASON, `p3 yields to ${winner.name}`)
      }
      assert.equal(adm.admitPending(ledger, winner, VIEW, b).decision.action, 'place')
    }
    assert.deepEqual(ledger.placed, ['fix', 'cut', 'feat', 'bg'])
    if (dir) assert.deepEqual(readdirSync(dir), [], 'admitted jobs leave the board')
  })
}

test('a lightweight job never yields; nodes a P0 does not wait on stay open; dead-PID waiters are pruned', t => {
  const dir = join(tempDir(t, 'kovo-fleet-lane-misc-'), 'waiters')
  const [low, high] = boards(t, dir, () => 0)
  const pool = { free: 0 }
  const ledger = fakeLedger(pool)
  adm.admitPending(ledger, { name: 'fix', priority: 'critical', pendingSince: 0 }, VIEW, high)
  pool.free = 2
  const light = adm.admitPending(
    ledger,
    { name: 'ops', priority: 'low', lightweight: true, pendingSince: 0 },
    VIEW,
    low,
  )
  assert.equal(light.decision.action, 'place')
  const other = adm.admitPending(
    ledger,
    { name: 'bg', priority: 'low', pendingSince: 0 },
    [{ name: 'n2' }],
    low,
  )
  assert.equal(other.decision.action, 'place', 'only contested nodes are yielded')

  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  const ghost = {
    owner: 'ghost',
    pid: Number(dead.stdout),
    job: 'gone',
    priority: 'critical',
    since: 0,
    nodes: ['n9'],
  }
  writeFileSync(join(dir, 'ghost.gone.json'), JSON.stringify(ghost))
  assert.deepEqual(
    low.contested({ name: 'bg', priority: 'low', pendingSince: 0 }, [{ name: 'n9' }]),
    { kind: 'clear' },
  )
  assert.ok(!readdirSync(dir).includes('ghost.gone.json'), 'reader pruned the dead waiter')
})

test('age boost: one lane per interval, never above P0; a long-waiting P3 stops yielding to a fresh P0', t => {
  const B = 20 * MIN
  assert.equal(agedPriority('low', 19 * MIN, B), 'low')
  assert.equal(agedPriority('low', 20 * MIN, B), 'normal')
  assert.equal(agedPriority('low', 41 * MIN, B), 'high')
  assert.equal(agedPriority('low', 10 * 60 * MIN, B), 'critical', 'bounded: never above P0')
  assert.equal(agedPriority('normal', 10 * 60 * MIN, 0), 'normal', '0 disables the boost')
  assert.equal(priorityAgeBoostMs({}), B, 'default 20m')
  assert.equal(priorityAgeBoostMs({ KOVO_PRIORITY_AGE_BOOST_SEC: '60' }), MIN)
  assert.throws(
    () => priorityAgeBoostMs({ KOVO_PRIORITY_AGE_BOOST_SEC: 'soon' }),
    /non-negative integer/,
  )

  // Ordering inside one batch: a P3 pending for 41m (-> P1) outranks a fresh P2 but not a fresh P0.
  const now = 41 * MIN
  const ordered = adm.orderByPriority(
    [
      { name: 'fresh-p2', pendingSince: now },
      { name: 'old-p3', priority: 'low', pendingSince: 0 },
      { name: 'fresh-p0', priority: 'critical', pendingSince: now },
    ],
    { nowMs: now, boostMs: B },
  )
  assert.deepEqual(
    ordered.map((j: { name: string }) => j.name),
    ['fresh-p0', 'old-p3', 'fresh-p2'],
  )

  // Across batches: a P0 flood keeps re-posting fresh waiters; the P3 yields until it has aged to P0 (60m).
  let clock = 0
  const [lowB, highB] = boards(t, null, () => clock)
  const pool = { free: 0 }
  const ledger = fakeLedger(pool)
  const bg = { name: 'bg', priority: 'low', pendingSince: 0 }
  adm.admitPending(ledger, bg, VIEW, lowB)
  pool.free = 1
  for (clock = 0; clock < 60 * MIN; clock += 10 * MIN) {
    highB.wait({ name: 'fix', priority: 'critical', pendingSince: clock }, VIEW)
    assert.equal(
      adm.admitPending(ledger, bg, VIEW, lowB).decision.reason,
      adm.PRIORITY_YIELD_REASON,
      `t=${clock / MIN}m`,
    )
  }
  clock = 60 * MIN
  highB.wait({ name: 'fix', priority: 'critical', pendingSince: clock }, VIEW)
  assert.equal(
    adm.admitPending(ledger, bg, VIEW, lowB).decision.action,
    'place',
    'aged P3 ties P0: no more yielding',
  )
})

test('merge-train age boost: a P3 ticket waiting 40m outranks a fresh P2; aged tickets cap at P0', t => {
  const dir = tempDir(t, 'kovo-fleet-lane-mt-')
  const env = { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(dir) }
  const run = (
    name: string,
    tickets: Array<[string, number, string | undefined]>,
    boostSec?: string,
  ) => {
    const file = join(dir, `${name}.json`)
    for (const [i, [branch, minute, priority]] of tickets.entries()) {
      const now = () => new Date(Date.UTC(2026, 11, 11, 0, minute, 0)).toISOString()
      // One commit per ticket: same-SHA tickets dedup (merge-train-reslice.mts sameShaVerdict).
      q.enqueueBranch(
        { branch, sha: sha(minute * 10 + i + 1), priority, criticalReason: 'merge-infra' },
        { file, now },
      )
    }
    const e = boostSec === undefined ? env : { ...env, KOVO_PRIORITY_AGE_BOOST_SEC: boostSec }
    // `max` 1 isolates the lead lane (E2L-BACKLOG a: spare slots otherwise fill with the lower lanes).
    const dequeue = (max = Infinity): string[] =>
      (q.dequeueReadyBatch({ file, soloSlots: 4, env: e, max }) as Array<{ branch: string }>)
        .map(c => c.branch)
        .sort()
    return dequeue
  }
  const aged = run('aged', [
    ['agents/bg', 0, 'p3'],
    ['agents/feat', 40, 'P2'],
  ])
  assert.deepEqual(aged(1), ['agents/bg'], 'P3 aged 40m -> P1 lane beats a fresh P2')
  assert.deepEqual(aged(), ['agents/feat'])

  const off = run(
    'off',
    [
      ['agents/bg', 0, 'p3'],
      ['agents/feat', 40, 'P2'],
    ],
    '0',
  )
  assert.deepEqual(off(1), ['agents/feat'], 'KOVO_PRIORITY_AGE_BOOST_SEC=0 disables the boost')

  const capped = run(
    'capped',
    [
      ['agents/bg', 0, 'p3'],
      ['agents/fix', 59, 'p0'],
      ['agents/cut', 59, 'p1'],
    ],
    '600',
  )
  // P0-RECALL-PREEMPT: a: the aged P3 reaches the P0 lane (never above it) but never leads or displaces a true P0
  // batch's members; ACCELERATE-WAVE2: b: the P1 (its own priority) fills the P0 batch's first spare slot;
  // E2L-NORMAL-STARVE a: the P3 (its own priority `low`) only fills a slot left after them.
  assert.deepEqual(
    capped(2),
    ['agents/cut', 'agents/fix'],
    'a true P0 batch holds its P0s + enqueued P1s ahead of any aged ticket',
  )
  assert.deepEqual(capped(), ['agents/bg'])
})

test('merge-train lane pick: a true P0 batch excludes age-boosted tickets sharing its lane', () => {
  const B = 20 * MIN
  const now = Date.parse('2026-12-12T10:00:00Z')
  const at = (minAgo: number) => new Date(now - minAgo * MIN).toISOString()
  const ready = [
    { branch: 'agents/old-normal-a', priority: 'normal', enqueuedAt: at(90) },
    { branch: 'agents/old-normal-b', priority: 'normal', enqueuedAt: at(80) },
    { branch: 'agents/true-p0', priority: 'critical', enqueuedAt: at(30) },
  ]
  const pick = selectPriorityBatch(ready, null, 2, { nowMs: now, boostMs: B }, null)
  assert.equal(pick.lane, 'critical', 'the aged backlog shares the P0 lane')
  assert.deepEqual(
    pick.picked.map(e => e.branch),
    ['agents/true-p0', 'agents/old-normal-a'],
    'P0-RECALL-PREEMPT: a: the P0 keeps its slot; only the oldest-normal rider joins (NORMAL-LANE-STARVE: a)',
  )
  const tight = selectPriorityBatch(ready, null, 1, { nowMs: now, boostMs: B }, null)
  assert.deepEqual(
    tight.picked.map(e => e.branch),
    ['agents/true-p0'],
    'the boosted backlog never takes a P0 slot',
  )
  const after = selectPriorityBatch(
    ready.slice(0, 2),
    'critical',
    2,
    { nowMs: now, boostMs: B },
    null,
  )
  assert.deepEqual(
    after.picked.map(e => e.branch),
    ['agents/old-normal-a', 'agents/old-normal-b'],
    'without a true P0 the boosted backlog batches normally',
  )
})

test('merge-train lane pick: lane rotation never hands a waiting true P0 turn to a lower lane', () => {
  const now = Date.parse('2026-12-12T10:00:00Z')
  const at = (minAgo: number) => new Date(now - minAgo * MIN).toISOString()
  const ready = [
    { branch: 'agents/fresh-high', priority: 'high', enqueuedAt: at(5) },
    { branch: 'agents/true-p0', priority: 'critical', enqueuedAt: at(4) },
  ]
  const pick = selectPriorityBatch(ready, 'critical', 1, { nowMs: now, boostMs: 20 * MIN }, null)
  assert.equal(pick.lane, 'critical')
  assert.deepEqual(
    pick.picked.map(e => e.branch),
    ['agents/true-p0'],
  )
  const noP0 = selectPriorityBatch(
    [ready[0]!],
    'critical',
    1,
    { nowMs: now, boostMs: 20 * MIN },
    null,
  )
  assert.equal(noP0.lane, 'high', 'without a true P0 the rotation still serves lower lanes')
})
