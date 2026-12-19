/**
 * KILL-USELESS-WAKEUPS b + c-wire: the drainer settles dispatch exit 75 (QUEUE_WAIT_TIMEOUT) and transient exit 1
 * outcomes itself (requeue with backoff / merge-train delegation, bounded per item) instead of waking the
 * coordinator, forwards every WaveLaunchJob field into the dispatch manifest, and kovo-dispatch `--validate` runs
 * the pre-spawn validator alone.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import test from 'node:test'
import type { TestContext } from 'node:test'
import {
  backedOffIds,
  classifyExitOne,
  classifyQueueWaitExit,
  decideDispatchExit,
  readRequeueState,
  REQUEUE_POLICY,
  requeueStatePath,
  settleDispatchExit,
  transientRetryIds,
  writeRequeueState,
} from '../scripts/lib/coord-backlog-drainer-requeue.mts'
import type { RequeueState } from '../scripts/lib/coord-backlog-drainer-requeue.mts'
import { planWave } from '../scripts/lib/coord-backlog-drainer.mts'
import { generatedBrief, readBacklog, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { QUEUE_WAIT_BUDGET_SEC } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import type { WaveLaunchJob } from '../scripts/wave-ledger.mts'

const ROOT = join(import.meta.dirname, '..')
const DRAINER = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const DISPATCH = join(ROOT, 'scripts/kovo-dispatch.mjs')
const DAG_MOD = pathToFileURL(join(ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')).href
const { formatDagSummary } = (await import(DAG_MOD)) as {
  formatDagSummary(
    nodes: { id: string; kind: string }[],
    results: Map<string, { status: string; exit: number | null; detail: string | null }>,
    exitCode: number,
  ): string
}
const { parseDispatchArgs } = (await import(pathToFileURL(DISPATCH).href)) as {
  parseDispatchArgs(
    argv: string[],
    opts: { env: Record<string, string>; cwd: string },
  ): { jobs: Record<string, unknown>[]; dag: Record<string, unknown>[] }
}
const T0 = '2026-12-16T00:00:00.000Z'
const NOW = Date.parse(T0)
const GB_KB = 1024 * 1024

const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: T0,
  updatedAt: T0,
  ...options,
})

/** The dispatcher's stdout: per-job summary rows, then the DAG_DONE table (kovo-dispatch-dag formatDagSummary). */
const dagStdout = (
  rows: { id: string; status: string; exit: string; detail: string; job?: string }[],
) =>
  [
    ...rows.flatMap(r => (r.job ? [r.job] : [])),
    `[kovo-dispatch] DAG_DONE exit=1 jobs=${rows.length} ok=0 failed=1 skipped=0`,
    'ID | KIND | STATUS | EXIT | REPAIRED | DETAIL',
    ...rows.map(r => `${r.id} | job | ${r.status} | ${r.exit} | 0 | ${r.detail}`),
    '',
  ].join('\n')

type NodeResult = { status: string; exit: number | null; detail: string | null }
/** The real dispatcher DAG_DONE table (formatDagSummary), the producer the exit-75 classifier reads. */
const producedSummary = (exitCode: number, rows: Record<string, NodeResult>) =>
  formatDagSummary(
    Object.keys(rows).map(id => ({ id, kind: 'job' })),
    new Map(Object.entries(rows)),
    exitCode,
  )
const waitTimeout: NodeResult = { status: 'failed', exit: 75, detail: 'queue-wait-timeout' }
const timedOutAB = producedSummary(75, { a: waitTimeout, b: waitTimeout })

const alive = () => null
const decide = (code: number, ids: string[], stdout = '', state: RequeueState = {}) =>
  decideDispatchExit({ code, ids, stdout, state, now: NOW, deadUpstream: alive })

test('the 2h queue-wait cliff stays the operator budget (never lowered by the requeue)', () => {
  assert.equal(QUEUE_WAIT_BUDGET_SEC, 7200)
})

test('exit 75 requeues with a backoff up to maxExit75Requeues, then escalates once; a dead upstream escalates', () => {
  let state: RequeueState = {}
  for (let n = 1; n <= REQUEUE_POLICY.maxExit75Requeues; n++) {
    const d = decide(75, ['a', 'b'], timedOutAB, state)
    assert.equal(d.kind, 'requeue')
    if (d.kind !== 'requeue') return
    assert.deepEqual([d.cause, d.force, d.unstarted], ['queue-wait-timeout', [], ['a', 'b']])
    assert.deepEqual(d.state.a, {
      exit75: n,
      transient: 0,
      notBefore: NOW + REQUEUE_POLICY.backoffMs,
    })
    state = d.state
  }
  assert.deepEqual([...backedOffIds(state, NOW)], ['a', 'b'])
  assert.deepEqual([...backedOffIds(state, NOW + REQUEUE_POLICY.backoffMs)], [])
  const spent = decide(75, ['a', 'b'], timedOutAB, state)
  assert.equal(spent.kind, 'escalate')
  assert.match(
    spent.kind === 'escalate' ? String(spent.why) : '',
    /exit 75 requeues exhausted \(4\)/,
  )
  assert.deepEqual(spent.kind === 'escalate' ? spent.state : null, {})

  const dead = decideDispatchExit({
    ...{
      code: 75,
      ids: ['a'],
      stdout: producedSummary(75, { a: waitTimeout }),
      state: {},
      now: NOW,
    },
    deadUpstream: () => 'agents/upstream-gone',
  })
  assert.deepEqual(dead, {
    kind: 'escalate',
    why: 'upstream agents/upstream-gone is gone',
    state: {},
  })
})

test('exit 75 escalates unless the DAG summary proves every non-ok node a wait timeout or skipped dependent', () => {
  // finalExitCode reports the FIRST failure: a later genuine node failure must not hide behind a timeout.
  const masked = producedSummary(75, {
    a: waitTimeout,
    b: { status: 'failed', exit: 1, detail: 'merge-failed' },
  })
  const d = decide(75, ['a', 'b'], masked, { a: { exit75: 1, transient: 0, notBefore: 0 } })
  assert.deepEqual(d, { kind: 'escalate', why: 'b failed exit 1 (merge-failed)', state: {} })
  for (const [stdout, why] of [
    ['', 'no DAG_DONE summary'],
    [producedSummary(75, { a: waitTimeout }), 'b missing from the DAG summary'],
    [
      producedSummary(75, { a: { status: 'ok', exit: 0, detail: null }, b: waitTimeout }),
      'exit 75 with no timed-out wait',
    ],
  ] as const) {
    const ids = why.startsWith('exit 75') ? ['a'] : ['a', 'b']
    const cls = classifyQueueWaitExit(stdout, ids)
    assert.deepEqual(cls, { kind: 'genuine', why })
  }
  // A non-timeout exit 75 detail (e.g. the dispatch-wide wait failure) is never presumed transient.
  const other = producedSummary(75, {
    a: { status: 'failed', exit: 75, detail: 'queue-wait-failed' },
  })
  assert.equal(decide(75, ['a'], other).kind, 'escalate')

  // Timed-out transient retries relaunch over their branch (force); skipped dependents only wait the backoff.
  const mixed = producedSummary(75, {
    a: { status: 'ok', exit: 0, detail: null },
    r: { status: 'failed', exit: 75, detail: 'exclusive-wait-timeout' },
    u: waitTimeout,
    s: { status: 'skipped-upstream-failed', exit: null, detail: 'unreachable' },
  })
  const state: RequeueState = { r: { exit75: 0, transient: 1, notBefore: 0 } }
  const req = decide(75, ['a', 'r', 'u', 's'], mixed, state)
  assert.equal(req.kind, 'requeue')
  if (req.kind !== 'requeue') return
  assert.deepEqual([req.force, req.unstarted], [['r'], ['u', 's']])
  const nb = NOW + REQUEUE_POLICY.backoffMs
  assert.deepEqual(req.state, {
    r: { exit75: 1, transient: 1, notBefore: nb },
    u: { exit75: 1, transient: 0, notBefore: nb },
    s: { exit75: 0, transient: 0, notBefore: nb },
  })
})

test('settle: a requeue that would strand a started (non-retry) branch escalates and releases nothing', t => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-requeue-strand-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
    assert.equal(r.status, 0, String(r.stderr))
  }
  git('init', '-q')
  git('commit', '-q', '--allow-empty', '-m', 'init')
  git('branch', 'agents/started')
  const backlog = join(dir, 'coord-backlog.jsonl')
  const claimed = (id: string) =>
    JSON.stringify({ ...item(id), status: 'claimed', claimedBy: 'coord-backlog-drainer' })
  const settle = (ids: string[], stdout: string) =>
    settleDispatchExit({
      ...{ code: 75, ids, stdout, backlog, repoDir: dir, launches: null },
      ...{ stateDir: dir, trainQueue: join(dir, 'q.json'), now: NOW },
    })
  writeFileAtomic(backlog, `${claimed('started')}\n${claimed('fresh')}\n`)
  const stranded = settle(['started'], producedSummary(75, { started: waitTimeout }))
  assert.equal(stranded.kind, 'escalate')
  assert.match(stranded.kind === 'escalate' ? String(stranded.why) : '', /strand started started/)
  assert.deepEqual(stranded.released, [])
  assert.deepEqual(readRequeueState(requeueStatePath(dir)), {})
  assert.deepEqual(
    readBacklog(backlog).map(i => i.status),
    ['claimed', 'claimed'],
  )
  // No branch: the timed-out claim reopens and its backoff persists.
  const fresh = settle(['fresh'], producedSummary(75, { fresh: waitTimeout }))
  assert.deepEqual([fresh.kind, fresh.released], ['requeue', ['fresh']])
  assert.equal(readRequeueState(requeueStatePath(dir)).fresh?.exit75, 1)
  assert.deepEqual(
    readBacklog(backlog).map(i => i.status),
    ['claimed', 'open'],
  )
})

test('exit 1: still-queued is delegated, unattested / PRECHECK_CONFLICT retry twice, genuine failures escalate', () => {
  const queued = dagStdout([{ id: 's1', status: 'failed', exit: '1', detail: 'still-queued' }])
  assert.deepEqual(decide(1, ['s1'], queued), { kind: 'delegated', inFlight: ['s1'] })

  const unattested = dagStdout([
    { id: 's1', status: 'failed', exit: '1', detail: 'premerge-head-unattested' },
    { id: 's2', status: 'skipped-upstream-failed', exit: '-', detail: '-' },
    { id: 's3', status: 'failed', exit: '1', detail: 'still-queued' },
  ])
  let state: RequeueState = {}
  for (let n = 1; n <= REQUEUE_POLICY.maxTransientRetries; n++) {
    const d = decide(1, ['s1', 's2', 's3'], unattested, state)
    assert.equal(d.kind, 'requeue', JSON.stringify(d))
    if (d.kind !== 'requeue') return
    assert.deepEqual([d.cause, d.force, d.unstarted], ['transient', ['s1'], ['s2']])
    assert.equal(d.state.s1?.transient, n)
    assert.equal(d.state.s2?.transient, 0, 'a skipped dependent spends no retry')
    assert.equal(d.state.s3, undefined, 'the still-queued node stays with the merge train')
    state = d.state
  }
  assert.deepEqual([...transientRetryIds(state)], ['s1'])
  assert.equal(decide(1, ['s1', 's2', 's3'], unattested, state).kind, 'escalate')

  const precheck = dagStdout([
    {
      id: 's1',
      status: 'failed',
      exit: '1',
      detail: 'merge-failed',
      job: 's1 | dag | opus | w1 | 3 | merge-failed merge=failed\n    merge-stream: PRECHECK_CONFLICT src/a.ts',
    },
  ])
  assert.equal(classifyExitOne(precheck, ['s1']).kind, 'transient')

  const genuine = dagStdout([{ id: 's1', status: 'failed', exit: '1', detail: 'merge-failed' }])
  assert.equal(classifyExitOne(genuine, ['s1']).kind, 'genuine')
  assert.equal(classifyExitOne('no summary at all\n', ['s1']).kind, 'genuine')
  assert.equal(decide(42, ['s1'], unattested).kind, 'escalate', 'exit 42 safeguard never requeues')
  assert.deepEqual(decide(0, ['s1'], '', state), { kind: 'complete', state: { s2: state.s2! } })
})

test('the retry state file round-trips and a malformed one fails loudly', t => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-requeue-state-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = requeueStatePath(dir)
  assert.deepEqual(readRequeueState(path), {})
  writeRequeueState(path, { a: { exit75: 1, transient: 0, notBefore: NOW } })
  assert.deepEqual(readRequeueState(path), { a: { exit75: 1, transient: 0, notBefore: NOW } })
  writeFileSync(path, '{"schema":"other"}')
  assert.throws(() => readRequeueState(path), /not a kovo\.drainer-requeue\.v1 document/)
})

test('a wave job forwards every WaveLaunchJob field into the manifest the real dispatcher parses', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-requeue-wave-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const brief = join(dir, 'wave-full.md')
  writeFileSync(brief, generatedBrief(item('wave-full')))
  const job: WaveLaunchJob = {
    brief,
    lease: ['notes/wave-full.md'],
    model: 'opus',
    allowKernel: false,
    targetBranch: 'int/requeue-fixture',
    promoteMain: true,
    afterBranches: ['agents/upstream-fixture'],
    kernelReview: true,
    allowRawSecurityTerms: true,
    effort: 'high',
  }
  const remote = {
    ...{
      name: 'kovo-worker-1',
      host: 'kovo-worker-1',
      online: true,
      local: false,
      interactive: false,
    },
    ...{ hasClaude: true, hasDocker: true, load1: 0.5, load5: 0.5, nproc: 16 },
    ...{ memTotalKb: 64 * GB_KB, memAvailKb: 56 * GB_KB },
  }
  const fleet = {
    ...{
      red: false,
      trainStall: { stalled: false, reasons: [] },
      liveWip: 0,
      busyJobs: [],
      starting: [],
    },
    ...{ unleased: [], pool: { leases: [], lastPlacedAt: {}, gateDemand: null }, p0Streams: [] },
    sprintLock: { kind: 'inactive' as const },
    subsystemLocks: {
      ...{ lockDir: join(dir, 'locks'), queuePath: join(dir, 'q.json') },
      ...{ owner: 'coord-backlog-drainer', pid: process.pid },
    },
  }
  const ready = [{ wave: 'w-full', stream: 'wave-full', approvedAt: T0, job }]
  const plan = await planWave([], fleet, {
    ...{ maxWip: Infinity, repoDir: ROOT, stateDir: join(dir, 'state'), now: NOW },
    probe: async () => [remote],
    waveFeed: { ledgerPath: join(dir, 'wave-ledger.json'), ready },
  })
  assert.equal(plan.status, 'planned', JSON.stringify(plan))
  if (plan.status !== 'planned') return
  const [row] = plan.wave.manifest.jobs
  const { brief: _b, lease: _l, ...fields } = job
  for (const [key, value] of Object.entries(fields))
    assert.deepEqual((row as Record<string, unknown>)[key], value, key)
  mkdirSync(dirname(plan.wave.manifestPath), { recursive: true })
  for (const b of plan.wave.briefs) writeFileSync(b.path, b.text)
  writeFileSync(plan.wave.manifestPath, JSON.stringify(plan.wave.manifest))
  const parsed = parseDispatchArgs(['--dag', plan.wave.manifestPath], { env: {}, cwd: dir })
  const node = parsed.dag.find(n => n.id === 'wave-full')
  assert.deepEqual(node?.afterBranches, ['agents/upstream-fixture'])
  assert.equal(node?.targetBranch, 'int/requeue-fixture')
  const parsedJob = parsed.jobs.find(j => j.stream === 'wave-full')
  assert.equal(parsedJob?.effort, 'high')
  assert.equal(parsedJob?.kernelReview, true)
})

// --- real drainer + real dispatch child process (the dispatcher's exit is pinned by a node --import preload) ---

const HEALTHY_PROBE = `echo "0.1 0.1 16 ${64 * GB_KB} ${56 * GB_KB} 1 1"`
const PRELOAD = `if (process.argv[1]?.endsWith('/scripts/kovo-dispatch.mjs')) {
  const { readFileSync } = await import('node:fs')
  process.stdout.write(readFileSync(process.env.FAKE_DISPATCH_STDOUT, 'utf8'))
  process.exit(Number(process.env.FAKE_DISPATCH_EXIT))
}
`

function drainerFixture(t: TestContext, id: string, exit: number, stdout: string) {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-requeue-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${HEALTHY_PROBE}\n`, { mode: 0o700 })
  writeFileSync(join(dir, 'preload.mjs'), PRELOAD)
  writeFileSync(join(dir, 'dispatch.out'), stdout)
  const backlog = join(dir, 'coord-backlog.jsonl')
  writeFileAtomic(backlog, `${JSON.stringify(item(id))}\n`)
  const env = {
    ...process.env,
    ...suiteStateEnv(dir),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
    NODE_OPTIONS: `--import=${pathToFileURL(join(dir, 'preload.mjs')).href}`,
    FAKE_DISPATCH_STDOUT: join(dir, 'dispatch.out'),
    FAKE_DISPATCH_EXIT: String(exit),
  }
  const once = () =>
    spawnSync(process.execPath, [DRAINER, '--once', '--json'], { env, encoding: 'utf8' })
  const events = (stdout: string) =>
    stdout
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line) as Record<string, unknown>)
  return { dir, backlog, once, events }
}

test(
  'real CLI: a dispatch exit 75 is requeued silently with a backoff, and escalates once exhausted',
  { timeout: 30_000 },
  t => {
    const id = `requeue-75-${process.pid}`
    const fx = drainerFixture(t, id, 75, producedSummary(75, { [id]: waitTimeout }))
    const first = fx.once()
    assert.equal(first.status, 0, first.stderr)
    const statuses = fx.events(first.stdout).map(e => e.status)
    assert.deepEqual(statuses.slice(-2), ['dispatched', 'dispatch-requeued'], first.stdout)
    assert.doesNotMatch(first.stderr, /dispatch failed/)
    assert.equal(readBacklog(fx.backlog)[0]?.status, 'open')
    const statePath = requeueStatePath(fx.dir)
    assert.equal(readRequeueState(statePath)[id]?.exit75, 1)

    // Inside the backoff the open item is never planned again.
    const held = fx.once()
    assert.equal(held.status, 0, held.stderr)
    assert.deepEqual(fx.events(held.stdout).at(-1), {
      status: 'blocked',
      reason: 'no-eligible-items',
    })

    // Budget spent: the next exit 75 escalates exactly once (claim retained, non-zero drainer exit, state dropped).
    writeRequeueState(statePath, {
      [id]: { exit75: REQUEUE_POLICY.maxExit75Requeues, transient: 0, notBefore: 0 },
    })
    const spent = fx.once()
    assert.equal(spent.status, 75, spent.stderr)
    const failed = fx.events(spent.stdout).at(-1)
    assert.equal(failed?.status, 'dispatch-failed')
    assert.match(String(failed?.message), /exit 75 requeues exhausted/)
    assert.equal(readBacklog(fx.backlog)[0]?.status, 'claimed')
    assert.deepEqual(readRequeueState(statePath), {})
  },
)

test(
  'real CLI: an exit 75 masking a genuine node failure escalates as dispatch-failed',
  { timeout: 30_000 },
  t => {
    const id = `requeue-75-masked-${process.pid}`
    const stdout = producedSummary(75, {
      [id]: { status: 'failed', exit: 1, detail: 'merge-failed' },
    })
    const fx = drainerFixture(t, id, 75, stdout)
    const run = fx.once()
    assert.equal(run.status, 75, run.stderr)
    const failed = fx.events(run.stdout).at(-1)
    assert.equal(failed?.status, 'dispatch-failed', run.stdout)
    assert.match(String(failed?.message), /failed exit 1 \(merge-failed\)/)
    assert.equal(readBacklog(fx.backlog)[0]?.status, 'claimed')
    assert.deepEqual(readRequeueState(requeueStatePath(fx.dir)), {})
  },
)

test(
  'real CLI: an exit 1 whose node is still queued on the merge train is delegated, not failed',
  { timeout: 30_000 },
  t => {
    const id = `requeue-queued-${process.pid}`
    const stdout = dagStdout([{ id, status: 'failed', exit: '1', detail: 'still-queued' }])
    const fx = drainerFixture(t, id, 1, stdout)
    const run = fx.once()
    assert.equal(run.status, 0, run.stderr)
    assert.deepEqual(fx.events(run.stdout).at(-1), {
      status: 'dispatch-delegated',
      ids: [id],
      code: 1,
      inFlight: [id],
    })
    assert.match(run.stderr, /DAG_DONE exit=1/, 'the dispatch stdout is relayed to the journal')
    assert.equal(readBacklog(fx.backlog)[0]?.status, 'claimed')
  },
)

test('real CLI: kovo-dispatch --validate prints the structured verdict and exits 0 / 2 without dispatching', t => {
  const dir = mkdtempSync(join(tmpdir(), 'dispatch-validate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(
    join(dir, 'brief.md'),
    'Add a unit test for the queue helper and run node --test on it.\n',
  )
  const job = { stream: 'validate-one', model: 'opus', lease: ['notes/a.md'] }
  writeFileSync(join(dir, 'ok.json'), JSON.stringify([{ ...job, promptFile: 'brief.md' }]))
  writeFileSync(join(dir, 'bad.json'), JSON.stringify([{ ...job, promptFile: 'missing.md' }]))
  const env = { ...process.env, ...suiteStateEnv(dir), HOME: dir, KOVO_TMPDIR: dir }
  const run = (dag: string) =>
    spawnSync(process.execPath, [DISPATCH, '--validate', '--dag', dag], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
  const ok = run('ok.json')
  assert.equal(ok.status, 0, ok.stderr)
  assert.deepEqual(JSON.parse(ok.stdout).summary.streams, ['validate-one'])
  const bad = run('bad.json')
  assert.equal(bad.status, 2, bad.stderr)
  assert.equal(JSON.parse(bad.stdout).errors[0].code, 'PROMPT_FILE_UNREADABLE')
  assert.match(bad.stderr, /PREFLIGHT_FAIL code=PROMPT_FILE_UNREADABLE[\s\S]*fixHint: /)
})
