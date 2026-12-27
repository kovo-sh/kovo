/**
 * A failed P0 repair spends an attempt, and a repeat failure stops the loop (fix-p0-retry-failed-attempt-streak).
 *
 * Real process end to end: the attempt supervisor (scripts/lib/post-merge-p0-widen.mts) runs a fake dispatcher on
 * PATH-free argv (`node fake-dispatch.mjs`) inside a throwaway git repo whose `agents/fix-p0-<id>` branch already has
 * a commit, exactly as `dispatchOne` hands it the claim. The dispatcher prints its per-job summary row, a job log with
 * the worker RESULT marker, the real producer's PRE_ENQUEUE_FAIL line (`formatPreEnqueueLine`), and exits 1.
 *
 *   (a) a dead claim after a failed dispatch advances the attempt with a nonzero backoff (never `attempt=1 next_in=0s`)
 *   (b) two same-signature failures: exactly one POST_MERGE_P0_UNOWNED repeat-signature line, no further dispatch
 *   (c) a different signature on attempt 2 keeps retrying
 *   (d) a kernel-lane infra fault spends nothing
 *   (e) a failed ticket under a live orphan repair is in hand: no second worker starts over beside it
 *   (f) a queued ticket on any branch whose commits close the P0 owns it: a pass spawns no worker
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  type P0DispatchDeps,
  dispatchOpenP0s,
  p0ClaimPaths,
  p0DispatchLogPath,
} from '../scripts/lib/post-merge-p0-dispatch.mts'
import { p0TrainPresence } from '../scripts/lib/post-merge-p0-stall.mts'
import { collectP0Status } from '../scripts/lib/post-merge-p0-status.mts'
import {
  KERNEL_LANE_INFRA_FAULT_TOKEN,
  p0RetryBudgets,
  p0RetryLine,
} from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import {
  type P0RetryTimerDeps,
  createP0RetryTimer,
  p0RetryRows,
} from '../scripts/lib/post-merge-p0-retry-timer.mts'
import {
  type LedgerRecord,
  appendLedger,
  foldLedger,
  ledgerPath,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { DISPATCH_LOG_PREFIX, formatPreEnqueueLine } from '../scripts/lib/pre-enqueue-check.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'

const { queuePath, readQueue } = (await import(
  new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href
)) as {
  queuePath(env: NodeJS.ProcessEnv): string
  readQueue(file: string): { schema: unknown }
}
const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }
const REPO_ROOT = join(import.meta.dirname, '..')
const SUPERVISOR = join(REPO_ROOT, 'scripts/lib/post-merge-p0-widen.mts')
const ROOT = mkdtempSync(join(tmpdir(), 'p0-failed-streak-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const ENV = { ...process.env, KOVO_POST_MERGE_P0_AUTODISPATCH: '1' }
const BUDGETS = p0RetryBudgets(ENV)

const FAKE = join(ROOT, 'fake-dispatch.mjs')
writeFileSync(
  FAKE,
  [
    "import { writeFileSync } from 'node:fs'",
    'const { FAKE_JOB_LOG, FAKE_RESULT, FAKE_STREAM, FAKE_LINES, FAKE_EXIT } = process.env',
    'writeFileSync(FAKE_JOB_LOG, FAKE_RESULT)',
    "process.stdout.write('[kovo-dispatch] start\\n')",
    'process.stdout.write(FAKE_LINES)',
    'process.stdout.write(`${FAKE_STREAM} | implement | opus | local | ${FAKE_EXIT} | failed | ${FAKE_JOB_LOG}\\n`)',
    'process.stdout.write(`[kovo-dispatch] DAG_DONE exit=${FAKE_EXIT}\\n`)',
    'process.exitCode = Number(FAKE_EXIT)',
  ].join('\n'),
)

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

let seq = 0
/** A fresh repo + state dir holding one open P0 whose fix-forward branch already committed. */
function fixture() {
  seq += 1
  const id = `pmr-${String(seq).padStart(12, '0')}`
  const dir = join(ROOT, `case-${seq}`)
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(join(stateDir, 'merge-logs'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.email', 't@example.invalid')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'checkout', '-q', '-b', `agents/fix-p0-${id}`)
  writeFileSync(join(repo, 'a.txt'), 'fix\n')
  git(repo, 'commit', '-q', '-am', 'fix attempt')
  git(repo, 'checkout', '-q', 'main')
  const ts = new Date().toISOString()
  appendLedger(ledgerPath(stateDir), [
    {
      kind: 'finding',
      id,
      reviewId: 'review-1',
      severity: 'P0',
      ruleId: 'R6',
      file: 'scripts/lib/app-a.mts',
      line: 1,
      edge: null,
      proof: 'synthetic',
      branch: null,
      blame: 'synthetic',
      landed: [],
      base: 'a',
      head: 'b',
      status: 'open',
      ts,
    },
  ])
  return { id, repo, stateDir, stream: `fix-p0-${id}` }
}
type Fixture = ReturnType<typeof fixture>

/** The real producer's PRE_ENQUEUE_FAIL line for a fast-test failure. */
function preEnqueueFail(stream: string, files: string[], firstError: string): string {
  const r = {
    ok: false,
    reason: 'fast-test',
    selected: files.length,
    elapsedMs: Math.floor(Math.random() * 90_000),
    failedFiles: files,
    firstError,
    detail: firstError,
  } as unknown as PreEnqueueResult
  return `${DISPATCH_LOG_PREFIX}${formatPreEnqueueLine(`job=${stream}`, r)}\n`
}

const records = (f: Fixture): LedgerRecord[] => readLedger(ledgerPath(f.stateDir)).records
/** The P0 log's lines without their `<iso-ts> ` prefix (appendP0Log); a P0 that never logged has none. */
const p0Log = (f: Fixture): string[] => {
  const file = join(f.stateDir, 'merge-logs', 'post-merge-p0.log')
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .split('\n')
    .map(l => l.slice(l.indexOf(' ') + 1))
}

/**
 * One attempt as `dispatchOne` runs it: claim, the supervisor (claim handed to it), its start row. The start row lands
 * after the supervisor's outcome row: the documented fast-exit race the pid-keyed streak must absorb.
 */
function attempt(f: Fixture, lines: string, reclaim: boolean): number | null {
  const ledger = ledgerPath(f.stateDir)
  const paths = p0ClaimPaths(f.stateDir, f.id)
  mkdirSync(paths.stateDir, { recursive: true })
  writeFileSync(paths.pidFile, `${process.pid}\n`) // the dispatching parent mid-handover: ours (widen doc)
  appendLedger(ledger, [
    {
      kind: 'p0_claimed',
      id: f.id,
      stream: f.stream,
      pid: process.pid,
      owner: null,
      reclaim,
      ts: new Date().toISOString(),
    },
  ])
  const logFile = p0DispatchLogPath(f.stateDir, f.id)
  const fd = openSync(logFile, 'a')
  const jobLog = join(f.stateDir, `job-${Date.now()}-${Math.random()}.log`)
  const result = `${RESULT_MARKER}${Buffer.from('worker done; gate red').toString('base64')}\n`
  const child = spawnSync(
    process.execPath,
    [SUPERVISOR, '--id', f.id, '--state-dir', f.stateDir, '--', FAKE],
    {
      cwd: f.repo,
      stdio: ['ignore', fd, fd],
      env: {
        ...ENV,
        FAKE_JOB_LOG: jobLog,
        FAKE_RESULT: result,
        FAKE_STREAM: f.stream,
        FAKE_LINES: lines,
        FAKE_EXIT: '1',
      },
    },
  )
  closeSync(fd)
  appendLedger(ledger, [
    {
      kind: 'p0_dispatched',
      id: f.id,
      stream: f.stream,
      pid: child.pid ?? -1,
      owner: null,
      log: logFile,
      logOffset: 0,
      ts: new Date().toISOString(),
    },
  ])
  return child.status
}

const dead = () => false
const rowOf = (f: Fixture, now: number) =>
  p0RetryRows(f.stateDir, { now, isAlive: dead, env: ENV }).find(r => r.id === f.id)

/** A timer tick at `now` must start no pass for this P0 (counts spawns). */
async function spawnsAt(f: Fixture, now: number): Promise<number> {
  let spawns = 0
  const timer = createP0RetryTimer({
    repo: f.repo,
    stateDir: f.stateDir,
    env: ENV,
    log: () => {},
    spawn: (() => {
      spawns += 1
      throw new Error('no pass expected')
    }) as unknown as P0RetryTimerDeps['spawn'],
    now: () => now,
    isAlive: dead,
  })
  await timer.tick()
  timer.stop()
  return spawns
}

const SIG_FILES = ['tests/app-a-replay.test.ts', 'tests/app-a-pin.test.ts']
const SIG_ERROR = 'AssertionError [ERR_ASSERTION]: Expected values to be strictly deep-equal:'

test('(a) a failed committed dispatch spends one attempt with a nonzero backoff; widen skip says the gate failed', async () => {
  const f = fixture()
  assert.equal(attempt(f, preEnqueueFail(f.stream, SIG_FILES, SIG_ERROR), false), 1)
  const failed = records(f).filter(r => r.kind === 'p0_attempt_failed')
  assert.equal(failed.length, 1)
  assert.match(
    String(failed[0]?.kind === 'p0_attempt_failed' && failed[0].signature),
    /failed=tests\/app-a-replay/,
  )
  const log = p0Log(f)
  assert.ok(
    log.some(
      l =>
        l.startsWith(`POST_MERGE_P0_LEASE_WIDEN_SKIPPED id=${f.id}`) && l.includes('gate failed'),
    ),
  )
  assert.ok(
    log.some(l => l.startsWith(`POST_MERGE_P0_ATTEMPT_FAILED id=${f.id}`) && l.includes('spent=1')),
  )
  assert.ok(!log.some(l => l.startsWith('POST_MERGE_P0_UNOWNED')), 'one failure is not terminal')
  const now = Date.now()
  const row = rowOf(f, now)
  assert.equal(row?.schedule.kind, 'backoff')
  assert.equal(row?.schedule.attempt, 2)
  assert.doesNotMatch(p0RetryLine(f.id, row!.schedule), /attempt=1 next_in=0s/)
  assert.equal(await spawnsAt(f, now), 0, 'no retry inside the backoff')
  assert.equal(rowOf(f, now + BUDGETS.periodMs + 1_000)?.schedule.kind, 'due')
})

test('(b) two same-signature failures: one UNOWNED repeat-signature line, never dispatched again', async () => {
  const f = fixture()
  attempt(f, preEnqueueFail(f.stream, SIG_FILES, SIG_ERROR), false)
  attempt(f, preEnqueueFail(f.stream, SIG_FILES, SIG_ERROR), true)
  const unowned = p0Log(f).filter(l => l.startsWith(`POST_MERGE_P0_UNOWNED id=${f.id}`))
  assert.equal(unowned.length, 1, unowned.join('\n'))
  assert.match(unowned[0]!, /repeat failure signature/)
  assert.ok(records(f).some(r => r.kind === 'p0_needs_owner' && r.id === f.id))
  assert.equal(
    collectP0Status(f.stateDir, { isAlive: dead }).find(p => p.id === f.id)?.claim,
    'needs_owner',
  )
  assert.equal(await spawnsAt(f, Date.now() + 24 * 3_600_000), 0, 'no further dispatch')
})

test('(c) a different signature on attempt 2 keeps retrying under the backoff', async () => {
  const f = fixture()
  attempt(f, preEnqueueFail(f.stream, SIG_FILES, SIG_ERROR), false)
  attempt(f, preEnqueueFail(f.stream, SIG_FILES, 'AssertionError: a different first line'), true)
  assert.ok(!p0Log(f).some(l => l.startsWith('POST_MERGE_P0_UNOWNED')))
  assert.equal(records(f).filter(r => r.kind === 'p0_attempt_failed').length, 2)
  const now = Date.now()
  const row = rowOf(f, now)
  assert.equal(row?.schedule.kind, 'backoff')
  assert.equal(row?.schedule.attempt, 3)
  assert.equal(rowOf(f, now + BUDGETS.capMs + 1_000)?.schedule.kind, 'due')
})

test('(d) a kernel-lane infra fault spends nothing', async () => {
  const f = fixture()
  const infra = `${DISPATCH_LOG_PREFIX}${KERNEL_LANE_INFRA_FAULT_TOKEN} stream=${f.stream} no review verdict\n`
  attempt(f, preEnqueueFail(f.stream, SIG_FILES, SIG_ERROR) + infra, false)
  assert.equal(records(f).filter(r => r.kind === 'p0_attempt_failed').length, 0)
  assert.ok(
    p0Log(f).some(
      l => l.startsWith(`POST_MERGE_P0_ATTEMPT_FAILED id=${f.id}`) && l.includes('spent=0'),
    ),
  )
  const row = rowOf(f, Date.now())
  assert.equal(row?.schedule.attempt, 1, 'the streak did not advance')
})

test('(e) a failed ticket is in hand while its orphan repair runs, and absent once it exited', async () => {
  const f = fixture()
  const env = { ...ENV, KOVO_STATE_DIR: f.stateDir, KOVO_GATE_STATE_DIR: f.stateDir }
  const sha = 'c'.repeat(40)
  const presence = (repairPid: number | null) => {
    const repair =
      repairPid === null ? {} : { orphanRepairDispatch: { pid: repairPid, logOffset: 0 } }
    const entry = { branch: `agents/${f.stream}`, sha, state: 'failed', ...repair }
    const { schema } = readQueue(join(f.stateDir, 'absent.json'))
    writeFileSync(queuePath(env), JSON.stringify({ schema, entries: [entry] }))
    return p0TrainPresence(f.repo, f.stream, env)
  }
  assert.deepEqual(await presence(process.pid), { kind: 'repairing', sha, pid: process.pid })
  const gone = spawnSync(process.execPath, ['-e', '']).pid
  for (const pid of [gone, null]) assert.equal((await presence(pid)).kind, 'absent')
})

test('(f) a queued ticket on another branch that closes the P0 owns it: the pass starts no worker', async () => {
  const f = fixture()
  attempt(f, preEnqueueFail(f.stream, SIG_FILES, SIG_ERROR), false)
  const env = { ...ENV, KOVO_STATE_DIR: f.stateDir, KOVO_GATE_STATE_DIR: f.stateDir }
  const { schema } = readQueue(join(f.stateDir, 'absent.json'))
  const sha = 'd'.repeat(40)
  let spawns = 0
  const pass = async (state: string, claimedP0s: readonly string[]) => {
    const entry = { branch: 'agents/hand-merged-repair', sha, state, claimedP0s }
    writeFileSync(queuePath(env), JSON.stringify({ schema, entries: [entry] }))
    spawns = 0
    const findings = foldLedger(readLedger(ledgerPath(f.stateDir)).records).findings
    const deps: P0DispatchDeps = {
      env,
      isAlive: dead,
      say: () => {},
      spawn: (() => {
        spawns += 1
        throw new Error('no worker expected')
      }) as unknown as P0DispatchDeps['spawn'],
    }
    const [outcome] = await dispatchOpenP0s({ repo: f.repo, stateDir: f.stateDir, findings }, deps)
    return outcome
  }
  for (const state of ['queued', 'in_flight'])
    assert.deepEqual(await pass(state, [f.id]), {
      id: f.id,
      stream: 'hand-merged-repair',
      status: 'progressed',
      train: { kind: 'ticket', state, sha },
    })
  assert.equal(spawns, 0)
  for (const [state, ids] of [
    ['queued', ['pmr-other']],
    ['landed', [f.id]],
  ] as const)
    assert.notEqual((await pass(state, ids))?.status, 'progressed', `${state} ${ids[0]}`)
})
