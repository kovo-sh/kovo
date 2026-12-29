/**
 * Red fix-forward (merge-train-red-fix-forward.mts): while `main-red.lock` is present, the train lands the oldest
 * EMERGENCY (main-red) ticket alone through the gate, waiving only the observed lock id; every other ticket stays
 * queued behind the lock. Real git repo + temp queue + real lock primitive; only the merge-batch gate child is faked
 * (it records the branch and `--clear-red-lock-if` token it was handed).
 *   - an emergency ticket is claimed alone with the lock-id waiver; an older high-priority ticket is not;
 *   - oldest emergency ticket first, one per attempt;
 *   - a gate failure (GATE_FAILED, or MAIN_RED: the fix does not fix the red) fails the ticket and keeps the lock;
 *   - an operator hold lock is never waived; a moved branch head is never landed;
 *   - the gate child is pinned to the claimed sha (`--pin`): a branch force-moved between the head check and the real
 *     merge-batch child's resolve lands nothing (HEAD_MISMATCH, head_moved), one pushed forward lands only the claim;
 *     a reported row of another head (or MERGED without the claim on main) never settles landed (lane and
 *     applyBatchResults); the red-revert landing pins its child too;
 *   - the standing consumer (`runQueuedDaemon`) lands the fix-forward under the lock, then resumes the train;
 *   - the real `merge-queue-daemon.mjs --status` process reports the RED_FIX_FORWARD line;
 *   - a settle that throws (QUEUE_LOCK_BUSY) releases the claim: the ticket is claimable again, never stranded;
 *   - a no-verdict gate settles as infra: a gate that never spawned is never charged, a rowless one is RETRY_BUDGET-bound;
 *   - a rowless gate reads the base first (as the red-revert lane does): a head on it is MERGED (lock id cleared), an
 *     unreadable base returns the claim uncharged;
 *   - a landing whose lock proof got no verdict is proven again on later wakes (after a backoff), so the lock clears
 *     once the fault does; a lock re-stamped on that head or a red verdict owes nothing until main moves;
 *   - an emergency ticket that settles NOOP (nothing landed) still gets the lock of a green main proven and cleared;
 *   - the real `merge-queue-daemon.mjs --drain` drives a real `merge-batch.mjs` child (hermetic gate command) under
 *     the lock: it lands the fix and clears the lock, and a SIGTERM mid-gate returns the claim unsettled.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import {
  clearRedLockById,
  readRedLock,
  stampRedLock,
} from '../scripts/lib/main-red-lock-ownership.mts'
import { spawnExitSettled } from '../scripts/lib/exit-settled-spawn.mts'
import { RETRY_BUDGET } from '../scripts/lib/merge-infra-verdict.mts'
import { runQueuedDaemon } from '../scripts/lib/merge-queue-consumer.mts'
import { type RedLockProofIo, clearProvenRedLock } from '../scripts/lib/main-red-lock-proof.mts'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { applyBatchResults } from '../scripts/lib/merge-train-settlement.mts'
import { criticalClaimable, dequeueReadyBatch } from '../scripts/lib/merge-train-queue.mjs'
import {
  enqueueBranch,
  QUEUE_LOCK_BUSY,
  queuePath,
  readQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import {
  attemptRedFixForward,
  readRedFixForwardRecord,
  redFixForwardStatusLine,
  type RedFixForwardDeps,
} from '../scripts/lib/merge-train-red-fix-forward.mts'
import {
  type ClearProvenLock,
  type WaivedGate,
  landRevertBranch,
  runWaivingMergeBatch,
} from '../scripts/lib/merge-train-red-revert-landing.mts'
import { provenLockClear } from '../scripts/lib/merge-train-red-revert.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const DAEMON = join(import.meta.dirname, '..', 'scripts', 'merge-queue-daemon.mjs')
/** A merge-train lock stamped red on head `sha`. */
const redBody = (sha: string) =>
  `source=merge_batch_main_red\nsha=${sha}\nfailed_tests=tests/x.test.ts\n`

// The fixture points these at its own temp tree. Saved once here and restored once after the file: the concurrent
// process tests below overlap, so a per-test restore would put a finished test's (removed) paths back.
const ENV_KEYS = ['KOVO_STATE_DIR', 'KOVO_GATE_STATE_DIR', 'KOVO_TMPDIR', 'KOVO_POOL_LEASES_PATH']
const SAVED_ENV = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
after(() => {
  for (const [k, v] of Object.entries(SAVED_ENV))
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
})

let envTurn: Promise<void> = Promise.resolve()
/**
 * Runs `step` (fixture setup plus any in-process train call that reads `process.env`) alone among the concurrent
 * tests, so no other fixture repoints `process.env` mid-step. Spawns start inside it; their children run outside it.
 */
async function withEnvTurn<T>(step: () => T | Promise<T>): Promise<T> {
  const prev = envTurn
  let release = () => {}
  envTurn = new Promise(r => (release = r))
  await prev
  try {
    return await step()
  } finally {
    release()
  }
}

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-fix-forward-'))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  seedThisHostTrainRecord(state)
  process.env.KOVO_STATE_DIR = state
  process.env.KOVO_GATE_STATE_DIR = state
  process.env.KOVO_TMPDIR = join(root, 'tmp')
  process.env.KOVO_POOL_LEASES_PATH = join(root, 'pool-leases.json')
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  /** A branch with one commit of its own file; returns its head sha. */
  const branch = (name: string) => {
    git('checkout', '-q', '-b', name, 'main')
    writeFileSync(join(repo, `${name.replace(/\W/g, '_')}.txt`), `${name}\n`)
    git('add', '.')
    git('commit', '-q', '-m', name)
    const sha = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    return sha
  }
  const file = queuePath()
  const lockFile = join(state, 'main-red.lock')
  let clock = 0
  /** Enqueue `name` at `priority` (strictly increasing enqueuedAt, so "oldest first" is deterministic). */
  const enqueue = (name: string, priority: string, sha = branch(name)) => {
    const at = new Date(Date.UTC(2026, 0, 1, 0, 0, clock++)).toISOString()
    const opts = { file, now: () => at } // enqueueBranch's injected clock (merge-train-queue.mjs)
    enqueueBranch({ branch: name, sha, priority, nonKernel: true }, opts)
    return sha
  }
  /** The queue's ticket (the queue stores more than the typed surface: `laneAdmission`). */
  const ticket = (name: string) =>
    readQueue(file).entries.find(e => e.branch === name)! as ReturnType<
      typeof readQueue
    >['entries'][number] & {
      readonly laneAdmission?: { readonly via?: { readonly kind: string } }
      readonly claimedBy?: number | null
      readonly reason?: string
      readonly infraFaults?: number
    }
  const lock = (body = redBody(git('rev-parse', 'main'))) => {
    const r = stampRedLock(lockFile, body, 'create')
    assert.equal(r.outcome, 'created')
    return readRedLock(lockFile)!.token
  }
  return { root, repo, state, file, lockFile, env, git, branch, enqueue, ticket, lock }
}

type F = ReturnType<typeof fixture>

/** The real proof-then-clear over the fixture repo; `red(files)`: the files that fail when they run. */
const provenClear =
  (
    f: F,
    say: (line: string) => void,
    red: (files: readonly string[]) => readonly string[] = () => [],
    io: Partial<RedLockProofIo> = {},
  ): ClearProvenLock =>
  (owns, sha) =>
    clearProvenRedLock(
      {
        repo: f.repo,
        lockFile: f.lockFile,
        rerunOnBase: async r => conclusive(Object.fromEntries(red(r.files).map(x => [x, []]))),
        rerunChecksOnBase: async () => conclusive({ failing: new Map() }),
        say,
        now: () => '2026-12-21T00:00:00.000Z',
        ...io,
      },
      sha,
      owns,
    )

/** Deps over the fixture with a fake gate child: `verdict(branch)` is its row status; MERGED clears the lock. */
function deps(f: F, verdict: (branch: string) => string = () => 'MERGED') {
  const calls: { branch: string; token: string }[] = []
  const lines: string[] = []
  const d: RedFixForwardDeps = {
    repo: f.repo,
    base: 'main',
    push: false,
    lockFile: f.lockFile,
    stateDir: f.state,
    queueFile: f.file,
    acquireLock: () => ({ release() {} }),
    runMergeBatch: async (branch, pinned, token): Promise<WaivedGate> => {
      assert.equal(pinned, f.git('rev-parse', `refs/heads/${branch}`), 'pinned to the checked head')
      calls.push({ branch, token })
      const status = verdict(branch)
      if (status === 'MERGED') {
        f.git('merge', '-q', '--no-edit', branch) // the landing
        clearRedLockById(f.lockFile, token) // merge-batch's post-landing clear
      }
      const sha = status === 'MERGED' ? f.git('rev-parse', 'main') : '' // a MERGED row names the landing tip
      return { kind: 'reported', row: { branch, status, sha, note: `gate ${status}` } }
    },
    clearProvenLock: provenClear(f, l => lines.push(l)),
    abortSignal: new AbortController().signal,
    log: l => lines.push(l),
    now: () => '2026-12-21T00:00:00.000Z',
  }
  return { d, calls, lines }
}

test('with a lock present, an emergency ticket is claimed alone with the lock-id waiver; a high ticket is not', async t => {
  const f = fixture(t)
  f.enqueue('agents/high-a', 'high') // older, but not an emergency
  const token = f.lock()
  f.enqueue('agents/fix-a', 'critical') // admitted main_red: the lock is present
  assert.equal(f.ticket('agents/fix-a').laneAdmission?.via?.kind, 'main_red')
  const { d, calls, lines } = deps(f)
  const r = await attemptRedFixForward(d)
  assert.deepEqual(calls, [{ branch: 'agents/fix-a', token }])
  assert.equal(r.kind, 'attempted')
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed')
  assert.equal(f.ticket('agents/fix-a').state, 'landed')
  assert.equal(f.ticket('agents/high-a').state, 'queued', 'the high ticket stays queued')
  assert.equal(existsSync(f.lockFile), false, 'the landing cleared the validated lock')
  const line = lines.find(l => l.startsWith('RED_FIX_FORWARD '))
  assert.match(
    line ?? '',
    new RegExp(`branch=agents/fix-a .*lock=${token} .*outcome=landed .*lock_cleared=true`),
  )
  assert.equal(redFixForwardStatusLine(readRedFixForwardRecord(f.state)), `  ${line}`)
})

test('with a lock present and only a high-priority ticket, nothing is claimed or gated', async t => {
  const f = fixture(t)
  f.lock()
  f.enqueue('agents/high-a', 'high')
  const { d, calls } = deps(f)
  assert.deepEqual(await attemptRedFixForward(d), { kind: 'none', reason: 'no_emergency_ticket' })
  assert.deepEqual(calls, [])
  assert.equal(f.ticket('agents/high-a').state, 'queued')
  assert.equal(readRedFixForwardRecord(f.state), null)
})

test('oldest emergency ticket first, one per attempt; a gate failure fails it and keeps the lock', async t => {
  const f = fixture(t)
  const token = f.lock()
  f.enqueue('agents/fix-old', 'critical')
  f.enqueue('agents/fix-new', 'critical')
  const { d, calls } = deps(f, b => (b === 'agents/fix-old' ? 'GATE_FAILED' : 'MERGED'))
  const first = await attemptRedFixForward(d)
  assert.equal(first.kind === 'attempted' && first.record.outcome, 'failed')
  assert.equal(first.kind === 'attempted' && first.record.lockCleared, false)
  assert.equal(f.ticket('agents/fix-old').state, 'failed')
  assert.equal(f.ticket('agents/fix-new').state, 'queued', 'claimed alone: the next one waits')
  assert.equal(readRedLock(f.lockFile)?.token, token, 'a gate failure leaves the lock')
  const second = await attemptRedFixForward(d)
  assert.equal(second.kind === 'attempted' && second.record.outcome, 'landed')
  assert.deepEqual(
    calls.map(c => c.branch),
    ['agents/fix-old', 'agents/fix-new'],
  )
})

test('a MAIN_RED verdict (the fix does not fix the red) fails the ticket instead of re-queuing it', async t => {
  const f = fixture(t)
  f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d } = deps(f, () => 'MAIN_RED')
  const r = await attemptRedFixForward(d)
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'failed')
  assert.equal(f.ticket('agents/fix-a').state, 'failed')
  assert.equal(f.ticket('agents/fix-a').status, 'GATE_FAILED')
  assert.ok(existsSync(f.lockFile))
})

test('an operator hold is never waived, and a moved branch head is never landed', async t => {
  const f = fixture(t)
  f.lock('reason=operator freeze\n') // no source=: only an operator lifts it
  f.enqueue('agents/fix-a', 'critical')
  const held = deps(f)
  assert.deepEqual(await attemptRedFixForward(held.d), {
    kind: 'none',
    reason: 'lock_not_waivable',
  })
  assert.deepEqual(held.calls, [])
  assert.equal(f.ticket('agents/fix-a').state, 'queued')

  rmSync(f.lockFile)
  f.lock()
  f.git('checkout', '-q', 'agents/fix-a')
  writeFileSync(join(f.repo, 'later.txt'), 'later\n')
  f.git('add', '.')
  f.git('commit', '-q', '-m', 'unticketed')
  f.git('checkout', '-q', 'main')
  const moved = deps(f)
  const r = await attemptRedFixForward(moved.d)
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'head_moved')
  assert.deepEqual(moved.calls, [], 'the moved head never reaches the gate')
  assert.equal(f.ticket('agents/fix-a').state, 'failed')
  assert.ok(existsSync(f.lockFile))
})

test('the standing consumer lands the fix-forward under the lock, then resumes the train', async t => {
  const f = fixture(t)
  f.enqueue('agents/high-a', 'high')
  const token = f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d, calls } = deps(f)
  const lines: string[] = []
  const abort = new AbortController()
  const cycles: string[][] = []
  const done = runQueuedDaemon(
    {
      repo: f.repo,
      base: 'main',
      remoteGate: 'local',
      push: false,
      json: false,
      interval: 60,
      coalesceMs: 0,
      abortSignal: abort.signal,
    },
    {
      lockPath: join(f.state, 'merge-queue.lock'),
      redLock: f.lockFile,
      standingFile: join(f.state, 'standing.json'),
      log: m => lines.push(m),
      codeFreshness: { check: () => ({ stale: false }) },
      settleOwedReopen: () => true,
      onRedLock: async () =>
        assert.fail('the red-revert never runs once the fix-forward cleared the lock'),
      onRedFixForward: abortSignal =>
        attemptRedFixForward({ ...d, abortSignal, log: m => lines.push(m) }),
      runCycle: async () => {
        // The resumed train claims what is left: the high ticket, never claimed under the lock.
        const left = readQueue(f.file)
          .entries.filter(e => e.state === 'queued')
          .map(e => e.branch)
        cycles.push(left)
        abort.abort()
        return { code: 0, dequeued: 0 }
      },
    },
  )
  assert.equal(await done, 0)
  assert.deepEqual(calls, [{ branch: 'agents/fix-a', token }])
  assert.deepEqual(cycles, [['agents/high-a']])
  assert.ok(lines.some(l => l.startsWith('RED_FIX_FORWARD ') && l.includes('outcome=landed')))
  assert.ok(!lines.some(l => l.includes('no merges attempted')))
})

test('a settle that throws QUEUE_LOCK_BUSY releases the claim: the emergency ticket is claimable again', async t => {
  const f = fixture(t)
  const token = f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d } = deps(f)
  const busy = Object.assign(new Error('merge-train queue lock busy for 15s'), {
    code: QUEUE_LOCK_BUSY,
  })
  // The settle (applyBatchResults' verdict read inside the queue flock) throws, as a busy flock past LOCK_WAIT_SEC does.
  const row = {
    branch: 'agents/fix-a',
    status: 'GATE_FAILED',
    sha: '',
    get note(): string {
      throw busy
    },
  }
  const r = await attemptRedFixForward({
    ...d,
    runMergeBatch: async () => ({ kind: 'reported', row }),
  })
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'fault')
  assert.match(r.kind === 'attempted' ? r.record.detail : '', /^released=1 .*lock busy/)
  const e = f.ticket('agents/fix-a')
  assert.deepEqual(
    [e.state, e.attempts, e.claimedBy],
    ['queued', 0, null],
    'never stranded in_flight',
  )
  assert.equal(criticalClaimable(f.file, 'emergency'), true, 'the next wake re-offers the fix')
  assert.equal(readRedLock(f.lockFile)?.token, token)
  const again = await attemptRedFixForward(d)
  assert.equal(again.kind === 'attempted' && again.record.outcome, 'landed')
})

test('a gate that never spawned is an uncharged infra fault; a rowless gate is RETRY_BUDGET-bound', async t => {
  const f = fixture(t)
  f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d } = deps(f)
  const threw = {
    ...d,
    runMergeBatch: async (): Promise<WaivedGate> => {
      throw new Error('spawn merge-batch: EAGAIN')
    },
  }
  for (let i = 0; i <= RETRY_BUDGET + 1; i++) {
    const r = await attemptRedFixForward(threw)
    assert.equal(r.kind === 'attempted' && r.record.outcome, 'requeued')
    const e = f.ticket('agents/fix-a')
    assert.deepEqual([e.state, e.attempts, e.infraFaults ?? 0], ['queued', 0, 0], `wake ${i}`)
  }
  const rowless = {
    ...d,
    runMergeBatch: async (): Promise<WaivedGate> => ({
      kind: 'unreported',
      status: 'INVALID_SUMMARY rc=137 no json',
    }),
  }
  for (let n = 1; n < RETRY_BUDGET; n++) {
    const r = await attemptRedFixForward(rowless)
    assert.equal(r.kind === 'attempted' && r.record.outcome, 'requeued')
    const e = f.ticket('agents/fix-a')
    assert.deepEqual([e.state, e.attempts, e.infraFaults], ['queued', 0, n])
  }
  const last = await attemptRedFixForward(rowless)
  assert.equal(last.kind === 'attempted' && last.record.outcome, 'failed')
  assert.match(f.ticket('agents/fix-a').reason ?? '', /infra retry budget exhausted/)
})

test('a rowless gate whose head reached the base settles MERGED and clears its lock id (base observed)', async t => {
  const f = fixture(t)
  const token = f.lock()
  const sha = f.enqueue('agents/fix-a', 'critical')
  const { d, lines } = deps(f)
  // The gate child pushed the landing, then died before printing its summary (killed / OOM).
  const pushedThenKilled = {
    ...d,
    runMergeBatch: async (): Promise<WaivedGate> => {
      f.git('merge', '-q', '--ff-only', 'agents/fix-a')
      return { kind: 'unreported', status: 'INVALID_SUMMARY rc=137 no json' }
    },
  }
  const r = await attemptRedFixForward(pushedThenKilled)
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', lines.join('\n'))
  assert.equal(r.kind === 'attempted' && r.record.lockCleared, true)
  assert.match(
    lines.join('\n'),
    /RED_FIX_FORWARD_LANDING_OBSERVED branch=agents\/fix-a .*observed=landed/,
  )
  const e = f.ticket('agents/fix-a') as ReturnType<F['ticket']> & { readonly landedSha?: string }
  assert.deepEqual([e.state, e.landedSha, e.infraFaults ?? 0], ['landed', sha, 0])
  assert.notEqual(readRedLock(f.lockFile)?.token, token, 'the validated lock id is cleared')
})

test('a rowless landing whose base still fails the lock test settles MERGED but keeps the lock', async t => {
  const f = fixture(t)
  const token = f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d, lines } = deps(f)
  const allRed = (files: readonly string[]) => files
  const r = await attemptRedFixForward({
    ...d,
    clearProvenLock: provenClear(f, l => lines.push(l), allRed),
    runMergeBatch: async (): Promise<WaivedGate> => {
      f.git('merge', '-q', '--ff-only', 'agents/fix-a')
      return { kind: 'unreported', status: 'INVALID_SUMMARY rc=137 no json' }
    },
  })
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', lines.join('\n'))
  assert.equal(r.kind === 'attempted' && r.record.lockCleared, false)
  assert.equal(readRedLock(f.lockFile)?.token, token, 'main is still red: the lock stays')
  assert.match(lines.join('\n'), /RED_LOCK_KEPT .*reason=still_red tests=tests\/x\.test\.ts/)
})

/** A rowless landing of agents/fix-a (the gate child pushed, then died): the lane itself proves the lock. */
const rowlessLanding = (f: F) => async (): Promise<WaivedGate> => {
  f.git('merge', '-q', '--ff-only', 'agents/fix-a')
  return { kind: 'unreported', status: 'INVALID_SUMMARY rc=137 no json' }
}

for (const lost of ['tests', 'checks'] as const)
  test(`a landing whose ${lost} proof hit an infra fault clears the lock on a later wake`, async t => {
    const f = fixture(t)
    const token = f.lock(`${redBody(f.git('rev-parse', 'main'))}failed_jobs=typecheck\n`)
    f.enqueue('agents/fix-a', 'critical')
    const { d, lines } = deps(f)
    let down = true
    let runs = 0
    let at = Date.UTC(2026, 11, 21)
    const now = () => new Date(at).toISOString()
    const io: Partial<RedLockProofIo> = {
      now,
      rerunOnBase: async () => {
        runs += 1
        return down && lost === 'tests' ? inconclusive('remote', 'no node') : conclusive({})
      },
      rerunChecksOnBase: async () =>
        down && lost === 'checks'
          ? inconclusive('remote', 'no node')
          : conclusive({ failing: new Map() }),
    }
    const wake = {
      ...d,
      now,
      runMergeBatch: rowlessLanding(f),
      clearProvenLock: provenClear(f, l => lines.push(l), undefined, io),
    }
    const r = await attemptRedFixForward(wake)
    assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', lines.join('\n'))
    assert.equal(readRedLock(f.lockFile)?.token, token, 'no verdict: the lock stays')
    assert.match(lines.join('\n'), /RED_LOCK_KEPT .*reason=unproven .*remote: no node/)

    const before = runs
    const idle = { kind: 'none', reason: 'no_emergency_ticket' }
    assert.deepEqual(await attemptRedFixForward(wake), idle)
    assert.equal(runs, before, 'inside the backoff nothing is re-run')
    at += 60_000
    assert.deepEqual(await attemptRedFixForward(wake), idle, 'the fault persists')
    assert.ok(runs > before)
    assert.equal(readRedLock(f.lockFile)?.token, token)

    down = false
    at += 120_000
    assert.deepEqual(await attemptRedFixForward(wake), { kind: 'reproved' }, lines.join('\n'))
    assert.equal(readRedLock(f.lockFile), null, 'the fault cleared: so does the lock')
  })

test('a landing during a stop owes its proof to the next consumer; a lock re-stamped on that head owes nothing', async t => {
  for (const restamped of [false, true]) {
    const f = fixture(t)
    f.lock()
    f.enqueue('agents/fix-a', 'critical')
    const { d, lines } = deps(f)
    const stop = new AbortController()
    const log = (l: string) => lines.push(l)
    const stopping = {
      ...d,
      abortSignal: stop.signal,
      now: () => new Date().toISOString(),
      runMergeBatch: async () => {
        stop.abort()
        return rowlessLanding(f)()
      },
      clearProvenLock: provenLockClear(
        { repo: f.repo, remoteGate: 'local' },
        { lockFile: f.lockFile, log, abortSignal: stop.signal },
      ),
    }
    const r = await attemptRedFixForward(stopping)
    assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', lines.join('\n'))
    assert.match(lines.join('\n'), /RED_LOCK_KEPT .*reason=stopped before its proof/)
    const again = redBody(f.git('rev-parse', 'main')).replace('x.test', 'y.test')
    if (restamped) stampRedLock(f.lockFile, again, 'refresh-own') // red on the landed head: its own verdict there
    const next = await attemptRedFixForward({ ...d, now: () => new Date().toISOString() })
    assert.equal(next.kind, restamped ? 'none' : 'reproved', lines.join('\n'))
    assert.equal(existsSync(f.lockFile), restamped)
  }
})

test('an owed proof that finds main still red owes nothing more and keeps the lock', async t => {
  const f = fixture(t)
  const token = f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d, lines } = deps(f)
  let verdict: 'fault' | 'red' = 'fault'
  let runs = 0
  let at = Date.UTC(2026, 11, 21)
  const now = () => new Date(at).toISOString()
  // One red run beside lost ones is no settled red: the proof stays owed.
  const rerunOnBase: RedLockProofIo['rerunOnBase'] = async r => {
    if (runs++ && verdict === 'fault') return inconclusive('remote', 'no node')
    r.ranOn(r.scope.kind === 'any' ? 'h1' : 'h2') // red on two hosts
    return conclusive(Object.fromEntries(r.files.map(x => [x, []])))
  }
  const wake = {
    ...d,
    now,
    runMergeBatch: rowlessLanding(f),
    clearProvenLock: provenClear(f, l => lines.push(l), undefined, { now, rerunOnBase }),
  }
  await attemptRedFixForward(wake)
  assert.match(lines.join('\n'), /reason=unproven /)
  verdict = 'red'
  at += 60_000
  await attemptRedFixForward(wake)
  assert.match(lines.join('\n'), /reason=still_red /)
  const settled = runs
  at += 3_600_000
  assert.equal((await attemptRedFixForward(wake)).kind, 'none')
  assert.equal(runs, settled, 'a red verdict is final until the next landing')
  assert.equal(readRedLock(f.lockFile)?.token, token)
})

test('an emergency ticket that settles NOOP: the lock of a repaired main is proven and cleared', async t => {
  const f = fixture(t)
  f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d, lines } = deps(f)
  const r = await attemptRedFixForward({
    ...d,
    runMergeBatch: async branch => {
      f.git('merge', '-q', '--ff-only', branch) // it reached main another way while this gate started
      const sha = f.git('rev-parse', branch)
      return { kind: 'reported', row: { branch, status: 'NOOP', sha, note: 'already in main' } }
    },
  })
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', lines.join('\n'))
  assert.equal(r.kind === 'attempted' && r.record.lockCleared, true, lines.join('\n'))
  assert.equal(readRedLock(f.lockFile), null)
})

test('a rowless gate over an unreadable base returns the claim uncharged and keeps the lock', async t => {
  const f = fixture(t)
  const token = f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d, lines } = deps(f)
  // `push`: origin's base must be read too, and this repo has no origin: the landing is unknown, not a head fault.
  const unreadable = {
    ...d,
    push: true,
    runMergeBatch: async (): Promise<WaivedGate> => ({
      kind: 'unreported',
      status: 'INVALID_SUMMARY rc=143 no json',
    }),
  }
  const r = await attemptRedFixForward(unreadable)
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'released', lines.join('\n'))
  assert.match(
    r.kind === 'attempted' ? r.record.detail : '',
    /could not be read \(fetch origin main: /,
  )
  const e = f.ticket('agents/fix-a')
  assert.deepEqual([e.state, e.attempts, e.infraFaults ?? 0, e.claimedBy], ['queued', 0, 0, null])
  assert.equal(readRedLock(f.lockFile)?.token, token, 'no landing observed: the lock stays')
})

/** A commit on top of `from`, as `ref`'s new head (a push to the branch after the claim's head check). */
function pushTo(f: F, ref: string, from: string, file: string) {
  f.git('checkout', '-q', '-B', 'pushed-tmp', from)
  writeFileSync(join(f.repo, file), `${file}\n`)
  f.git('add', '.')
  f.git('commit', '-q', '-m', `pushed ${file}`)
  const sha = f.git('rev-parse', 'HEAD')
  f.git('checkout', '-q', 'main')
  f.git('branch', '-f', ref, sha)
  f.git('branch', '-D', 'pushed-tmp')
  return sha
}

/** The real pinned merge-batch child (hermetic `true` gate), run after `move` pushed to the branch: the raced window. */
function racedChild(f: F, move: (branch: string, sha: string) => void) {
  return async (branch: string, sha: string, lockToken: string): Promise<WaivedGate> => {
    move(branch, sha)
    const env = {
      ...f.env,
      KOVO_MERGE_BATCH_GATE_CMD: 'true',
      KOVO_MERGE_NO_PUSH: '1',
      KOVO_NO_OPUS_REVIEW: '1',
    }
    const o = {
      repo: f.repo,
      base: 'main',
      remoteGate: 'local' as const,
      push: false,
      trainQueueFile: f.file,
      env,
    }
    return runWaivingMergeBatch(
      { ...o, abortSignal: new AbortController().signal },
      branch,
      sha,
      lockToken,
    )
  }
}

test('a branch force-moved after the head check: the pinned real merge-batch child lands nothing', async t => {
  const f = fixture(t)
  const token = f.lock()
  const sha = f.enqueue('agents/fix-a', 'critical')
  const mainBefore = f.git('rev-parse', 'main')
  const { d, lines } = deps(f)
  let pushed = ''
  const r = await attemptRedFixForward({
    ...d,
    runMergeBatch: racedChild(f, branch => (pushed = pushTo(f, branch, 'main', 'unclaimed.txt'))),
  })
  const ctx = lines.join('\n')
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'head_moved', ctx)
  assert.equal(r.kind === 'attempted' && r.record.status, 'MISSING', ctx)
  const mismatch = `HEAD_MISMATCH: merge-batch resolved ${pushed.slice(0, 12)}, not the claimed ${sha.slice(0, 12)}`
  assert.equal(r.kind === 'attempted' && r.record.detail, mismatch)
  assert.equal(f.git('rev-parse', 'main'), mainBefore, 'nothing landed under the waived lock')
  const e = f.ticket('agents/fix-a')
  assert.deepEqual([e.state, e.reason], ['failed', `RED_FIX_FORWARD: ${mismatch}`])
  assert.equal(readRedLock(f.lockFile)?.token, token, 'no landing: the lock stays')
  assert.ok(
    lines.some(l => l.startsWith('RED_FIX_FORWARD_HEAD_MISMATCH branch=agents/fix-a ')),
    ctx,
  )
  assert.match(
    redFixForwardStatusLine(readRedFixForwardRecord(f.state)) ?? '',
    /RED_FIX_FORWARD branch=agents\/fix-a .*outcome=head_moved status=MISSING .*detail=HEAD_MISMATCH: /,
  )
})

test('a branch pushed forward after the head check: the pinned child lands exactly the claimed sha', async t => {
  const f = fixture(t)
  f.lock()
  const sha = f.enqueue('agents/fix-a', 'critical')
  const { d, lines } = deps(f)
  let pushed = ''
  const r = await attemptRedFixForward({
    ...d,
    runMergeBatch: racedChild(
      f,
      (branch, claimed) => (pushed = pushTo(f, branch, claimed, 'later.txt')),
    ),
  })
  const ctx = lines.join('\n')
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', ctx)
  assert.equal(f.git('rev-parse', 'main'), sha, 'the claimed head landed')
  const later = spawnSync('git', ['merge-base', '--is-ancestor', pushed, 'main'], {
    cwd: f.repo,
    env: f.env,
  })
  assert.equal(later.status, 1, 'the unclaimed push never landed')
  assert.equal(f.ticket('agents/fix-a').state, 'landed')
  assert.equal(existsSync(f.lockFile), false, 'the pinned landing cleared the waived lock id')
})

test('a reported MERGED row whose claimed head is not on the base never marks the ticket landed', async t => {
  const f = fixture(t)
  f.lock()
  f.enqueue('agents/fix-a', 'critical')
  const { d } = deps(f)
  const tip = f.git('rev-parse', 'main') // a child that ignored the pin landed some other head
  const r = await attemptRedFixForward({
    ...d,
    runMergeBatch: async branch => ({
      kind: 'reported',
      row: { branch, status: 'MERGED', sha: tip, note: 'gated' },
    }),
  })
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'head_moved')
  assert.match(
    r.kind === 'attempted' ? r.record.detail : '',
    /^HEAD_MISMATCH: MERGED tip .* is not on main$/,
  )
  assert.equal(f.ticket('agents/fix-a').state, 'failed')
})

test('applyBatchResults settles a row naming another head than the claim as a failed mismatch', async t => {
  const f = fixture(t)
  const a = f.enqueue('agents/a', 'normal')
  const b = f.enqueue('agents/b', 'normal')
  const claims = dequeueReadyBatch({ file: f.file, max: 2 })
  assert.deepEqual(
    claims.map(c => c.sha),
    [a, b],
  )
  const rows = [
    { branch: 'agents/a', status: 'NOOP', sha: b, note: 'already in main' },
    { branch: 'agents/b', status: 'NOOP', sha: b, note: 'already in main' },
  ]
  const s = applyBatchResults(claims, rows, { file: f.file, mainSha: f.git('rev-parse', 'main') })
  assert.deepEqual([s.landed, s.failed], [['agents/b'], ['agents/a']])
  const e = f.ticket('agents/a')
  assert.deepEqual([e.state, e.status], ['failed', 'MISSING'])
  assert.match(e.reason ?? '', /^HEAD_MISMATCH: merge-batch resolved /)
})

test('the red-revert landing pins its waived merge-batch child to the built revert head', async t => {
  const f = fixture(t)
  const token = f.lock()
  const sha = f.branch('agents/revert-a')
  const seen: string[][] = []
  const landed = await landRevertBranch({
    repo: f.repo,
    base: 'main',
    push: false,
    lockFile: f.lockFile,
    lockToken: token,
    branch: 'agents/revert-a',
    sha,
    runMergeBatch: async (branch, pinned, lockToken) => {
      seen.push([branch, pinned, lockToken])
      return { verdict: 'reported', status: 'MERGED', sha: pinned, note: '', fault: null }
    },
    landingWait: {
      budgetMs: 0,
      pollMs: 0,
      nowMs: Date.now,
      sleep: async () => {},
      signal: new AbortController().signal,
    },
    log: () => {},
  })
  assert.deepEqual(seen, [['agents/revert-a', sha, token]])
  assert.deepEqual(landed, { kind: 'landed', landedSha: sha })
})

/** The real daemon `--drain` over the fixture: its real merge-batch child runs `gateCmd` as the hermetic gate. */
function spawnDrain(f: F, gateCmd: string) {
  const args = [
    DAEMON,
    '--drain',
    '--json',
    '--no-push',
    '--repo',
    f.repo,
    '--remote-gate',
    'local',
  ]
  const env = { ...f.env, KOVO_MERGE_BATCH_GATE_CMD: gateCmd }
  return spawnExitSettled(process.execPath, args, {
    cwd: f.repo,
    env,
    detached: false,
    stderr: 'capture',
  })
}

// The real-process cases run concurrently (each fixture has its own repo, queue, lock and state; children get an env
// copy taken inside the env turn, and spawnExitSettled resolves its capture dir from `process.env` at spawn, so every
// spawn starts inside the turn too); the in-process cases above stay serial because they read `process.env` mid-test.
describe('real merge-queue-daemon.mjs processes', { concurrency: true }, () => {
  test('the real merge-queue-daemon.mjs --status reports the last RED_FIX_FORWARD attempt', async t => {
    const { f, env } = await withEnvTurn(async () => {
      const f = fixture(t)
      f.lock()
      f.enqueue('agents/fix-a', 'critical')
      const { d } = deps(f, () => 'GATE_FAILED')
      await attemptRedFixForward(d)
      return { f, env: { ...process.env, KOVO_MERGE_NO_PUSH: '1' } }
    })
    const r = spawnSync(process.execPath, [DAEMON, '--status'], {
      cwd: f.repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /^ {2}RED_FIX_FORWARD branch=agents\/fix-a .*outcome=failed status=GATE_FAILED/m,
    )
  })

  test('the real --drain lands the emergency fix through a real merge-batch child under the lock', async t => {
    const { f, token, sha, drain } = await withEnvTurn(() => {
      const f = fixture(t)
      f.enqueue('agents/high-a', 'high')
      const token = f.lock()
      const sha = f.enqueue('agents/fix-a', 'critical')
      return { f, token, sha, drain: spawnDrain(f, 'true') }
    })
    const r = await drain.settled
    const ctx = `exit=${JSON.stringify(r.exit)}\n${r.output}`
    assert.match(
      r.output,
      new RegExp(`RED_FIX_FORWARD branch=agents/fix-a .*lock=${token} .*outcome=landed`),
      ctx,
    )
    assert.equal(f.ticket('agents/fix-a').state, 'landed', ctx)
    f.git('merge-base', '--is-ancestor', sha, 'main') // merge-batch landed the ticketed head
    assert.equal(existsSync(f.lockFile), false, 'merge-batch cleared the waived lock id')
    assert.equal(readRedFixForwardRecord(f.state)?.outcome, 'landed')
    assert.equal(
      f.ticket('agents/high-a').state,
      'landed',
      `the lock cleared: the drain landed the rest\n${ctx}`,
    )
  })

  test('the real --daemon proves the lock of a green main once its revert failed closed, then resumes at once', async t => {
    const { f, child, settled } = await withEnvTurn(() => {
      const f = fixture(t)
      f.lock() // stamped on main's current head, which passes what it names; no green bound: nothing to revert
      f.enqueue('agents/high-a', 'high')
      const args = ['--daemon', '--no-push', '--repo', f.repo, '--remote-gate', 'local']
      // `--interval` far past the test: only a resume right after the proof lands the ticket.
      const spawned = spawnExitSettled(
        process.execPath,
        [DAEMON, ...args, '--interval', '3600', '--coalesce-ms', '0'],
        {
          cwd: f.repo,
          env: { ...f.env, KOVO_MERGE_BATCH_GATE_CMD: 'true', KOVO_NO_OPUS_REVIEW: '1' },
          detached: false,
          stderr: 'capture',
        },
      )
      return { f, ...spawned }
    })
    let exited = false
    void settled.then(() => (exited = true))
    const ticketState = () =>
      readQueue(f.file).entries.find(e => e.branch === 'agents/high-a')?.state
    const deadline = Date.now() + 60_000
    while (ticketState() !== 'landed' && !exited && Date.now() < deadline) await delay(50)
    child.kill('SIGTERM')
    const ctx = (await settled).output
    assert.equal(ticketState(), 'landed', ctx)
    assert.match(ctx, /RED_REVERT_FAIL_CLOSED reason=no_green_bound/)
    assert.match(ctx, /RED_LOCK_CLEARED /)
    assert.equal(existsSync(f.lockFile), false, ctx)
  })

  test('a SIGTERM to the real --drain mid-gate kills the gate and returns the claim unsettled', async t => {
    const { f, token, mark, child, settled } = await withEnvTurn(() => {
      const f = fixture(t)
      const token = f.lock()
      f.enqueue('agents/fix-a', 'critical')
      const mark = join(f.root, 'gate-started')
      return { f, token, mark, ...spawnDrain(f, `touch ${JSON.stringify(mark)}; exec sleep 30`) }
    })
    let exited = false
    void settled.then(() => (exited = true))
    while (!existsSync(mark) && !exited) await delay(20)
    child.kill('SIGTERM')
    const r = await settled
    const ctx = `exit=${JSON.stringify(r.exit)}\n${r.output}`
    assert.ok(existsSync(mark), `the gate started:\n${ctx}`)
    assert.match(r.output, /RED_FIX_FORWARD branch=agents\/fix-a .*outcome=released/, ctx)
    const e = f.ticket('agents/fix-a')
    assert.deepEqual([e.state, e.attempts, e.claimedBy], ['queued', 0, null], ctx)
    assert.equal(readRedLock(f.lockFile)?.token, token, 'no verdict: the lock stays')
  })
})
