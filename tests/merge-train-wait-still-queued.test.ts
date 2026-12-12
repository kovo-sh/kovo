/**
 * A dispatcher's merge-train wait never gives up on a ticket that is still queued / in flight
 * (scripts/lib/merge-train-dag-wait.mts via createDagMergeTrain). Red lock, a CYCLE_FAILED sweep with an empty
 * merge-batch summary, or a stopped consumer only log WAITING. The deadline returns STILL_QUEUED with exit 1
 * (exit 0 <=> landed): DAG dependents never start and merge-stream.sh never reports the queued branch landed,
 * while its distinct `still-queued` row detail keeps auto-repair from re-dispatching it.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const LIB_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB_DIR, 'merge-train-queue.mjs')).href)
const { waitForTicket } = await import(
  pathToFileURL(join(LIB_DIR, 'merge-train-dag-wait.mts')).href
)
const results = await import(pathToFileURL(join(LIB_DIR, 'kovo-dispatch-results.mjs')).href)
const { needsMergeRepair } = await import(
  pathToFileURL(join(LIB_DIR, 'kovo-dispatch-repair-claim.mts')).href
)
const { runDag } = await import(pathToFileURL(join(LIB_DIR, 'kovo-dispatch-dag.mjs')).href)

const BRANCH = 'agents/wait-target'
const SHA = 'a'.repeat(40)
const POLL_MS = 1000
const TIMEOUT_MS = 60_000

type Sweep = { status: string; error?: string; redLock?: string }

function harness(
  t: TestContext,
  onKick: (n: number) => Sweep,
  redLock: (now: number) => string | null,
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-train-wait-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const file = join(root, 'merge-train-queue.json')
  q.enqueueBranch({ branch: BRANCH, sha: SHA }, { file })
  let clock = 0
  let kicks = 0
  const lines: string[] = []
  const kickedWhileRed: number[] = []
  const deps = {
    readTicket: (b: string) =>
      q.readQueue(file).entries.find((e: { branch: string }) => e.branch === b),
    redLock: () => redLock(clock),
    sweepDriver: () => null,
    backoffCapMs: POLL_MS,
    kick: async () => {
      if (redLock(clock) !== null) kickedWhileRed.push(clock)
      return onKick(++kicks)
    },
    outcome: (branch: string, status: string, exit: number, note = '') => ({
      branch,
      status,
      exit,
      note,
    }),
    say: (l: string) => lines.push(l),
    checkCode: () => {},
    now: () => clock,
    sleep: async (ms: number) => {
      clock += ms
    },
    lockTimeoutMs: TIMEOUT_MS,
    lockPollMs: POLL_MS,
  }
  return {
    file,
    deps,
    lines,
    kickedWhileRed,
    kicks: () => kicks,
    run: () => waitForTicket(BRANCH, SHA, deps),
  }
}

const claim = (file: string) => q.dequeueReadyBatch({ file })

test('red lock present then cleared: keeps waiting without kicking, then lands', async t => {
  const h = harness(
    t,
    () => {
      q.markLanded(BRANCH, SHA, { file: h.file })
      return { status: 'DRAINED' }
    },
    now => (now < 5 * POLL_MS ? 'reason=ci red' : null),
  )
  const r = await h.run()
  assert.deepEqual(r, { branch: BRANCH, status: 'MERGED', exit: 0, note: '' })
  assert.deepEqual(h.kickedWhileRed, [])
  assert.equal(h.kicks(), 1)
  const waiting = h.lines.filter(l => l.includes('WAITING'))
  assert.equal(waiting.length, 1, 'one progress line per distinct reason')
  assert.match(
    waiting[0],
    /merge-train: WAITING agents\/wait-target — main is locked red \(reason=ci red\); ticket still queued/,
  )
})

test('kicked sweep CYCLE_FAILED with empty summary while ticket in_flight: keeps waiting, then lands', async t => {
  const h = harness(
    t,
    n => {
      if (n === 1) {
        claim(h.file)
        return { status: 'CYCLE_FAILED', error: 'invalid merge-batch summary (rc=null): empty' }
      }
      if (n === 2) return { status: 'STOPPED' }
      q.markLanded(BRANCH, SHA, { file: h.file })
      return { status: 'DRAINED' }
    },
    () => null,
  )
  const r = await h.run()
  assert.equal(r.status, 'MERGED')
  assert.equal(r.exit, 0)
  assert.equal(h.kicks(), 3)
  assert.ok(
    h.lines.some(l =>
      l.includes(
        'WAITING agents/wait-target — merge train cycle failed: invalid merge-batch summary (rc=null): empty;' +
          ' ticket still in_flight',
      ),
    ),
    h.lines.join('\n'),
  )
  assert.ok(
    h.lines.some(l => l.includes('merge train stopped before settlement; ticket still in_flight')),
  )
})

test('red lock sweep result is progress, not BLOCKED_RED_MAIN', async t => {
  const h = harness(
    t,
    n => {
      if (n === 1) return { status: 'BLOCKED_RED_LOCK', redLock: 'lock vanished' }
      q.markLanded(BRANCH, SHA, { file: h.file })
      return { status: 'DRAINED' }
    },
    () => null,
  )
  const r = await h.run()
  assert.equal(r.status, 'MERGED')
  assert.ok(
    h.lines.some(l =>
      l.includes('WAITING agents/wait-target — main is locked red (lock vanished)'),
    ),
  )
})

test('deadline with the ticket still queued: STILL_QUEUED exit 1 (not landed)', async t => {
  const h = harness(
    t,
    () => ({ status: 'LOCK_BUSY' }),
    () => null,
  )
  const r = await h.run()
  assert.deepEqual(r, { branch: BRANCH, status: 'STILL_QUEUED', exit: 1, note: 'ticket=queued' })
})

test('STILL_QUEUED row: dependents never start, and auto-repair never re-dispatches it', async () => {
  const merge = {
    exit: 1,
    status: 'STILL_QUEUED',
    line: 'merge-train: STILL_QUEUED x — ticket=queued',
  }
  const shellMerge = {
    exit: 1,
    line: 'merge-stream: STILL_QUEUED — merge-train: STILL_QUEUED x (base=main)',
  }
  for (const m of [merge, shellMerge]) {
    const detail = results.mergeFailureDetail(m)
    assert.equal(detail, results.STILL_QUEUED)
    assert.equal(needsMergeRepair({ detail, mode: 'implement' }, 2), false)
  }
  const gateFail = { exit: 1, line: 'merge-stream: GATE_FAILED — tsc red' }
  assert.equal(results.mergeFailureDetail(gateFail), results.MERGE_FAILED)
  const started: string[] = []
  const dag = await runDag(
    [
      { id: 'up', dependsOn: [] },
      { id: 'down', dependsOn: ['up'] },
    ],
    {
      runNode: async (n: { id: string }) => {
        started.push(n.id)
        return { exit: merge.exit, detail: results.mergeFailureDetail(merge) }
      },
    },
  )
  assert.deepEqual(started, ['up'])
  assert.equal(dag.get('up').status, 'failed')
  assert.equal(dag.get('down').status, 'skipped-upstream-failed')
  assert.notEqual(results.finalExitCode([merge.exit]), 0)
})

test('failed ticket returns its stored status, exit 1', async t => {
  const h = harness(
    t,
    () => {
      q.markFailed(BRANCH, SHA, {
        file: h.file,
        status: 'GATE_FAILED',
        reason: 'tsc red',
        mainSha: 'b'.repeat(40),
      })
      return { status: 'DRAINED' }
    },
    () => null,
  )
  const r = await h.run()
  assert.deepEqual(r, { branch: BRANCH, status: 'GATE_FAILED', exit: 1, note: 'tsc red' })
})

test('head replaced while waiting: UNRESOLVED', async t => {
  const h = harness(
    t,
    () => {
      q.enqueueBranch({ branch: BRANCH, sha: 'c'.repeat(40) }, { file: h.file })
      return { status: 'DRAINED' }
    },
    () => null,
  )
  const r = await h.run()
  assert.deepEqual(r, {
    branch: BRANCH,
    status: 'UNRESOLVED',
    exit: 1,
    note: 'queued head was replaced',
  })
})

function gitRepo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-train-wait-real-'))
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 'wait-test',
    GIT_AUTHOR_EMAIL: 'wait@test.local',
    GIT_COMMITTER_NAME: 'wait-test',
    GIT_COMMITTER_EMAIL: 'wait@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_MERGE_COALESCE_MS: '0',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', BRANCH)
  writeFileSync(join(repo, 'b.txt'), 'b\n')
  git('add', '-A')
  git('commit', '-qm', 'work')
  git('checkout', '-q', 'main')
  return { repo, state, env }
}

test('createDagMergeTrain: red main-red.lock never kicks the daemon; deadline returns STILL_QUEUED', async t => {
  const { repo, state, env } = gitRepo(t)
  const redLock = join(state, 'main-red.lock')
  writeFileSync(redLock, 'reason=ci red on main\n')
  const lines: string[] = []
  const train = q.createDagMergeTrain({
    repo,
    env,
    say: (l: string) => lines.push(l),
    lockTimeoutMs: 150,
    lockPollMs: 20,
  })
  const r = await train.enqueue(BRANCH, { stream: 'wait-target', preflightVerified: true })
  assert.equal(r.status, 'STILL_QUEUED')
  assert.equal(r.exit, 1)
  assert.match(r.summary, /STILL_QUEUED/)
  assert.match(r.line, /merge-train: STILL_QUEUED agents\/wait-target — ticket=queued/)
  assert.ok(
    lines.some(l => l.includes('WAITING agents/wait-target — main is locked red (ci red on main)')),
  )
  assert.equal(q.readQueue(q.queuePath(env)).entries[0].state, 'queued')
  assert.ok(existsSync(redLock))
  unlinkSync(redLock)
})

test('createDagMergeTrain: real daemon sweep cannot claim a live in_flight ticket → STILL_QUEUED ticket=in_flight', async t => {
  const { repo, env } = gitRepo(t)
  const file = q.queuePath(env)
  const lines: string[] = []
  const train = q.createDagMergeTrain({
    repo,
    env,
    say: (l: string) => lines.push(l),
    lockTimeoutMs: 1500,
    lockPollMs: 50,
  })
  // Another live consumer (this process) holds the claim: the queue still owns the ticket.
  const sha = spawnSync('git', ['rev-parse', BRANCH], { cwd: repo, encoding: 'utf8' }).stdout.trim()
  q.enqueueBranch({ branch: BRANCH, sha }, { file })
  assert.equal(q.dequeueReadyBatch({ file }).length, 1)
  const r = await train.enqueue(BRANCH, { stream: 'wait-target', preflightVerified: true })
  assert.equal(r.status, 'STILL_QUEUED', lines.join('\n'))
  assert.equal(r.exit, 1)
  assert.match(r.line, /ticket=in_flight/)
})

test('merge-train-land.mts (real process): a ticket still queued at the wait deadline exits 1, ok=false', async t => {
  const { repo, state, env } = gitRepo(t)
  writeFileSync(join(state, 'main-red.lock'), 'reason=ci red on main\n')
  const mainBefore = spawnSync('git', ['rev-parse', 'main'], { cwd: repo, encoding: 'utf8' }).stdout
  const r = spawnSync(
    process.execPath,
    [join(LIB_DIR, 'merge-train-land.mts'), BRANCH, '--no-push', '--json'],
    {
      cwd: repo,
      env: { ...env, KOVO_MERGE_LOCK_WAIT_SEC: '0.1' },
      encoding: 'utf8',
      timeout: 15_000,
    },
  )
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  const summary = JSON.parse(r.stdout)
  assert.equal(summary.ok, false)
  assert.equal(summary.status, 'STILL_QUEUED')
  assert.match(summary.reason, /ticket=queued/)
  assert.equal(
    spawnSync('git', ['rev-parse', 'main'], { cwd: repo, encoding: 'utf8' }).stdout,
    mainBefore,
  )
  assert.equal(q.readQueue(q.queuePath(env)).entries[0].state, 'queued')
})
