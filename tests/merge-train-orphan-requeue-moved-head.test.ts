/**
 * scripts/lib/merge-train-requeue-moved-head.mts via the orphan sweep (scripts/lib/merge-train-orphan-sweep.mts): a
 * failed ticket whose branch head moved by ANY writer (not a repair the sweep launched) re-enters the queue once the
 * ticket and head are quiet for one sweep interval and no live dispatcher works the stream. Never for a live owner,
 * an operator-DROPPED or superseded ticket. A head the pre-enqueue check refused is reported once and retried every
 * sweep (main moving re-arms it); a critical train-tooling ticket keeps its critical lane on the moved head.
 * Real git repos + the real queue; the last case drives the real merge-queue daemon end to end.
 * On main (before the backstop) every "enqueues" case below stays failed at the old sha.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  sweepOrphanRepairs,
  type OrphanSweepDeps,
  type QueueEntry,
} from '../scripts/lib/merge-train-orphan-sweep.mts'
import type { ProcessRow } from '../scripts/lib/merge-train-dispatch-owners.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const { dropBranch, enqueueBranch, markFailed, readQueue, withQueue } = await import(
  new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href
)
const daemon = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const MINUTE = 60_000
const OLD = '2020-01-01T00:00:00Z' // commits written long before the sweep clock: quiet heads

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-requeue-moved-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Requeue fixture',
    GIT_AUTHOR_EMAIL: 'requeue@example.test',
    GIT_COMMITTER_NAME: 'Requeue fixture',
    GIT_COMMITTER_EMAIL: 'requeue@example.test',
    GIT_COMMITTER_DATE: OLD,
    GIT_AUTHOR_DATE: OLD,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_NO_OPUS_REVIEW: '1',
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: dir, encoding: 'utf8', env }).trim()
  git('init', '-q', '-b', 'main')
  const base = git('commit-tree', git('write-tree'), '-m', 'base')
  git('update-ref', 'refs/heads/main', base)
  const commit = (parent: string, files: Record<string, string>, msg = 'change') => {
    const ienv = { ...env, GIT_INDEX_FILE: join(dir, '.git', 'fixture-index') }
    const run = (...args: string[]) =>
      execFileSync('git', args, { cwd: dir, encoding: 'utf8', env: ienv }).trim()
    run('read-tree', parent)
    for (const [path, body] of Object.entries(files)) {
      const blob = execFileSync('git', ['hash-object', '-w', '--stdin'], {
        cwd: dir,
        encoding: 'utf8',
        env,
        input: body,
      }).trim()
      run('update-index', '--add', '--cacheinfo', `100644,${blob},${path}`)
    }
    return run('commit-tree', run('write-tree'), '-p', parent, '-m', msg)
  }
  const says: string[] = []
  const launched: unknown[] = []
  let clock = Date.now()
  let table: ProcessRow[] = []
  const sweep = () => {
    clock += 2 * MINUTE
    const spawnDispatch = ((launch: { args: string[] }) => {
      launched.push(launch.args)
      return undefined // a repair dispatch at the OLD sha would be a bug here: recorded, never spawned
    }) as unknown as OrphanSweepDeps['spawnDispatch']
    return sweepOrphanRepairs({
      file,
      env,
      repo: dir,
      intervalMs: MINUTE,
      now: () => clock,
      say: (l: string) => says.push(l),
      processTable: () => table,
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch,
    })
  }
  const ticket = (branch: string) =>
    readQueue(file).entries.find((e: QueueEntry) => e.branch === branch) as QueueEntry
  /** A failed ticket at `sha` (priority `high`, leased `src/**`) whose branch then moves to `head`. */
  const failThenMove = (
    branch: string,
    sha: string,
    head: string,
    status = 'CONFLICT_DEFERRED',
  ) => {
    git('update-ref', `refs/heads/${branch}`, sha)
    enqueueBranch(
      { branch, sha, lease: ['src/**'], allowLedgers: false, priority: 'high' },
      { file },
    )
    markFailed(branch, sha, { file, status, reason: 'fixture failure', mainSha: base })
    git('update-ref', `refs/heads/${branch}`, head) // moved by a writer the sweep never launched
  }
  const ledger = () => {
    const f = join(state, 'dispatch-rejections.jsonl')
    if (!existsSync(f)) return []
    return readFileSync(f, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { reason: string; message: string; branch: string })
  }
  const setTable = (rows: ProcessRow[]) => (table = rows)
  return {
    ...{ dir, state, file, env, git, base, commit, sweep, ticket, failThenMove, ledger, setTable },
    says,
    launched,
  }
}

test('a failed ticket whose head another writer moved is enqueued at its priority (fails on main)', t => {
  const f = fixture(t)
  const branch = 'agents/moved-by-target-repair'
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  const fixed = f.commit(a, { 'src/a.ts': 'fixed\n' }, 'repair on the target branch')
  f.failThenMove(branch, a, fixed)
  assert.equal(f.sweep().length, 0, 'never a repair dispatch at the stale sha')
  const e = f.ticket(branch)
  assert.equal(e.state, 'queued')
  assert.equal(e.sha, fixed)
  assert.equal(e.priority, 'high', 'the ticket keeps its lane')
  assert.deepEqual(e.lease, { globs: ['src/**'], allowLedgers: false })
  const line = `REQUEUE_MOVED_HEAD branch=${branch} from=${a.slice(0, 12)} to=${fixed.slice(0, 12)}`
  assert.ok(
    f.says.some(l => l.includes(line)),
    f.says.join('\n'),
  )
  assert.deepEqual(f.launched, [])
  assert.deepEqual(f.ledger(), [])
})

test('a live dispatcher working the stream owns the hand-off: no enqueue until it exits', t => {
  const f = fixture(t)
  const branch = 'agents/owned'
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  const moved = f.commit(a, { 'src/a.ts': 'b\n' })
  f.failThenMove(branch, a, moved)
  const dispatcher = {
    pid: 4001,
    ppid: 1,
    argv: ['node', 'scripts/kovo-dispatch.mjs', '--stream', 'owned'],
  }
  const worker = { pid: 4002, ppid: 4001, argv: ['node', 'worker-exec.mjs', '--stream', 'owned'] }
  f.setTable([
    { ...dispatcher, cwd: f.dir },
    { ...worker, cwd: f.dir },
  ])
  f.sweep()
  assert.equal(f.ticket(branch).state, 'failed')
  assert.equal(f.ticket(branch).sha, a)
  assert.ok(!f.says.some(l => l.includes('REQUEUE_MOVED_HEAD')), f.says.join('\n'))
  f.setTable([])
  f.sweep()
  assert.equal(f.ticket(branch).sha, moved, 'the owner exited: the backstop hands the head off')
})

test('an operator-DROPPED or a superseded ticket never re-arms on a moved head', t => {
  const f = fixture(t)
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  const moved = f.commit(a, { 'src/a.ts': 'b\n' })
  f.failThenMove('agents/dropped', a, moved)
  assert.equal(dropBranch('agents/dropped', 'operator cancelled the stream', f.file), 1)
  const b = f.commit(f.base, { 'src/b.ts': 'b\n' })
  f.failThenMove('agents/merge-dropped', b, f.commit(b, { 'src/b.ts': 'c\n' }))
  withQueue(f.file, (q: { entries: QueueEntry[] }) => {
    q.entries.find(e => e.branch === 'agents/merge-dropped')!.status = 'DROPPED' // dropped mid-gate
  })
  f.sweep()
  assert.equal(f.ticket('agents/dropped').state, 'superseded')
  assert.equal(f.ticket('agents/dropped').sha, a)
  assert.equal(f.ticket('agents/merge-dropped').state, 'failed')
  assert.equal(f.ticket('agents/merge-dropped').sha, b)
  assert.ok(!f.says.some(l => l.includes('REQUEUE_MOVED_HEAD')), f.says.join('\n'))
})

test('a head the pre-enqueue check refused is reported once, then admitted once main moves', t => {
  const f = fixture(t)
  const branch = 'agents/refused-head'
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  const bad = f.commit(a, { 'src/a.ts': 'still broken\n' })
  f.failThenMove(branch, a, bad)
  const result = {
    ok: false,
    reason: 'fast-test',
    detail: 'tests/a.test.ts failed',
    failedFiles: ['tests/a.test.ts'],
    firstError: 'AssertionError',
    elapsedMs: 1,
    selected: 1,
    deferredBuild: 0,
    selection: 'graph',
  } as PreEnqueueResult
  recordPreEnqueueVerdict(f.state, { branch, sha: bad, result })
  f.sweep()
  f.sweep()
  f.sweep()
  assert.equal(f.ticket(branch).state, 'failed')
  assert.equal(f.ticket(branch).sha, a)
  assert.notEqual(
    f.ticket(branch).movedHeadUnqueuedSha,
    bad,
    'a queue refusal never parks the head',
  )
  assert.equal(f.ticket(branch).movedHeadRefusal?.sha, bad)
  const rows = f.ledger().filter(r => r.reason === 'REQUEUE_MOVED_HEAD_FAILED')
  assert.equal(rows.length, 1, JSON.stringify(f.ledger()))
  assert.match(rows[0]!.message, /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL/)
  assert.equal(f.says.filter(l => l.includes('REQUEUE_MOVED_HEAD_FAILED')).length, 1)
  // Main moving re-arms the FAIL: the SAME head (no new push) is handed off on the next sweep.
  f.git('update-ref', 'refs/heads/main', f.commit(f.base, { 'docs/other.md': 'main moved\n' }))
  f.sweep()
  assert.equal(f.ticket(branch).sha, bad)
  assert.equal(f.ticket(branch).state, 'queued')
})

test('a critical train-tooling ticket keeps its critical lane on the moved head', t => {
  const f = fixture(t)
  const branch = 'agents/train-fix'
  const manifest = { 'scripts/kernel-manifest.json': '{"files":["src/server/kernel/k.ts"]}\n' }
  const main = f.commit(f.base, manifest, 'kernel manifest')
  f.git('update-ref', 'refs/heads/main', main)
  const a = f.commit(main, { 'scripts/lib/merge-train-x.mts': 'a\n' })
  const fixed = f.commit(a, { 'scripts/lib/merge-train-x.mts': 'fixed\n' })
  f.git('update-ref', `refs/heads/${branch}`, a)
  const ticket = { branch, sha: a, priority: 'critical', nonKernel: true, trainTooling: true }
  enqueueBranch(ticket, { file: f.file, env: f.env })
  assert.equal(f.ticket(branch).priority, 'critical', 'fixture: admitted as train tooling')
  markFailed(branch, a, { file: f.file, status: 'GATE_FAILED', reason: 'fixture', mainSha: main })
  f.git('update-ref', `refs/heads/${branch}`, fixed)
  f.sweep()
  const e = f.ticket(branch) as QueueEntry & { laneAdmission?: unknown; nonKernel?: unknown }
  assert.equal(e.sha, fixed)
  assert.equal(e.state, 'queued')
  assert.notEqual((e.laneAdmission as { kind?: unknown }).kind, 'capped', 'never PRIORITY_CAPPED')
  assert.equal(e.priority, 'critical', JSON.stringify(e.laneAdmission))
  assert.deepEqual((e.laneAdmission as { via?: unknown }).via, { kind: 'train_tooling' })
  assert.equal(e.nonKernel, true, "the lane facts are the moved head's own")
})

test('a head already on main, or a freshly moved head, is left alone', t => {
  const f = fixture(t)
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  const landed = f.commit(a, { 'src/a.ts': 'b\n' })
  f.failThenMove('agents/on-main', a, landed)
  f.git('update-ref', 'refs/heads/main', landed)
  const c = f.commit(f.base, { 'src/c.ts': 'c\n' })
  const fresh = execFileSync('git', ['commit-tree', `${c}^{tree}`, '-p', c, '-m', 'just pushed'], {
    cwd: f.dir,
    encoding: 'utf8',
    env: { ...f.env, GIT_COMMITTER_DATE: new Date(Date.now() + 10 * MINUTE).toISOString() },
  }).trim()
  f.failThenMove('agents/fresh-head', c, fresh)
  f.sweep()
  assert.equal(f.ticket('agents/on-main').state, 'failed')
  assert.equal(f.ticket('agents/fresh-head').state, 'failed', 'a writer may still enqueue it')
  assert.ok(!f.says.some(l => l.includes('REQUEUE_MOVED_HEAD')), f.says.join('\n'))
})

test(
  'end to end: the daemon requeues a moved head no repair of its own left',
  { timeout: 30_000 },
  async t => {
    const f = fixture(t)
    const branch = 'agents/daemon-moved'
    const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
    const moved = f.commit(a, { 'src/a.ts': 'fixed\n' })
    f.failThenMove(branch, a, moved)
    withQueue(f.file, (q: { entries: QueueEntry[] }) => {
      q.entries[0]!.updatedAt = new Date(0).toISOString()
    })
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [daemon, '--daemon', '--interval', '1', '--json', '--no-push', '--remote-gate', 'local'],
      {
        cwd: f.dir,
        env: { ...f.env, KOVO_MERGE_BATCH_GATE_CMD: 'false' },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let err = ''
    child.stderr!.setEncoding('utf8').on('data', chunk => (err += chunk))
    child.stdout!.resume()
    const closed = once(child, 'close')
    const deadline = performance.now() + 25_000
    try {
      while (!err.includes(`REQUEUE_MOVED_HEAD branch=${branch} `)) {
        assert.ok(performance.now() < deadline, `moved head never requeued\n${err}`)
        await delay(10)
      }
      assert.equal(f.ticket(branch).sha, moved)
    } finally {
      child.kill('SIGTERM')
      await closed
    }
  },
)
