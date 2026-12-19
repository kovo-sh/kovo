/**
 * QA bug hunt 658c20706 (medium): the orphan sweep's `reconcileDispatches` settles an exited repair dispatch only
 * against a TERMINAL ticket. While the ticket is transiently `queued` / `in_flight` (re-armed mid-repair), the
 * dispatch observation stays; once the ticket fails again the next sweep settles it and enqueues the head the
 * repair left. Reading the transient state as final dropped the observation and stranded the repair's commits.
 * Real sweepOrphanRepairs + temp git repo + temp queue; process table / claim / spawn injected (<2s, no network).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { sweepOrphanRepairs, type QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'

const { enqueueBranch, markFailed, readQueue, withQueue } = await import(
  new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href
)

const STREAM = 'reconcile-transient'
const BRANCH = `agents/${STREAM}`

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-orphan-reconcile-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Reconcile fixture',
    GIT_AUTHOR_EMAIL: 'reconcile@example.test',
    GIT_COMMITTER_NAME: 'Reconcile fixture',
    GIT_COMMITTER_EMAIL: 'reconcile@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env }).trim()
  git('init', '-q', '-b', 'main')
  const commit = (parent: string | null, path: string, body: string) => {
    if (parent) git('read-tree', parent)
    writeFileSync(join(repo, 'blob'), body)
    const blob = git('hash-object', '-w', 'blob')
    git('update-index', '--add', '--cacheinfo', `100644,${blob},${path}`)
    return git('commit-tree', git('write-tree'), ...(parent ? ['-p', parent] : []), '-m', path)
  }
  const base = commit(null, 'README', 'base\n')
  git('update-ref', 'refs/heads/main', base)
  const failedHead = commit(base, 'docs/a.txt', 'first\n')
  const file = join(state, 'merge-train-queue.json')
  mkdirSync(join(state, 'orphan-repairs'), { recursive: true })
  writeFileSync(join(state, 'orphan-repairs', `${STREAM}.log`), '') // the exited repair printed nothing
  enqueueBranch(
    { branch: BRANCH, sha: failedHead, stream: STREAM, lease: ['docs/**'] },
    { file, env },
  )
  const fail = () =>
    markFailed(BRANCH, failedHead, {
      file,
      status: 'GATE_FAILED',
      reason: 'fixture',
      mainSha: base,
    })
  fail()
  const dispatchedAt = new Date(Date.now() - 60_000).toISOString()
  withQueue(file, ({ entries }: { entries: QueueEntry[] }) => {
    // A repair dispatched for this failure: budget spent, its (now exited) dispatch observed.
    Object.assign(entries[0], {
      orphanRepairAt: dispatchedAt,
      orphanRepairSha: failedHead,
      orphanRepairRounds: 1,
      orphanRepairDispatch: { pid: 2_147_000_001, logOffset: 0 },
    })
  })
  // The repair committed its fix on the branch.
  const repairHead = commit(failedHead, 'docs/a.txt', 'repaired\n')
  git('update-ref', `refs/heads/${BRANCH}`, repairHead)
  const say: string[] = []
  const sweep = () =>
    sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => say.push(l),
      processTable: () => [], // the repair dispatch has exited
      acquireClaim: () => ({ release: () => {} }),
      kernelDiff: () => [],
      spawnDispatch: () => assert.fail('no second repair dispatch for this ticket'),
    })
  const ticket = () =>
    readQueue(file).entries.find((e: QueueEntry) => e.branch === BRANCH) as QueueEntry & {
      orphanRepairDispatch?: unknown
    }
  return { file, failedHead, repairHead, fail, sweep, ticket, say }
}

for (const transient of ['queued', 'in_flight'] as const) {
  test(`an exited repair over a ${transient} ticket stays observed until the ticket settles`, t => {
    const f = fixture(t)
    withQueue(f.file, ({ entries }: { entries: QueueEntry[] }) => {
      entries[0].state = transient // re-armed (main moved) while the repair ran
    })
    assert.deepEqual(f.sweep(), [])
    assert.ok(f.ticket().orphanRepairDispatch, 'a transient ticket never settles the dispatch')
    assert.equal(f.ticket().sha, f.failedHead)
    assert.ok(!f.say.some(l => l.includes('ORPHAN_REPAIR_ENQUEUED')), f.say.join('\n'))

    f.fail() // the re-armed head failed again: now terminal
    assert.deepEqual(f.sweep(), [])
    const settled = f.ticket()
    assert.equal(settled.orphanRepairDispatch, undefined)
    assert.equal(settled.sha, f.repairHead, 'the head the repair left is enqueued')
    assert.equal(settled.state, 'queued')
    assert.ok(
      f.say.some(l => l.startsWith(`merge-train: ORPHAN_REPAIR_ENQUEUED branch=${BRANCH}`)),
      f.say.join('\n'),
    )
  })
}

test('an exited repair over a failed ticket settles on the first sweep (unchanged)', t => {
  const f = fixture(t)
  assert.deepEqual(f.sweep(), [])
  assert.equal(f.ticket().orphanRepairDispatch, undefined)
  assert.equal(f.ticket().sha, f.repairHead)
})
