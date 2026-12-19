/**
 * Moved-head requeue races (scripts/lib/merge-train-requeue-moved-head.mts, merge-train-moved-head-binding.mts) and
 * the sibling rebase's first-enqueue facts (merge-train-sibling-rebase.mts):
 *   - an operator drop landing between the requeue's unlocked snapshot and its enqueue keeps the ticket DROPPED
 *     (the enqueue re-checks the failed generation under the queue lock);
 *   - an unreadable lease audit (a transient git failure) is retried next sweep, never surfaced as settled;
 *   - a sibling rebase re-queue writes its `requeues` row (cause `conflict`) and clears `refusedHead`.
 * Real git repos + the real queue; a PATH `git` shim fails `diff-tree` for the transient case. Each fails on main.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { requeueMovedHeads } from '../scripts/lib/merge-train-requeue-moved-head.mts'
import { rebaseConflictSiblings } from '../scripts/lib/merge-train-sibling-rebase.mts'

const q = await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)
const MINUTE = 60_000
const OLD = '2020-01-01T00:00:00Z' // commits written long before the sweep clock: quiet heads

/** Set process.env keys for one test (lease audits / rebases spawn git with the process env). */
function withEnv(t: TestContext, vars: Record<string, string>) {
  const saved = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-requeue-drop-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const file = join(state, 'merge-train-queue.json')
  const gitEnv = {
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Drop race fixture',
    GIT_AUTHOR_EMAIL: 'drop-race@example.test',
    GIT_COMMITTER_NAME: 'Drop race fixture',
    GIT_COMMITTER_EMAIL: 'drop-race@example.test',
    GIT_COMMITTER_DATE: OLD,
    GIT_AUTHOR_DATE: OLD,
  }
  withEnv(t, gitEnv)
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    ...gitEnv,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: dir, encoding: 'utf8', env }).trim()
  git('init', '-q', '-b', 'main')
  const base = git('commit-tree', git('write-tree'), '-m', 'base')
  git('update-ref', 'refs/heads/main', base)
  const commit = (parent: string, files: Record<string, string>) => {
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
    return run('commit-tree', run('write-tree'), '-p', parent, '-m', 'change')
  }
  const ticket = (branch: string) =>
    q.readQueue(file).entries.find((e: QueueEntry) => e.branch === branch) as QueueEntry
  /** A leased failed ticket at a commit off main whose branch then moves to a child commit (both quiet). */
  const failThenMove = (branch: string) => {
    const a = commit(base, { 'src/a.ts': 'a\n' })
    const b = commit(a, { 'src/b.ts': 'b\n' })
    git('update-ref', `refs/heads/${branch}`, a)
    q.enqueueBranch({ branch, sha: a, lease: ['src/**'], allowLedgers: false }, { file })
    q.markFailed(branch, a, { file, status: 'CONFLICT_DEFERRED', reason: 'fixture', mainSha: base })
    git('update-ref', `refs/heads/${branch}`, b) // moved by a writer the sweep never launched
    return { a, b }
  }
  const says: string[] = []
  let clock = Date.now()
  const sweep = (acquireClaim: (stream: string) => { release(): void } | null) => {
    clock += 2 * MINUTE
    return requeueMovedHeads({
      repo: dir,
      file,
      env,
      nowMs: clock,
      intervalMs: MINUTE,
      say: l => says.push(l),
      repairInFlight: () => false,
      owners: () => ({ owners: [], unreadable: [] }),
      acquireClaim,
    })
  }
  const free = () => ({ release() {} })
  return { dir, file, git, base, commit, ticket, failThenMove, sweep, free, says }
}

test('an operator drop between the snapshot and the enqueue keeps the ticket DROPPED (fails on main)', t => {
  const f = fixture(t)
  const branch = 'agents/drop-race'
  const { a } = f.failThenMove(branch)
  // The walk read the ticket failed on its unlocked snapshot; the operator drops it before the enqueue runs.
  const requeued = f.sweep(() => {
    q.dropBranch(branch, 'operator: abandon this stream', f.file)
    return f.free()
  })
  assert.equal(requeued.has(branch), false)
  const e = f.ticket(branch)
  assert.equal(e.state, 'superseded')
  assert.equal(e.status, 'DROPPED')
  assert.equal(e.sha, a, 'the moved head never replaced the dropped ticket')
  assert.ok(
    f.says.some(l => l.includes('REQUEUE_MOVED_HEAD_FAILED') && l.includes(branch)),
    f.says.join('\n'),
  )
  // Nothing re-arms it later either.
  assert.equal(f.sweep(f.free).has(branch), false)
  assert.equal(f.ticket(branch).status, 'DROPPED')
})

test('an unreadable lease audit is retried next sweep and the moved head is then requeued (fails on main)', t => {
  const f = fixture(t)
  const branch = 'agents/lease-audit-flake'
  const { b } = f.failThenMove(branch)
  const real = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const shimDir = join(f.dir, 'shim')
  const flag = join(f.dir, 'git-down')
  mkdirSync(shimDir)
  writeFileSync(
    join(shimDir, 'git'),
    `#!/bin/sh\nfor a in "$@"; do\n  if [ "$a" = diff-tree ] && [ -e '${flag}' ]; then\n` +
      `    echo 'shim: transient git failure' >&2; exit 128\n  fi\ndone\nexec '${real}' "$@"\n`,
  )
  chmodSync(join(shimDir, 'git'), 0o755)
  withEnv(t, { PATH: `${shimDir}${delimiter}${process.env.PATH ?? ''}` })
  writeFileSync(flag, '')
  assert.equal(f.sweep(f.free).has(branch), false)
  const failed = f.ticket(branch)
  assert.equal(failed.state, 'failed')
  assert.equal(
    failed.movedHeadUnqueuedSha,
    undefined,
    'a transient failure is never surfaced as settled',
  )
  assert.ok(
    f.says.some(l => l.includes('lease-audit-unreadable')),
    f.says.join('\n'),
  )
  rmSync(flag)
  assert.equal(f.sweep(f.free).has(branch), true)
  const e = f.ticket(branch)
  assert.equal(e.state, 'queued')
  assert.equal(e.sha, b)
})

test('a sibling rebase re-queue writes its requeue row and clears refusedHead (fails on main)', t => {
  const f = fixture(t)
  const branch = 'agents/sibling'
  const old = f.commit(f.base, { 'src/s.ts': 's\n' })
  f.git('update-ref', `refs/heads/${branch}`, old)
  const main = f.commit(f.base, { 'other.txt': 'main moved\n' })
  f.git('update-ref', 'refs/heads/main', main)
  q.enqueueBranch({ branch, sha: old }, { file: f.file })
  const [claim] = q.dequeueReadyBatch({ file: f.file })
  assert.equal(claim?.branch, branch)
  const refused = { sha: 'f'.repeat(40), at: new Date().toISOString() }
  q.withQueue(f.file, (doc: { entries: QueueEntry[] }) => {
    const e = doc.entries.find(x => x.branch === branch)
    if (e) Object.assign(e, { refusedHead: refused }) // a head refused while this one was in flight
  })
  const results = [{ branch, status: 'CONFLICT_DEFERRED' }]
  const settle = () => q.applyBatchResults([claim], results, { file: f.file, mainSha: main })
  const logs: string[] = []
  const queue = { withQueue: q.withQueue, markFailed: q.markFailed }
  const settled = rebaseConflictSiblings([claim], results, settle, {
    queue,
    repo: f.dir,
    file: f.file,
    mainSha: main,
    log: (l: string) => logs.push(l),
  })
  assert.deepEqual(settled.requeued, [branch], logs.join('\n'))
  const e = f.ticket(branch) as QueueEntry & {
    requeues?: { sha: string; prevSha: string; prevStatus: string; cause: { kind: string } }[]
    refusedHead?: unknown
    firstEnqueuedAt?: string
  }
  assert.equal(e.state, 'queued')
  assert.notEqual(e.sha, old)
  assert.equal(e.refusedHead, null)
  assert.equal(e.requeues?.length, 1)
  const [row] = e.requeues ?? []
  assert.equal(row.sha, e.sha)
  assert.equal(row.prevSha, old)
  assert.equal(row.prevStatus, 'CONFLICT_DEFERRED')
  assert.equal(row.cause.kind, 'conflict')
  assert.equal(typeof e.firstEnqueuedAt, 'string')
  assert.ok(existsSync(f.file) && readFileSync(f.file, 'utf8').includes('"requeues"'))
})
