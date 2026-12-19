/**
 * scripts/lib/merge-train-orphan-sweep.mts — the two repair hand-off gaps:
 *   1. a finished orphan repair whose commits moved the branch past its still-failed ticket enqueues that head
 *      (or records `repair_head_unqueued` in the --status ledger); ORPHAN_REPAIR_EXHAUSTED never names a dropped
 *      successful repair;
 *   2. a failed CONFLICT_DEFERRED ticket whose stream family (-v<N> / -r<N>) already landed the same file set on
 *      another branch settles superseded through the drop path; any other conflict keeps today's repair.
 * Real git repos + the real queue; the last case drives the real merge-queue daemon end to end.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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
import { spawnDisposable } from './helpers/disposable.ts'
import { REAPED_PID } from './helpers/reaped-pid.ts'

const { enqueueBranch, markFailed, markLanded, readQueue, withQueue } = await import(
  new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href
)
const daemon = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const MINUTE = 60_000

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-repair-handoff-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Handoff fixture',
    GIT_AUTHOR_EMAIL: 'handoff@example.test',
    GIT_COMMITTER_NAME: 'Handoff fixture',
    GIT_COMMITTER_EMAIL: 'handoff@example.test',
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
  /** Commit `files` on top of `parent` (detached plumbing; the work tree is never touched). */
  const commit = (parent: string, files: Record<string, string>, msg = 'change') => {
    const idx = join(dir, '.git', 'fixture-index')
    const ienv = { ...env, GIT_INDEX_FILE: idx }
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
  const sweep = () => {
    clock += 2 * MINUTE
    const spawnDispatch = ((launch: { logFile: string; args: string[] }) => {
      writeFileSync(launch.logFile, '[kovo-dispatch] DAG_START fixture\n')
      launched.push(launch.args)
      return { pid: REAPED_PID, logOffset: 0 } // never in the (empty) process table: finished at the next sweep
    }) as unknown as OrphanSweepDeps['spawnDispatch']
    return sweepOrphanRepairs({
      file,
      env,
      repo: dir,
      intervalMs: MINUTE,
      now: () => clock,
      say: (l: string) => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch,
    })
  }
  const ticket = (branch: string) =>
    readQueue(file).entries.find((e: QueueEntry) => e.branch === branch) as QueueEntry
  /** Record a merge-gate log naming one failing test file on `branch`'s ticket (the bounded-repair shape). */
  const gateLog = (branch: string) => {
    const logPath = join(dir, `gate-${branch.replace(/\//g, '-')}.log`)
    writeFileSync(logPath, 'FAIL tests/handoff-fixture.test.ts\n')
    withQueue(file, (q: { entries: QueueEntry[] }) => {
      q.entries.find(e => e.branch === branch)!.logPath = logPath
    })
  }
  const fail = (branch: string, sha: string, status = 'GATE_FAILED') => {
    git('update-ref', `refs/heads/${branch}`, sha)
    enqueueBranch({ branch, sha, lease: ['src/**'], allowLedgers: false }, { file })
    markFailed(branch, sha, { file, status, reason: 'fixture failure', mainSha: base })
    if (status === 'GATE_FAILED') gateLog(branch)
  }
  const ledger = () => {
    const f = join(state, 'dispatch-rejections.jsonl')
    if (!existsSync(f)) return []
    return readFileSync(f, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { reason: string; message: string; branch: string })
  }
  return {
    ...{ dir, state, file, env, git, base, commit, sweep, ticket, fail, gateLog, ledger },
    says,
    launched,
  }
}

test('gap 1: a finished repair that committed past the failed ticket enqueues its head', t => {
  const f = fixture(t)
  const branch = 'agents/handoff'
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  f.fail(branch, a)
  assert.equal(f.sweep().length, 1, 'repair dispatched at the failed sha')
  const repaired = f.commit(a, { 'src/a.ts': 'fixed\n' }, 'repair')
  f.git('update-ref', `refs/heads/${branch}`, repaired) // the repair committed; its dispatch never enqueued
  f.sweep()
  const e = f.ticket(branch)
  assert.equal(e.sha, repaired)
  assert.equal(e.state, 'queued')
  assert.equal(e.orphanRepairSha, a, 'budget stays spent: a failing repaired head escalates')
  assert.deepEqual(e.lease, { globs: ['src/**'], allowLedgers: false })
  assert.ok(
    f.says.some(l => l.includes(`ORPHAN_REPAIR_ENQUEUED branch=${branch} `)),
    f.says.join('\n'),
  )
  assert.deepEqual(f.ledger(), [])
})

test('gap 1 (c60 shape): repair head after its own re-enqueue failed is enqueued, not EXHAUSTED', t => {
  const f = fixture(t)
  const branch = 'agents/c60-shape'
  const x = f.commit(f.base, { 'src/a.ts': 'x\n' })
  f.fail(branch, x)
  f.sweep()
  const b = f.commit(x, { 'src/a.ts': 'b\n' }) // the repair's first head: enqueued by the dispatch, failed
  f.fail(branch, b)
  const fix = f.commit(b, { 'src/kernel-manifest.json': '{}\n' }, 'refresh') // its auto-repair: never enqueued
  f.git('update-ref', `refs/heads/${branch}`, fix)
  f.sweep()
  assert.equal(f.ticket(branch).sha, fix)
  assert.equal(f.ticket(branch).state, 'queued')
  assert.ok(!f.says.some(l => l.includes('ORPHAN_REPAIR_EXHAUSTED')), f.says.join('\n'))
  assert.deepEqual(f.ledger(), [])
  // The repaired head itself failing again is the real exhaustion: the bounded decision escalates it.
  markFailed(branch, fix, { file: f.file, status: 'GATE_FAILED', reason: 'again', mainSha: f.base })
  f.gateLog(branch)
  f.sweep()
  const escalated = `ORPHAN_REPAIR_ESCALATED branch=${branch} sha=${fix.slice(0, 12)} reason=round_budget_exhausted`
  assert.ok(
    f.says.some(l => l.includes(escalated)),
    f.says.join('\n'),
  )
  assert.equal(f.launched.length, 1)
})

test('gap 1: a repair that left no commits stays failed (no enqueue, no ledger noise)', t => {
  const f = fixture(t)
  const branch = 'agents/no-commit'
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  f.fail(branch, a)
  f.sweep()
  f.sweep()
  assert.equal(f.ticket(branch).state, 'failed')
  assert.equal(f.ticket(branch).sha, a)
  assert.deepEqual(f.ledger(), [])
})

test('gap 1: an out-of-lease repair head is a visible ledger failure, never enqueued', t => {
  const f = fixture(t)
  const branch = 'agents/out-of-lease'
  const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
  f.fail(branch, a)
  f.sweep()
  const stray = f.commit(a, { 'docs/stray.md': 'x\n' })
  f.git('update-ref', `refs/heads/${branch}`, stray)
  f.sweep()
  assert.equal(f.ticket(branch).sha, a)
  assert.equal(f.ticket(branch).state, 'failed')
  const [rec] = f.ledger()
  assert.equal(rec?.reason, 'ORPHAN_REPAIR_FAILED')
  assert.match(rec!.message, /^repair_head_unqueued:lease: lease-violation .*docs\/stray\.md/)
})

/** Land `branch` at `head` on main through a real merge commit (the train's landing shape). */
function land(f: ReturnType<typeof fixture>, branch: string, head: string) {
  const main = f.git('rev-parse', 'refs/heads/main')
  const tree = f.git('merge-tree', '--write-tree', main, head)
  const merge = f.git('commit-tree', tree, '-p', main, '-p', head, '-m', `Merge ${branch}`)
  f.git('update-ref', 'refs/heads/main', merge)
  f.git('update-ref', `refs/heads/${branch}`, head)
  enqueueBranch({ branch, sha: head }, { file: f.file })
  withQueue(f.file, (q: { entries: QueueEntry[] }) => {
    const e = q.entries.find(x => x.branch === branch)!
    e.state = 'in_flight'
  })
  assert.equal(markLanded(branch, head, { file: f.file, landedSha: merge }), true)
  return merge
}

const split = { 'src/families/a.ts': 'a\n', 'src/families/b.ts': 'b\n', 'src/monolith.ts': '' }

test('gap 2: same-family landed sibling with the same file set settles the ticket superseded', t => {
  const f = fixture(t)
  const v6 = f.commit(f.base, split, 'split v6')
  const landedMerge = land(f, 'agents/c63-split-v6', v6)
  const v7 = f.commit(f.base, { ...split, 'src/families/a.ts': 'a v7\n' }, 'split v7')
  f.fail('agents/c63-split-v7', v7, 'CONFLICT_DEFERRED')
  assert.equal(f.sweep().length, 0, 'no repair dispatched for a superseded ticket')
  const e = f.ticket('agents/c63-split-v7')
  assert.equal(e.state, 'superseded')
  assert.equal(e.status, 'DROPPED')
  assert.ok(e.reason.includes(landedMerge), e.reason)
  assert.ok(
    f.says.some(l => l.startsWith('merge-train: CONFLICT_SUPERSEDED branch=agents/c63-split-v7 ')),
  )
})

test("gap 2: a different file set (or a continuation containing the sibling) keeps today's repair", t => {
  const f = fixture(t)
  const v6 = f.commit(f.base, split, 'split v6')
  land(f, 'agents/c63-split-v6', v6)
  const r2 = f.commit(f.base, { ...split, 'src/extra.ts': 'x\n' }, 'wider')
  f.fail('agents/c63-split-r2', r2, 'CONFLICT_DEFERRED')
  const cont = f.commit(v6, { 'src/families/a.ts': 'next\n' }, 'continuation')
  f.fail('agents/c63-split-v8', cont, 'CONFLICT_DEFERRED')
  const other = f.commit(f.base, split, 'unrelated family')
  f.fail('agents/other-split-v2', other, 'CONFLICT_DEFERRED')
  assert.equal(f.sweep().length, 3, 'each keeps its orphan repair')
  for (const b of ['agents/c63-split-r2', 'agents/c63-split-v8', 'agents/other-split-v2'])
    assert.equal(f.ticket(b).state, 'failed', b)
  assert.ok(!f.says.some(l => l.includes('CONFLICT_SUPERSEDED')))
})

test(
  'gap 1 end to end: the daemon enqueues the head a real detached repair left',
  { timeout: 4800 },
  async t => {
    const f = fixture(t)
    const branch = 'agents/daemon-handoff'
    const a = f.commit(f.base, { 'src/a.ts': 'a\n' })
    const repaired = f.commit(a, { 'src/a.ts': 'fixed\n' }, 'repair')
    f.fail(branch, a)
    withQueue(f.file, (q: { entries: QueueEntry[] }) => {
      q.entries[0]!.updatedAt = new Date(0).toISOString()
    })
    // The repair "dispatch": commits its fix and exits without enqueueing (the dropped hand-off).
    mkdirSync(join(f.dir, 'scripts'))
    writeFileSync(join(f.dir, 'scripts/kernel-manifest.json'), '{"files":["src/kernel.ts"]}\n')
    writeFileSync(
      join(f.dir, 'scripts/kovo-dispatch.mjs'),
      `import { execFileSync } from 'node:child_process'\n` +
        `console.log('[kovo-dispatch] DAG_START fixture')\n` +
        `execFileSync('git', ['update-ref', 'refs/heads/${branch}', '${repaired}'])\n`,
    )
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
    const deadline = performance.now() + 4300
    try {
      while (!err.includes(`ORPHAN_REPAIR_ENQUEUED branch=${branch} `)) {
        assert.ok(performance.now() < deadline, `repair head never enqueued\n${err}`)
        await delay(10)
      }
      const e = f.ticket(branch)
      assert.equal(e.sha, repaired, 'the ticket now tracks the repaired head')
    } finally {
      child.kill('SIGTERM')
      await closed
    }
  },
)
