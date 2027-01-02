/**
 * A `git mv` keeps both sides of the rename visible to the holder reads (git-branch-cas.mts `changedPathsArgv`, rename
 * detection off). With detection on, `git diff --name-only` listed only the destination, so a running worker's or a
 * queued ticket's rename SOURCE read as free and a P0 fix on it could dispatch over the live writer.
 *   - kovo-dispatch-dag-lease.mjs `activeRegistryHolds` (worktreeHeldFiles): the running worker holds the source;
 *   - post-merge-p0-coalesce.mts `productionHolderSources().queue()` (ticketFiles) -> `findP0Holder`: the queued
 *     ticket holds the source.
 * Real git in a temp repo, real registry and queue files (hermetic KOVO_STATE_DIR).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { findP0Holder, productionHolderSources } from '../scripts/lib/post-merge-p0-coalesce.mts'
import { upsertWorkerRegistry } from '../scripts/lib/worker-registry.mjs'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const { activeRegistryHolds } = (await import(
  '../scripts/lib/kovo-dispatch-dag-lease.mjs' as string
)) as {
  activeRegistryHolds(o: {
    repoRoot: string
    env: object
    self: { stream: string }
    targetRef: string
  }): Map<string, string[]> | null
}
const q = {
  ...(await import('../scripts/lib/merge-train-queue-store.mts' as string)),
} as {
  queuePath(env: object): string
  enqueueBranch(t: object, o: object): unknown
}

const SRC = 'src/old-name.ts'
const DST = 'src/new-name.ts'
const STREAM = 'renamer'

/** A repo whose main tracks SRC, plus a worktree on agents/renamer that committed `git mv SRC DST`. */
function fixture(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rename-held-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', cwd, ...args], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'src'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(
    join(repo, SRC),
    'export const body = "a file long enough to be detected as a rename"\n',
  )
  git(repo, 'add', '-A')
  git(repo, 'commit', '-qm', 'base')
  const wt = join(dir, STREAM)
  git(repo, 'worktree', 'add', '-q', '-b', `agents/${STREAM}`, wt)
  git(wt, 'mv', SRC, DST)
  git(wt, 'commit', '-qm', 'rename')
  // Precondition: git's default diff reports this as a rename (only the destination path).
  assert.equal(git(wt, 'diff', '--name-only', 'main', 'HEAD'), DST)
  const state = seedThisHostTrainRecord(join(dir, 'state'))
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  return { repo, wt, env, sha: git(wt, 'rev-parse', 'HEAD') }
}

test('a running worker that renamed a file holds the rename source as well as the destination', t => {
  const f = fixture(t)
  upsertWorkerRegistry(join(f.env.KOVO_STATE_DIR, 'worker-registry.json'), STREAM, {
    stream: STREAM,
    status: 'running',
    pid: process.pid,
    worktree: f.wt,
    branch: `agents/${STREAM}`,
    mode: 'implement',
  })
  const holds = activeRegistryHolds({
    repoRoot: f.repo,
    env: f.env,
    self: { stream: 'other' },
    targetRef: 'main',
  })
  assert.ok(holds, 'the registry read')
  assert.deepEqual(holds.get(SRC), [STREAM])
  assert.deepEqual(holds.get(DST), [STREAM])
})

test('a queued ticket that renamed a file holds the rename source for the P0 coalesce read', async t => {
  const f = fixture(t)
  q.enqueueBranch(
    { branch: `agents/${STREAM}`, sha: f.sha, nonKernel: true },
    { file: q.queuePath(f.env), env: f.env },
  )
  const queue = await productionHolderSources(f.repo, f.env).queue()
  assert.equal(queue.kind, 'read', JSON.stringify(queue))
  assert.ok(queue.kind === 'read')
  assert.deepEqual(queue.holds.get(SRC), [`agents/${STREAM}`])
  assert.deepEqual(queue.holds.get(DST), [`agents/${STREAM}`])
  const holder = await findP0Holder([{ id: 'p0-x', file: SRC }], {
    registry: async () => ({ kind: 'read', holds: new Map() }),
    queue: async () => queue,
  })
  assert.deepEqual(holder, { kind: 'merge_queue', holder: `agents/${STREAM}`, file: SRC })
})
