/**
 * `merge-train-queue.mjs enqueue --kernel-post-review` (merge-train-enqueue-kernel-lane.mts): a hand-enqueued kernel
 * branch runs the dispatcher's R3-05 async post-review lane in a scratch worktree at `--sha`, then fast-forwards the
 * branch to the stamped head. Hermetic: temp repo + state dir, the lane injected (it commits the stamp in the scratch
 * worktree it is handed, like `runPostMergeKernelLane`); the CLI case spawns the real scripts/lib/merge-train-queue.mjs.
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import type { KernelLane } from '../scripts/lib/merge-train-enqueue-kernel-lane.mts'
import type { PostMergeLaneJob } from '../scripts/lib/kernel-async-post-review.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(ROOT, 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue-store.mts')).href)
const kl = await import(pathToFileURL(join(LIB, 'merge-train-enqueue-kernel-lane.mts')).href)
const post = await import(pathToFileURL(join(LIB, 'kernel-async-post-review.mts')).href)

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const BRANCH = 'agents/kernel-hand-enqueue'
const STREAM = 'kernel-hand-enqueue'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
for (const [k, v] of Object.entries(GIT_ENV)) process.env[k] = v

function git(cwd: string, args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

/** BRANCH = one work commit `sha` on top of main, checked out on main (the branch is not a worktree HEAD). */
function fixture() {
  const repo = tmp('kovo-enq-kernel-repo-')
  const state = tmp('kovo-enq-kernel-state-')
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['checkout', '-q', '-b', BRANCH])
  writeFileSync(join(repo, 'kernel.txt'), 'work\n')
  git(repo, ['add', 'kernel.txt'])
  git(repo, ['commit', '-q', '-m', 'work'])
  const sha = git(repo, ['rev-parse', 'HEAD'])
  git(repo, ['checkout', '-q', 'main'])
  const env: Record<string, string | undefined> = {
    ...process.env,
    ...GIT_ENV,
    KOVO_TMPDIR: tmp('kovo-enq-kernel-scratch-'),
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
  }
  return { repo, env, sha, file: q.queuePath(env) }
}
type F = ReturnType<typeof fixture>
const tipOf = (f: F) => git(f.repo, ['rev-parse', `refs/heads/${BRANCH}`])
const worktrees = (f: F) =>
  git(f.repo, ['worktree', 'list', '--porcelain'])
    .split('\n')
    .filter(l => l.startsWith('worktree '))

/** Runs the module with `lane`, recording what the lane saw; mirrors the CLI's enqueue of the decided sha. */
function run(f: F, lane: KernelLane) {
  const seen: PostMergeLaneJob[] = []
  const says: string[] = []
  const decision = kl.runEnqueueKernelLane(
    { repo: f.repo, branch: BRANCH, sha: f.sha, stream: STREAM, env: f.env },
    {
      lane: (job: PostMergeLaneJob, deps: never) => (seen.push(job), lane(job, deps)),
      say: (l: string) => says.push(l),
    },
  )
  if (decision.kind === 'enqueue')
    q.enqueueBranch({ branch: BRANCH, sha: decision.sha, stream: STREAM }, { file: f.file })
  const ticket = q.readQueue(f.file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  return { decision, seen, says, ticket }
}

/** What runPostMergeKernelLane does on a needs-review head: one empty trailer commit in the given worktree. */
const stampingLane: KernelLane = job => {
  const head = git(job.localWorktree, ['rev-parse', 'HEAD'])
  const id = `r305-${STREAM}-${head.slice(0, 12)}`
  git(job.localWorktree, [
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    `chore(r305): stamp\n\nPost-review: pending ${id}`,
  ])
  const stamped = git(job.localWorktree, ['rev-parse', 'HEAD'])
  return { ok: true, head: stamped, kernelFiles: ['src/server/kernel/x.ts'], postReviewId: id }
}

test('needs review: the lane stamps in a scratch worktree at --sha; the branch fast-forwards; stamped head enqueued', () => {
  const f = fixture()
  const r = run(f, stampingLane)
  assert.equal(r.decision.kind, 'enqueue')
  assert.notEqual(r.decision.sha, f.sha)
  assert.equal(tipOf(f), r.decision.sha, 'branch ref fast-forwarded to the stamped head')
  assert.equal(git(f.repo, ['rev-parse', `${r.decision.sha}^`]), f.sha, 'exactly one commit on top')
  assert.match(
    git(f.repo, ['log', '-1', '--format=%B', r.decision.sha]),
    /Post-review: pending r305-/,
  )
  assert.equal(r.seen.length, 1)
  assert.equal(r.seen[0]!.branch, BRANCH)
  assert.notEqual(r.seen[0]!.localWorktree, f.repo, 'scratch worktree, never the operator checkout')
  assert.equal(r.ticket?.sha, r.decision.sha)
  assert.equal(worktrees(f).length, 1, 'scratch worktree removed')
  assert.ok(
    r.says.some(l => l.includes('KERNEL_POST_REVIEW_ENQUEUE') && l.includes('fast-forwarded')),
  )
})

test('clean-twin counterexample: verdict refusal with the checker reason, nothing stamped, ref unchanged', () => {
  const f = fixture()
  const reason = 'deterministic pre-merge gate: clean-twin counterexample confirms mutant m1'
  const r = run(f, () => ({ ok: false, kind: 'verdict', detail: 'kernel-review-failed', reason }))
  assert.equal(r.decision.kind, 'refused')
  assert.equal(r.decision.retryable, false)
  assert.match(r.decision.line, /retryable=0 kernel-review-failed: .*clean-twin counterexample/)
  assert.equal(tipOf(f), f.sha)
  assert.equal(r.ticket, undefined)
  assert.equal(worktrees(f).length, 1)
})

test('lane infra fault: refused as retryable, never a pass, nothing stamped', () => {
  const f = fixture()
  const r = run(f, () => post.laneInfraFault('kernel-check unplaced: pool capacity wait spent'))
  assert.equal(r.decision.kind, 'refused')
  assert.equal(r.decision.retryable, true)
  assert.match(r.decision.line, /retryable=1 kernel-review-infra-fault: kernel-check unplaced/)
  assert.equal(tipOf(f), f.sha)
  assert.equal(r.ticket, undefined)
})

test('range gate already passes: the original sha is enqueued unchanged', () => {
  const f = fixture()
  const r = run(f, job => ({
    ok: true,
    head: git(job.localWorktree, ['rev-parse', 'HEAD']),
    kernelFiles: [],
    postReviewId: null,
    skipped: true,
  }))
  assert.deepEqual(r.decision, { kind: 'enqueue', sha: f.sha, postReviewId: null })
  assert.equal(tipOf(f), f.sha)
  assert.equal(r.ticket?.sha, f.sha)
})

test('the branch moved during the lane: the CAS fast-forward refuses, the newer tip is kept', () => {
  const f = fixture()
  let moved = ''
  const r = run(f, job => {
    moved = git(f.repo, ['commit-tree', '-p', f.sha, '-m', 'concurrent', `${f.sha}^{tree}`])
    git(f.repo, ['update-ref', `refs/heads/${BRANCH}`, moved])
    return stampingLane(job, {} as never)
  })
  assert.equal(r.decision.kind, 'refused')
  assert.match(r.decision.line, /retryable=0 branch moved to .* not fast-forwarded/)
  assert.equal(tipOf(f), moved)
  assert.equal(r.ticket, undefined)
})

test('the enqueue CLI: --kernel-post-review with a --sha that is not the branch tip refuses before any lane', () => {
  const f = fixture()
  const base = git(f.repo, ['rev-parse', 'main'])
  const args = [join(LIB, 'merge-train-queue.mjs'), 'enqueue', '--branch', BRANCH, '--sha', base]
  const r = spawnSync(
    process.execPath,
    [...args, '--kernel-post-review', '--skip-check', '--repo', f.repo],
    { cwd: f.repo, env: f.env, encoding: 'utf8', timeout: 20_000 },
  )
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stderr, /KERNEL_POST_REVIEW_ENQUEUE_REFUSED .*retryable=0 .*the branch moved/)
  assert.equal(tipOf(f), f.sha)
  assert.equal(q.readQueue(f.file).entries.length, 0)
  assert.equal(worktrees(f).length, 1)
})
