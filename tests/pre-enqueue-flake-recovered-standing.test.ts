/**
 * Proof (P1 candidate 3, stale-verdict-refusal): a head whose first-try pre-enqueue check failed on an untouched
 * flaky test, and whose $0 isolated retry RECOVERED (job-done enqueues it: `mergePending`), must be admitted by the
 * merge train's ONE admission point (`enqueueBranch` -> `preEnqueueStanding`).
 *
 * Drives the real job-done hook (`runJobDone`, R3-05 overlap path) with real git + a real `node --test` isolated
 * retry in a temp repo. The pre-enqueue child is stubbed only to report the first-try FAIL, and it ledgers that
 * verdict exactly as `preEnqueueCheckJob` does (pre-enqueue-check.mts: `recordPreEnqueueVerdict` on
 * `resolveMergeTrainQueueDir(env)` for branch + head). Then the real `enqueueBranch` admits (or refuses) the head.
 * Clean twin: a genuine regression (retry still failing) keeps the merge-failed row and stays refused.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { PreEnqueueResult as Pre } from '../scripts/lib/pre-enqueue-check.mts'
import {
  preEnqueueStanding,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { resolveMergeTrainQueueDir } from '../scripts/lib/kovo-state-dir.mts'
import { branchHead } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'

const { defaultGit, runJobDone } = await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)
const q = await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'flake-test',
  GIT_AUTHOR_EMAIL: 'flake@test.local',
  GIT_COMMITTER_NAME: 'flake-test',
  GIT_COMMITTER_EMAIL: 'flake@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const BRANCH = 'agents/feat'
const PASSING = "import { test } from 'node:test'\ntest('ok', () => {})\n"
const FAILING =
  "import { test } from 'node:test'\ntest('bug', () => { throw new Error('real-bug') })\n"
const FIRST_TRY_FAIL: Pre = {
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'scoped',
  ok: false,
  reason: 'fast-test',
  detail: 'FAIL',
  failedFiles: ['tests/main.test.mjs'],
  firstError: 'FAIL',
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main holds `tests/main.test.mjs` (`mainTest`); agents/feat only touches `src/a.mjs`. */
function setup(t: TestContext, mainTest: string) {
  const repo = tmp(t, 'kovo-flake-standing-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  git('init', '-q', '-b', 'main')
  write('tests/main.test.mjs', mainTest)
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', BRANCH)
  write('src/a.mjs', 'export const a = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feat')
  return { repo, base }
}

/**
 * Real job-done hook (R3-05 overlap, auto-merge). `fails-first-try`: the pre-enqueue child fails first try on an
 * untouched test. `crashes`: the child crashes (no full check, nothing ledgered) while the pre-review kernel guard
 * fails on the same untouched test (the agreed failure the flake recheck then retries).
 */
async function jobDoneThenEnqueue(
  t: TestContext,
  mainTest: string,
  check: 'fails-first-try' | 'crashes' = 'fails-first-try',
) {
  const s = setup(t, mainTest)
  const dir = tmp(t, 'kovo-flake-standing-ctx-')
  const resultsDir = join(dir, 'results')
  mkdirSync(resultsDir)
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: BRANCH,
    baseSha: s.base,
    localWorktree: s.repo,
    out: null,
    autoMerge: true,
    postJobPool: 'local',
    deferMerge: true,
    kernelReview: true,
    kernelLane: true,
    kernelReviewMode: 'sync',
    allowKernel: true,
  }
  const ctxFile = join(dir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { feat: job } }))
  const env = {
    ...GIT_ENV,
    KOVO_TMPDIR: tmp(t, 'kovo-flake-standing-scratch-'),
    KOVO_STATE_DIR: dir,
    JOB_NAME: 'feat',
    JOB_EXIT: '0',
  }
  const head = branchHead(defaultGit, s.repo, BRANCH)
  assert.ok(head, 'the branch head resolves')
  const err: string[] = []
  const crashes = check === 'crashes'
  const done = runJobDone(['--ctx', ctxFile], {
    env,
    stderr: { write: (l: string) => err.push(l) },
    preGateOxfmt: () => {},
    runKernelReview: async () => ({ ok: true }),
    git: defaultGit,
    preReviewGuard: () => (crashes ? { ...FIRST_TRY_FAIL, selection: 'kernel-fast-guard' } : null),
    // The child runs preEnqueueCheckJob(job, { sha: headStart }), which ledgers its first-try verdict on the head.
    startPreEnqueue: async () => {
      if (crashes) throw new Error('pre-enqueue child exited 137 (no verdict)')
      recordPreEnqueueVerdict(resolveMergeTrainQueueDir(env), {
        branch: BRANCH,
        sha: head,
        result: FIRST_TRY_FAIL,
      })
      const at = Date.now()
      return { pre: FIRST_TRY_FAIL, headStart: head, headEnd: head, startedAt: at, finishedAt: at }
    },
  })
  if (crashes) {
    // The crashed check re-throws once the review passed; what matters is the ledger it leaves behind.
    await done.catch((e: Error) => err.push(`job-done threw: ${e.message}\n`))
    const standing = preEnqueueStanding(resolveMergeTrainQueueDir(env), BRANCH, head)
    return { result: null, ticket: null, standing, log: err.join('') }
  }
  assert.equal(await done, 0)
  const file = join(resultsDir, 'feat.json')
  const result = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null
  // The parent merge train's enqueue of the job's head (the queue file beside the verdict ledger).
  const queueFile = join(resolveMergeTrainQueueDir(env), 'merge-train-queue.json')
  const ticket = q.enqueueBranch({ branch: BRANCH, sha: head }, { file: queueFile, env })
  return { result, ticket, standing: null, log: err.join('') }
}

test('a recovered flake (mergePending) is admitted by enqueueBranch, never refused on its stale first-try FAIL', async t => {
  const h = await jobDoneThenEnqueue(t, PASSING)
  assert.match(h.log, /PRE_ENQUEUE_FLAKE_RECOVERED job=feat/)
  assert.equal(h.result.exit, 0, h.log)
  assert.equal(h.result.mergePending, true, h.log)
  assert.equal(
    h.ticket.refused,
    undefined,
    `job-done reported mergePending but the train refused the head: ${h.ticket.refused}`,
  )
  assert.notEqual(h.ticket.enqueued, false)
})

test('clean twin: a genuine regression keeps the merge-failed row and the head stays refused', async t => {
  const h = await jobDoneThenEnqueue(t, FAILING)
  assert.doesNotMatch(h.log, /PRE_ENQUEUE_FLAKE_RECOVERED/)
  assert.deepEqual([h.result.exit, h.result.detail], [1, 'merge-failed'])
  assert.equal(h.ticket.enqueued, false)
  assert.match(String(h.ticket.refused), /^ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL /)
})

test('a crashed full check leaves the head unchecked even when the kernel-guard flake recovers', async t => {
  const h = await jobDoneThenEnqueue(t, PASSING, 'crashes')
  assert.match(
    h.log,
    /PRE_ENQUEUE_FLAKE_RECOVERED job=feat/,
    'the guard failure was retried and recovered',
  )
  assert.match(h.log, /PRE_ENQUEUE_FLAKE_PASS_NOT_LEDGERED job=feat why=no-full-check-verdict/)
  assert.deepEqual(
    h.standing,
    { kind: 'admitted', fact: { kind: 'unchecked' } },
    'no full pre-enqueue check ever passed this head: it must not be ledgered verified',
  )
})
